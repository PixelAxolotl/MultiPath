//! The physical networks MultiPath can send traffic through.

use std::collections::VecDeque;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::{Duration, Instant};

use netdev::interface::state::OperState;
use netdev::interface::types::InterfaceType;

use crate::engine;
use crate::sys;

/// Seconds of throughput history kept for the charts.
pub const HISTORY_LEN: usize = 60;
/// A flow that downloads at least this much in a second is busy.
const BUSY_BYTES: u64 = 16 * 1024;
/// New flows count as busy for this long, before there is a rate to go by,
/// so a burst of new connections is spread out instead of all landing on
/// one link.
const FRESH: Duration = Duration::from_secs(3);

#[derive(Clone, Debug)]
pub struct LinkInfo {
    pub if_index: u32,
    pub name: String,
    pub description: String,
    pub kind: &'static str,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    pub gateway: Option<String>,
    pub speed_bps: Option<u64>,
    /// Connected, with an address and a default gateway.
    pub present: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HealthState {
    Unknown,
    Up,
    Down,
}

/// How a link sends traffic: straight out its own card, through a VPN
/// tunnel adapter, or not at all.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(not(windows), allow(dead_code))]
pub enum Egress {
    #[default]
    Direct,
    Tunnel {
        if_index: u32,
        ipv4: Ipv4Addr,
    },
    Blocked,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct EgressPolicy {
    /// What every link without a managed path does.
    pub default: Egress,
    /// DNS may only leave through a tunnel.
    pub dns_needs_tunnel: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct VpnNote {
    /// The config this network holds.
    pub config: Option<String>,
    /// Why the last start failed, cleared on the next start or config change.
    pub error: Option<String>,
}

#[derive(Debug)]
pub struct Health {
    pub state: HealthState,
    pub latency_ms: Option<u32>,
    pub consecutive_failures: u32,
    /// An IPv6 probe got through. Having an address isn't enough: a phone
    /// can keep a stale prefix after its own IPv6 has gone.
    pub ipv6_ok: bool,
}

impl Health {
    fn unknown() -> Health {
        Health {
            state: HealthState::Unknown,
            latency_ms: None,
            consecutive_failures: 0,
            ipv6_ok: false,
        }
    }
}

#[derive(Default)]
pub struct LinkStats {
    pub rx: AtomicU64,
    pub tx: AtomicU64,
    pub tcp_active: AtomicU32,
    pub udp_active: AtomicU32,
    pub opened: AtomicU64,
    pub failed: AtomicU64,
    /// Highest recent download rate in bytes/s, decaying slowly. Drives
    /// adaptive weighting.
    pub peak_rx: AtomicU64,
    /// Flows that were busy at the last tick.
    pub busy: AtomicU32,
    /// Flows opened since the last tick; they're busy until it sees them.
    pub opened_since_tick: AtomicU32,
}

/// One flow's download counter, so a tick can tell busy flows from idle ones.
pub struct Meter {
    rx: AtomicU64,
    seen_rx: AtomicU64,
    opened: Instant,
}

impl Meter {
    pub fn add_rx(&self, n: u64) {
        self.rx.fetch_add(n, Ordering::Relaxed);
    }
}

/// How fast shown speeds follow real ones. One-second samples of a steady
/// download still swing widely; this settles in a few seconds.
const SMOOTHING: Duration = Duration::from_secs(2);
/// Below this, in bytes/s, a speed that is fading out counts as stopped.
const STOPPED_RATE: f64 = 1000.0;

/// Moves a shown speed toward the latest sample, by as much as the time since
/// the last one is worth: a long gap, such as a sleep, leaves nothing of the
/// old speed.
pub fn smooth(shown: u64, sample: u64, elapsed: Duration) -> u64 {
    let keep = (-elapsed.as_secs_f64() / SMOOTHING.as_secs_f64()).exp();
    let next = sample as f64 + (shown as f64 - sample as f64) * keep;
    if sample == 0 && next < STOPPED_RATE {
        return 0;
    }
    next.round() as u64
}

pub struct Rates {
    pub last_rx: u64,
    pub last_tx: u64,
    last_at: Option<Instant>,
    /// Smoothed speeds in bytes/s, for showing.
    pub rx_rate: u64,
    pub tx_rate: u64,
    pub history: VecDeque<(u64, u64)>,
}

#[derive(Clone, Copy, Debug)]
struct Path {
    egress: Egress,
    epoch: u64,
}

pub struct Link {
    pub id: String,
    pub info: RwLock<LinkInfo>,
    path: RwLock<Path>,
    direct_epoch: AtomicU64,
    direct_health: Mutex<Health>,
    direct_dirty: AtomicBool,
    vpn_note: Mutex<VpnNote>,
    pub stats: LinkStats,
    pub health: Mutex<Health>,
    pub rates: Mutex<Rates>,
    meters: Mutex<Vec<Weak<Meter>>>,
}

impl Link {
    pub fn new(id: String, info: LinkInfo) -> Link {
        Link {
            id,
            info: RwLock::new(info),
            path: RwLock::new(Path {
                egress: Egress::Direct,
                epoch: 0,
            }),
            direct_epoch: AtomicU64::new(0),
            direct_health: Mutex::new(Health::unknown()),
            direct_dirty: AtomicBool::new(false),
            vpn_note: Mutex::new(VpnNote::default()),
            stats: LinkStats::default(),
            health: Mutex::new(Health::unknown()),
            rates: Mutex::new(Rates {
                last_rx: 0,
                last_tx: 0,
                last_at: None,
                rx_rate: 0,
                tx_rate: 0,
                history: VecDeque::from(vec![(0, 0); HISTORY_LEN]),
            }),
            meters: Mutex::new(Vec::new()),
        }
    }

    pub fn direct_epoch(&self) -> u64 {
        self.direct_epoch.load(Ordering::Acquire)
    }

    /// The direct epoch and the real card. Both change under the info lock.
    pub fn direct_snapshot(&self) -> (u64, LinkInfo) {
        let info = self.info.read().unwrap();
        (self.direct_epoch(), info.clone())
    }

    pub fn direct_usable(&self) -> bool {
        let present_v4 = {
            let info = self.info.read().unwrap();
            info.present && info.ipv4.is_some()
        };
        if !present_v4 {
            return false;
        }
        if self.path.read().unwrap().egress == Egress::Direct {
            self.health.lock().unwrap().state != HealthState::Down
        } else {
            self.direct_health.lock().unwrap().state != HealthState::Down
        }
    }

    fn note_direct_change(&self) {
        self.direct_epoch.fetch_add(1, Ordering::Release);
        *self.direct_health.lock().unwrap() = Health::unknown();
        self.direct_dirty.store(false, Ordering::Release);
    }

    pub fn record_direct_success(&self) {
        let mut h = self.direct_health.lock().unwrap();
        h.state = HealthState::Up;
        h.consecutive_failures = 0;
        self.direct_dirty.store(true, Ordering::Release);
    }

    pub fn record_direct_failure(&self) {
        let mut h = self.direct_health.lock().unwrap();
        h.consecutive_failures += 1;
        if h.consecutive_failures >= 2 {
            h.state = HealthState::Down;
        }
        self.direct_dirty.store(true, Ordering::Release);
    }

    pub(crate) fn direct_health_dirty(&self) -> bool {
        self.direct_dirty.load(Ordering::Acquire)
    }

    pub(crate) fn clear_direct_health(&self) {
        self.direct_dirty.store(false, Ordering::Release);
        *self.direct_health.lock().unwrap() = Health::unknown();
    }

    /// Starts metering a new flow on this link, for as long as the meter lives.
    pub fn meter(&self) -> Arc<Meter> {
        let meter = Arc::new(Meter {
            rx: AtomicU64::new(0),
            seen_rx: AtomicU64::new(0),
            opened: Instant::now(),
        });
        self.meters.lock().unwrap().push(Arc::downgrade(&meter));
        self.stats.opened_since_tick.fetch_add(1, Ordering::Relaxed);
        meter
    }

    /// Busy flows right now, for the balancer.
    pub fn busy(&self) -> u32 {
        self.stats.busy.load(Ordering::Relaxed)
            + self.stats.opened_since_tick.load(Ordering::Relaxed)
    }

    /// Counts the flows that moved data since the last call, or are new,
    /// and forgets closed ones.
    fn count_busy(&self, now: Instant) -> u32 {
        self.stats.opened_since_tick.store(0, Ordering::Relaxed);
        let mut busy = 0;
        self.meters.lock().unwrap().retain(|weak| {
            let Some(meter) = weak.upgrade() else {
                return false;
            };
            let rx = meter.rx.load(Ordering::Relaxed);
            let moved = rx - meter.seen_rx.swap(rx, Ordering::Relaxed);
            if moved >= BUSY_BYTES || now.duration_since(meter.opened) < FRESH {
                busy += 1;
            }
            true
        });
        busy
    }

    pub fn info(&self) -> LinkInfo {
        self.info.read().unwrap().clone()
    }

    pub fn egress(&self) -> Egress {
        self.path.read().unwrap().egress
    }

    /// Grows each time the egress is set to something different, and on
    /// every policy change.
    pub fn epoch(&self) -> u64 {
        self.path.read().unwrap().epoch
    }

    /// The epoch and what to dial with, read together.
    pub fn egress_snapshot(&self) -> (u64, LinkInfo) {
        let path = self.path.read().unwrap();
        let info = self.info();
        (path.epoch, Self::dial_info(info, path.egress))
    }

    /// Sets how this link sends traffic. A new path deserves a fresh health
    /// verdict.
    pub fn set_egress(&self, egress: Egress) {
        let mut path = self.path.write().unwrap();
        if path.egress != egress {
            path.egress = egress;
            path.epoch += 1;
        }
        drop(path);
        *self.health.lock().unwrap() = Health::unknown();
    }

    /// A policy change invalidates every flow, even if the egress is the same.
    fn set_policy_egress(&self, egress: Egress) {
        let mut path = self.path.write().unwrap();
        path.egress = egress;
        path.epoch += 1;
        drop(path);
        *self.health.lock().unwrap() = Health::unknown();
    }

    /// Sets the egress only if the epoch is still `epoch`; returns the new epoch.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn set_egress_if(&self, epoch: u64, egress: Egress) -> Option<u64> {
        let mut path = self.path.write().unwrap();
        if path.epoch != epoch {
            return None;
        }
        if path.egress == egress {
            return Some(path.epoch);
        }
        path.egress = egress;
        path.epoch += 1;
        let next = path.epoch;
        drop(path);
        *self.health.lock().unwrap() = Health::unknown();
        Some(next)
    }

    pub fn vpn_note(&self) -> VpnNote {
        self.vpn_note.lock().unwrap().clone()
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn set_vpn_note(&self, note: VpnNote) {
        *self.vpn_note.lock().unwrap() = note;
    }

    /// What flows and probes bind to and leave through; `info()` stays the
    /// real card for status and for the tunnel's own encrypted socket.
    pub fn egress_info(&self) -> LinkInfo {
        let path = self.path.read().unwrap();
        let info = self.info();
        Self::dial_info(info, path.egress)
    }

    fn dial_info(info: LinkInfo, egress: Egress) -> LinkInfo {
        match egress {
            Egress::Direct => info,
            Egress::Tunnel { if_index, ipv4 } => LinkInfo {
                if_index,
                ipv4: Some(ipv4),
                ipv6: None,
                ..info
            },
            Egress::Blocked => LinkInfo {
                ipv4: None,
                ipv6: None,
                ..info
            },
        }
    }

    pub fn usable(&self) -> bool {
        if self.egress() == Egress::Blocked {
            return false;
        }
        self.info.read().unwrap().present && self.health.lock().unwrap().state != HealthState::Down
    }

    /// Usable for IPv6 flows: sends directly, has an address, and its IPv6
    /// was seen working.
    pub fn carries_ipv6(&self) -> bool {
        self.egress() == Egress::Direct
            && self.info.read().unwrap().ipv6.is_some()
            && self.health.lock().unwrap().ipv6_ok
    }

    pub fn set_ipv6_ok(&self, ok: bool) {
        self.health.lock().unwrap().ipv6_ok = ok;
    }

    pub fn record_success(&self, latency_ms: Option<u32>) {
        let mut h = self.health.lock().unwrap();
        h.state = HealthState::Up;
        h.consecutive_failures = 0;
        if latency_ms.is_some() {
            h.latency_ms = latency_ms;
        }
    }

    /// Two failures in a row take a network out of rotation until it answers again.
    pub fn record_failure(&self) {
        let mut h = self.health.lock().unwrap();
        h.consecutive_failures += 1;
        if h.consecutive_failures >= 2 {
            h.state = HealthState::Down;
            h.latency_ms = None;
        }
    }
}

fn kind_of(itf: &netdev::Interface) -> &'static str {
    #[cfg(target_os = "linux")]
    if let Some(kind) = sys::adapter_kind(&itf.name) {
        return kind;
    }
    #[cfg(target_os = "macos")]
    if let Some(kind) = sys::adapter_kind(&itf.name, itf.friendly_name.as_deref()) {
        return kind;
    }
    let desc = itf
        .description
        .as_deref()
        .unwrap_or_default()
        .to_lowercase();
    let tether = [
        "remote ndis",
        "rndis",
        "apple mobile device",
        "iphone",
        "android",
        "usb ethernet/rndis",
    ];
    if tether.iter().any(|t| desc.contains(t)) {
        return "phone";
    }
    match itf.if_type {
        InterfaceType::Wireless80211 => "wifi",
        InterfaceType::Wwanpp | InterfaceType::Wwanpp2 | InterfaceType::Wman => "cellular",
        InterfaceType::Ethernet
        | InterfaceType::GigabitEthernet
        | InterfaceType::FastEthernetT
        | InterfaceType::FastEthernetFx => "ethernet",
        _ => "other",
    }
}

fn is_global_v6(ip: &Ipv6Addr) -> bool {
    // 2000::/3 is the global unicast range.
    (ip.segments()[0] & 0xe000) == 0x2000
}

fn is_connected(itf: &netdev::Interface) -> bool {
    match itf.oper_state {
        OperState::Up => true,
        // Linux drivers that never report a state, such as RNDIS for Android
        // tethering, stay "unknown"; the running flag still follows the carrier.
        #[cfg(target_os = "linux")]
        OperState::Unknown => itf.is_up() && itf.is_running(),
        _ => false,
    }
}

/// Interfaces that could reach the internet (up, addressed, with a
/// gateway), plus disconnected hardware adapters so they can be shown as
/// "not connected".
fn discover() -> Vec<(String, LinkInfo)> {
    netdev::get_interfaces()
        .into_iter()
        .filter(|i| !i.is_loopback() && !engine::is_tun(i))
        // macOS lists VPN tunnels (Tailscale's among them), AirDrop and
        // bridges next to its ports, with gateways of their own; only the
        // ports are networks.
        .filter(|i| !cfg!(target_os = "macos") || sys::has_connector(i.index))
        .filter_map(|i| {
            let (gw_v4, gw_v6) = match &i.gateway {
                Some(gw) => (
                    gw.ipv4.iter().find(|g| !g.is_unspecified()).copied(),
                    gw.ipv6.iter().find(|g| !g.is_unspecified()).copied(),
                ),
                None => (None, None),
            };
            let ipv4 = i
                .ipv4
                .iter()
                .map(|n| n.addr())
                .find(|a| !a.is_link_local() && !a.is_unspecified())
                .filter(|_| gw_v4.is_some());
            let ipv6 = i
                .ipv6
                .iter()
                .map(|n| n.addr())
                .find(is_global_v6)
                .filter(|_| gw_v6.is_some());
            let present = is_connected(&i) && (ipv4.is_some() || ipv6.is_some());
            let kind = kind_of(&i);
            let description = i.description.clone();
            #[cfg(target_os = "linux")]
            let description = description.or_else(|| sys::adapter_description(i.index));
            let description = description.unwrap_or_default();
            // Virtual adapters (Hyper-V, VPNs, veth pairs) have no connector,
            // and Bluetooth PAN isn't worth a share.
            let hardware = kind != "other"
                && !description.to_lowercase().contains("bluetooth")
                && sys::has_connector(i.index);
            if !present && !hardware {
                return None;
            }
            let info = LinkInfo {
                if_index: i.index,
                name: i.friendly_name.clone().unwrap_or_else(|| i.name.clone()),
                description,
                kind,
                ipv4,
                ipv6,
                gateway: gw_v4
                    .map(|g| g.to_string())
                    .or(gw_v6.map(|g| g.to_string())),
                speed_bps: i.receive_speed.or(i.transmit_speed),
                present,
            };
            Some((i.name, info))
        })
        .collect()
}

#[derive(Default)]
struct LinkList {
    links: Vec<Arc<Link>>,
    policy: EgressPolicy,
}

impl LinkList {
    /// Reconciles the stored links with freshly discovered adapters. New
    /// links take the policy default. In VPN mode a change of presence,
    /// IPv4 address or interface index resets the path to the policy default.
    fn update(&mut self, found: Vec<(String, LinkInfo)>) -> bool {
        let mut changed = false;
        let vpn_mode = self.policy.default == Egress::Blocked;

        for link in &self.links {
            let mut reset_path = false;
            let mut reset_health = false;
            {
                let mut info = link.info.write().unwrap();
                match found.iter().find(|(id, _)| *id == link.id) {
                    Some((_, fresh)) => {
                        let presence = info.present != fresh.present;
                        let ipv4 = info.ipv4 != fresh.ipv4;
                        let ipv6 = info.ipv6 != fresh.ipv6;
                        let if_index = info.if_index != fresh.if_index;
                        if presence || ipv4 || ipv6 {
                            // A new address deserves a fresh health verdict.
                            reset_health = true;
                            changed = true;
                        }
                        if presence || ipv4 || if_index {
                            link.note_direct_change();
                        }
                        if vpn_mode && (presence || ipv4 || if_index) {
                            reset_path = true;
                        }
                        *info = fresh.clone();
                    }
                    None => {
                        if info.present {
                            info.present = false;
                            changed = true;
                            link.note_direct_change();
                            if vpn_mode {
                                reset_path = true;
                            }
                        }
                    }
                }
            }
            if reset_health {
                *link.health.lock().unwrap() = Health::unknown();
            }
            if reset_path {
                link.set_policy_egress(self.policy.default);
                changed = true;
            }
        }

        for (id, info) in found {
            if !self.links.iter().any(|l| l.id == id) {
                let link = Link::new(id, info);
                link.set_egress(self.policy.default);
                self.links.push(Arc::new(link));
                changed = true;
            }
        }
        changed
    }
}

#[derive(Default)]
pub struct Links {
    list: RwLock<LinkList>,
    /// Interface index of the network Windows routes through by default
    /// (0 when unknown).
    default_if: AtomicU32,
    bypass_listed: AtomicBool,
}

impl Links {
    pub fn all(&self) -> Vec<Arc<Link>> {
        self.list.read().unwrap().links.clone()
    }

    pub fn present(&self) -> Vec<Arc<Link>> {
        self.all()
            .into_iter()
            .filter(|l| l.info.read().unwrap().present)
            .collect()
    }

    /// The network Windows itself would use, as last seen without MultiPath
    /// in the way.
    pub fn default_link(&self) -> Option<Arc<Link>> {
        let index = self.default_if.load(Ordering::Relaxed);
        self.all()
            .into_iter()
            .find(|l| l.info.read().unwrap().if_index == index)
    }

    pub fn get(&self, id: &str) -> Option<Arc<Link>> {
        self.all().into_iter().find(|l| l.id == id)
    }

    /// Applies to every link, present and future. Holds the list lock while
    /// storing it so refresh() can't add a link as Direct in between.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn set_egress_policy(&self, policy: EgressPolicy) {
        let mut list = self.list.write().unwrap();
        for link in &list.links {
            link.set_policy_egress(policy.default);
            link.set_vpn_note(VpnNote::default());
        }
        list.policy = policy;
    }

    pub fn dns_needs_tunnel(&self) -> bool {
        self.list.read().unwrap().policy.dns_needs_tunnel
    }

    pub fn bypass_listed(&self) -> bool {
        self.bypass_listed.load(Ordering::Relaxed)
    }

    pub fn set_bypass_listed(&self, listed: bool) {
        self.bypass_listed.store(listed, Ordering::Relaxed);
    }

    /// Re-reads the adapters. Links keep their identity, egress and counters,
    /// across address changes, unplugging, and plugging back in.
    /// Returns true when something changed.
    pub fn refresh(&self) -> bool {
        let found = discover();
        // While MultiPath is on, the default is its own adapter, which isn't in
        // the list; the last real default is kept then.
        if let Ok(default) = netdev::get_default_interface() {
            if found.iter().any(|(_, info)| info.if_index == default.index) {
                self.default_if.store(default.index, Ordering::Relaxed);
            }
        }
        self.list.write().unwrap().update(found)
    }

    /// Called once a second: turns byte counters into rates.
    pub fn tick(&self, now: Instant) {
        for link in self.all() {
            let busy = link.count_busy(now);
            link.stats.busy.store(busy, Ordering::Relaxed);
            let rx = link.stats.rx.load(Ordering::Relaxed);
            let tx = link.stats.tx.load(Ordering::Relaxed);
            let mut r = link.rates.lock().unwrap();
            // A tick can come late, so the real time since the last one counts.
            let elapsed = r
                .last_at
                .map(|at| now.saturating_duration_since(at))
                .filter(|e| !e.is_zero())
                .unwrap_or(Duration::from_secs(1));
            let per_second = |bytes: u64| (bytes as f64 / elapsed.as_secs_f64()) as u64;
            let sample = (
                per_second(rx.saturating_sub(r.last_rx)),
                per_second(tx.saturating_sub(r.last_tx)),
            );
            r.last_rx = rx;
            r.last_tx = tx;
            r.last_at = Some(now);
            r.rx_rate = smooth(r.rx_rate, sample.0, elapsed);
            r.tx_rate = smooth(r.tx_rate, sample.1, elapsed);
            r.history.push_back(sample);
            while r.history.len() > HISTORY_LEN {
                r.history.pop_front();
            }
            // Decays to about half in 25 s, so capacity estimates follow
            // a network that has slowed down.
            let peak = link.stats.peak_rx.load(Ordering::Relaxed);
            let decayed = peak - peak / 36;
            link.stats
                .peak_rx
                .store(decayed.max(sample.0), Ordering::Relaxed);
        }
    }

    #[cfg(test)]
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn refresh_with(&self, found: Vec<(String, LinkInfo)>) -> bool {
        self.list.write().unwrap().update(found)
    }

    #[cfg(test)]
    pub fn from_list(list: Vec<Arc<Link>>) -> Links {
        Links {
            list: RwLock::new(LinkList {
                links: list,
                policy: EgressPolicy::default(),
            }),
            default_if: AtomicU32::new(0),
            bypass_listed: AtomicBool::new(false),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn busy_counts_new_and_downloading_flows() {
        let link = Link::new("wifi".into(), test_info());
        let downloading = link.meter();
        let idle = link.meter();
        // Not ticked yet: both are new.
        assert_eq!(link.busy(), 2);

        let later = Instant::now() + FRESH;
        downloading.add_rx(BUSY_BYTES);
        idle.add_rx(100);
        link.stats
            .busy
            .store(link.count_busy(later), Ordering::Relaxed);
        assert_eq!(link.busy(), 1);

        drop(downloading);
        link.stats
            .busy
            .store(link.count_busy(later), Ordering::Relaxed);
        assert_eq!(link.busy(), 0);
        assert_eq!(link.meters.lock().unwrap().len(), 1);
    }

    #[test]
    fn shown_speed_is_steady_while_the_peak_stays_real() {
        let links = Links::from_list(vec![Arc::new(Link::new("wifi".into(), test_info()))]);
        let link = links.all()[0].clone();
        let mut now = Instant::now();
        let mut shown = Vec::new();
        // A download that arrives in bursts: 10 MB, nothing, 10 MB, nothing.
        for i in 0..20 {
            if i % 2 == 0 {
                link.stats.rx.fetch_add(10_000_000, Ordering::Relaxed);
            }
            links.tick(now);
            shown.push(link.rates.lock().unwrap().rx_rate);
            now += Duration::from_secs(1);
        }
        let settled = &shown[10..];
        assert!(settled.iter().all(|r| (3_000_000..7_000_000).contains(r)));
        // The balancer still sees what the network really reached.
        assert!(link.stats.peak_rx.load(Ordering::Relaxed) > 9_000_000);
    }

    #[test]
    fn a_late_tick_is_not_a_speed_spike() {
        let links = Links::from_list(vec![Arc::new(Link::new("wifi".into(), test_info()))]);
        let link = links.all()[0].clone();
        let start = Instant::now();
        links.tick(start);
        link.stats.rx.fetch_add(5_000_000, Ordering::Relaxed);
        links.tick(start + Duration::from_secs(5));
        assert_eq!(link.stats.peak_rx.load(Ordering::Relaxed), 1_000_000);
    }

    #[test]
    fn a_stopped_speed_reaches_zero() {
        let second = Duration::from_secs(1);
        let mut shown = 10_000_000;
        for _ in 0..25 {
            shown = smooth(shown, 0, second);
        }
        assert_eq!(shown, 0);
        // Nothing is left of the speed from before a sleep.
        assert_eq!(smooth(10_000_000, 0, Duration::from_secs(8 * 3600)), 0);
        // A slow but steady trickle still shows.
        assert!(smooth(0, 500, second) > 0);
    }

    fn test_info() -> LinkInfo {
        LinkInfo {
            if_index: 1,
            name: "Wi-Fi".into(),
            description: String::new(),
            kind: "wifi",
            ipv4: Some(Ipv4Addr::new(192, 168, 1, 2)),
            ipv6: Some(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            gateway: None,
            speed_bps: None,
            present: true,
        }
    }

    /// Prints what discovery sees on this machine. Run with
    /// `cargo test discovery -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn discovery_on_this_machine() {
        for (id, info) in discover() {
            println!("{id}\n  {info:?}");
        }
    }

    #[test]
    fn two_failures_take_a_link_down_and_success_restores_it() {
        let link = Link::new(
            "x".into(),
            LinkInfo {
                if_index: 1,
                name: "x".into(),
                description: String::new(),
                kind: "wifi",
                ipv4: Some(Ipv4Addr::new(192, 168, 1, 2)),
                ipv6: None,
                gateway: None,
                speed_bps: None,
                present: true,
            },
        );
        link.record_failure();
        assert!(link.usable());
        link.record_failure();
        assert!(!link.usable());
        link.record_success(Some(20));
        assert!(link.usable());
    }

    fn tunnel() -> Egress {
        Egress::Tunnel {
            if_index: 42,
            ipv4: Ipv4Addr::new(10, 9, 0, 2),
        }
    }

    #[test]
    fn tunnel_replaces_address_and_index() {
        let link = Link::new("wifi".into(), test_info());
        link.set_egress(tunnel());
        let info = link.egress_info();
        assert_eq!(info.if_index, 42);
        assert_eq!(info.ipv4, Some(Ipv4Addr::new(10, 9, 0, 2)));
        assert_eq!(info.ipv6, None);
        // The real card stays visible to status and the tunnel itself.
        assert_eq!(link.info().if_index, 1);
        assert_eq!(link.info().ipv4, Some(Ipv4Addr::new(192, 168, 1, 2)));
    }

    #[test]
    fn set_egress_resets_health() {
        let link = Link::new("wifi".into(), test_info());
        link.record_success(Some(10));
        link.set_ipv6_ok(true);
        link.set_egress(tunnel());
        let h = link.health.lock().unwrap();
        assert_eq!(h.state, HealthState::Unknown);
        assert!(h.latency_ms.is_none());
        assert!(!h.ipv6_ok);
    }

    #[test]
    fn epoch_grows_only_when_the_path_changes() {
        let link = Link::new("wifi".into(), test_info());
        let start = link.epoch();
        link.set_egress(Egress::Direct);
        assert_eq!(link.epoch(), start);
        link.set_egress(Egress::Blocked);
        let blocked = link.epoch();
        assert!(blocked > start);
        link.set_egress(Egress::Blocked);
        assert_eq!(link.epoch(), blocked);

        let existing = Arc::new(Link::new("wifi".into(), test_info()));
        let before = existing.epoch();
        let links = Links::from_list(vec![existing.clone()]);
        links.set_egress_policy(EgressPolicy::default());
        assert!(existing.epoch() > before);
    }

    #[test]
    fn set_egress_if_refuses_an_old_epoch() {
        let link = Link::new("wifi".into(), test_info());
        let (epoch, _) = link.egress_snapshot();
        let blocked = link
            .set_egress_if(epoch, Egress::Blocked)
            .expect("current epoch is accepted");
        assert!(blocked > epoch);
        assert_eq!(link.egress(), Egress::Blocked);
        assert_eq!(link.epoch(), blocked);
        let (snap_epoch, info) = link.egress_snapshot();
        assert_eq!(snap_epoch, blocked);
        assert!(info.ipv4.is_none());

        assert_eq!(link.set_egress_if(epoch, Egress::Direct), None);
        assert_eq!(link.egress(), Egress::Blocked);
        assert_eq!(link.epoch(), blocked);
        assert_eq!(link.set_egress_if(blocked, Egress::Blocked), Some(blocked));
    }

    #[test]
    fn new_links_take_the_default_egress() {
        let links = Links::default();
        links.set_egress_policy(EgressPolicy {
            default: Egress::Blocked,
            ..Default::default()
        });
        links
            .list
            .write()
            .unwrap()
            .update(vec![("wifi".into(), test_info())]);
        let link = links.get("wifi").unwrap();
        assert_eq!(link.egress(), Egress::Blocked);
        assert!(!link.usable());
        assert!(!link.carries_ipv6());
    }

    #[test]
    fn default_egress_applies_to_links_already_present() {
        let existing = Arc::new(Link::new("wifi".into(), test_info()));
        existing.record_success(Some(10));
        let links = Links::from_list(vec![existing.clone()]);
        links.set_egress_policy(EgressPolicy {
            default: Egress::Blocked,
            ..Default::default()
        });
        assert_eq!(existing.egress(), Egress::Blocked);
        assert!(!existing.usable());
        assert_eq!(existing.health.lock().unwrap().state, HealthState::Unknown);
    }

    #[test]
    fn a_new_policy_clears_vpn_notes() {
        let existing = Arc::new(Link::new("wifi".into(), test_info()));
        existing.set_vpn_note(VpnNote {
            config: Some("home".into()),
            error: Some("tunnel failed".into()),
        });
        let links = Links::from_list(vec![existing.clone()]);
        links.set_egress_policy(EgressPolicy {
            default: Egress::Direct,
            dns_needs_tunnel: true,
        });
        assert_eq!(existing.vpn_note(), VpnNote::default());
    }

    #[test]
    fn vpn_update_resets_a_blocked_link_when_its_path_inputs_change() {
        let existing = Arc::new(Link::new("wifi".into(), test_info()));
        let links = Links::from_list(vec![existing.clone()]);
        links.set_egress_policy(EgressPolicy {
            default: Egress::Blocked,
            dns_needs_tunnel: true,
        });
        existing.record_success(Some(10));
        let epoch = existing.epoch();
        let mut fresh = test_info();
        fresh.ipv4 = Some(Ipv4Addr::new(192, 168, 1, 9));
        links
            .list
            .write()
            .unwrap()
            .update(vec![("wifi".into(), fresh)]);
        assert!(existing.epoch() > epoch);
        assert_eq!(existing.egress(), Egress::Blocked);
        assert_eq!(existing.health.lock().unwrap().state, HealthState::Unknown);

        let epoch = existing.epoch();
        let mut fresh = test_info();
        fresh.if_index = 9;
        links
            .list
            .write()
            .unwrap()
            .update(vec![("wifi".into(), fresh)]);
        assert!(existing.epoch() > epoch);

        let epoch = existing.epoch();
        links.list.write().unwrap().update(vec![]);
        assert!(!existing.info().present);
        assert!(existing.epoch() > epoch);
    }

    #[test]
    fn without_vpn_mode_an_address_change_keeps_the_path() {
        let existing = Arc::new(Link::new("wifi".into(), test_info()));
        let links = Links::from_list(vec![existing.clone()]);
        existing.set_egress(tunnel());
        existing.record_success(Some(10));
        let epoch = existing.epoch();
        let mut fresh = test_info();
        fresh.ipv4 = Some(Ipv4Addr::new(192, 168, 1, 9));
        links
            .list
            .write()
            .unwrap()
            .update(vec![("wifi".into(), fresh)]);
        assert_eq!(existing.egress(), tunnel());
        assert_eq!(existing.epoch(), epoch);
        assert_eq!(existing.health.lock().unwrap().state, HealthState::Unknown);
    }

    #[test]
    fn an_ipv6_only_change_resets_health_but_keeps_the_path() {
        let existing = Arc::new(Link::new("wifi".into(), test_info()));
        let links = Links::from_list(vec![existing.clone()]);
        links.set_egress_policy(EgressPolicy {
            default: Egress::Blocked,
            dns_needs_tunnel: true,
        });
        existing.set_egress(tunnel());
        existing.record_success(Some(10));
        let epoch = existing.epoch();
        let mut fresh = test_info();
        fresh.ipv6 = None;
        links
            .list
            .write()
            .unwrap()
            .update(vec![("wifi".into(), fresh)]);
        assert_eq!(existing.egress(), tunnel());
        assert_eq!(existing.epoch(), epoch);
        assert_eq!(existing.health.lock().unwrap().state, HealthState::Unknown);
    }

    #[test]
    fn refresh_keeps_egress_when_the_address_changes() {
        let links = Links::default();
        links
            .list
            .write()
            .unwrap()
            .update(vec![("wifi".into(), test_info())]);
        let wifi = links.get("wifi").unwrap();
        wifi.set_egress(tunnel());
        let mut fresh = test_info();
        fresh.ipv4 = Some(Ipv4Addr::new(192, 168, 1, 9));
        links
            .list
            .write()
            .unwrap()
            .update(vec![("wifi".into(), fresh)]);
        assert_eq!(wifi.egress(), tunnel());
        assert_eq!(wifi.egress_info().if_index, 42);
        assert_eq!(wifi.egress_info().ipv4, Some(Ipv4Addr::new(10, 9, 0, 2)));
        assert_eq!(wifi.info().ipv4, Some(Ipv4Addr::new(192, 168, 1, 9)));
    }

    #[test]
    fn direct_snapshot_is_the_real_card_behind_the_vpn() {
        let link = Link::new("wifi".into(), test_info());
        link.set_egress(tunnel());
        let (epoch, info) = link.direct_snapshot();
        assert_eq!(epoch, link.direct_epoch());
        assert_eq!(info.if_index, 1);
        assert_eq!(info.ipv4, Some(Ipv4Addr::new(192, 168, 1, 2)));
        assert!(link.direct_usable());
    }

    #[test]
    fn direct_epoch_tracks_the_real_card_not_the_vpn() {
        let existing = Arc::new(Link::new("wifi".into(), test_info()));
        let links = Links::from_list(vec![existing.clone()]);
        links.set_egress_policy(EgressPolicy {
            default: Egress::Blocked,
            dns_needs_tunnel: true,
        });
        let epoch = existing.direct_epoch();
        assert!(existing.direct_usable());
        existing.record_direct_failure();
        existing.record_direct_failure();
        assert!(!existing.direct_usable());
        existing.set_egress(tunnel());
        assert_eq!(existing.direct_epoch(), epoch);
        assert!(!existing.direct_usable());
        links.set_egress_policy(EgressPolicy {
            default: Egress::Blocked,
            dns_needs_tunnel: true,
        });
        assert_eq!(existing.direct_epoch(), epoch);

        let mut fresh = test_info();
        fresh.ipv4 = Some(Ipv4Addr::new(192, 168, 1, 9));
        links
            .list
            .write()
            .unwrap()
            .update(vec![("wifi".into(), fresh)]);
        assert!(existing.direct_epoch() > epoch);
        assert!(existing.direct_usable());
        let epoch = existing.direct_epoch();

        let mut fresh = test_info();
        fresh.if_index = 9;
        links
            .list
            .write()
            .unwrap()
            .update(vec![("wifi".into(), fresh)]);
        assert!(existing.direct_epoch() > epoch);
        let epoch = existing.direct_epoch();

        links.list.write().unwrap().update(vec![]);
        assert!(existing.direct_epoch() > epoch);
        assert!(!existing.direct_usable());
    }

    #[test]
    fn a_direct_snapshot_never_mixes_two_addresses() {
        let link = Arc::new(Link::new("wifi".into(), test_info()));
        let links = Links::from_list(vec![link.clone()]);
        let done = Arc::new(AtomicBool::new(false));
        let readers: Vec<_> = (0..4)
            .map(|_| {
                let (link, done) = (link.clone(), done.clone());
                std::thread::spawn(move || {
                    let mut mixed = 0;
                    while !done.load(Ordering::Relaxed) {
                        let (epoch, info) = link.direct_snapshot();
                        let last = u64::from(info.ipv4.unwrap().octets()[3]);
                        mixed += u32::from(last != 2 + epoch % 2);
                    }
                    mixed
                })
            })
            .collect();
        for n in 1..=100_000u64 {
            let mut fresh = test_info();
            fresh.ipv4 = Some(Ipv4Addr::new(192, 168, 1, 2 + (n % 2) as u8));
            links.refresh_with(vec![("wifi".into(), fresh)]);
        }
        done.store(true, Ordering::Relaxed);
        let mixed: u32 = readers.into_iter().map(|r| r.join().unwrap()).sum();
        assert_eq!(mixed, 0);
    }

    #[test]
    fn direct_epoch_grows_without_vpn_mode_too() {
        let existing = Arc::new(Link::new("wifi".into(), test_info()));
        let links = Links::from_list(vec![existing.clone()]);
        let epoch = existing.direct_epoch();
        let mut fresh = test_info();
        fresh.ipv4 = Some(Ipv4Addr::new(192, 168, 1, 9));
        links
            .list
            .write()
            .unwrap()
            .update(vec![("wifi".into(), fresh)]);
        assert!(existing.direct_epoch() > epoch);
    }

    #[test]
    fn direct_usable_uses_normal_health_on_a_direct_link() {
        let link = Arc::new(Link::new("wifi".into(), test_info()));
        let links = Links::from_list(vec![link.clone()]);
        links.set_egress_policy(EgressPolicy {
            default: Egress::Direct,
            dns_needs_tunnel: true,
        });
        assert!(link.direct_usable());
        link.record_failure();
        link.record_failure();
        assert!(!link.direct_usable());
    }

    #[test]
    fn direct_usable_ignores_tunnel_health() {
        let link = Link::new("wifi".into(), test_info());
        link.set_egress(tunnel());
        link.record_failure();
        link.record_failure();
        assert_eq!(link.health.lock().unwrap().state, HealthState::Down);
        assert!(link.direct_usable());
        link.record_direct_failure();
        link.record_direct_failure();
        assert!(!link.direct_usable());
        link.record_success(Some(10));
        assert_eq!(link.health.lock().unwrap().state, HealthState::Up);
        assert!(!link.direct_usable());
        link.record_direct_success();
        assert!(link.direct_usable());
    }
}
