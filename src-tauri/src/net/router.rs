//! Turns "open a connection to X" into a socket on the right network, with
//! one retry on another network if the first one fails.

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

use tokio::net::{TcpStream, UdpSocket};

use super::balancer::{self, Candidate, Policy, Sticky};
use super::dial;
use super::links::{Egress, Link, Links, Meter};

/// Long enough for a slow mobile handshake, short enough that the app is
/// still waiting when the retry on another network answers.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// The first try plus one failover.
const ATTEMPTS: usize = 2;
const DNS_PORT: u16 = 53;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proto {
    Tcp,
    Udp,
}

/// Whether a flow goes through the VPN or straight out of the real network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Via {
    Vpn,
    Direct,
}

/// A flow counted against its link for as long as this is alive.
pub struct Lease {
    pub link: Arc<Link>,
    proto: Proto,
    epoch: u64,
    via: Via,
    meter: Arc<Meter>,
}

impl Lease {
    pub(crate) fn new(link: Arc<Link>, proto: Proto, epoch: u64, via: Via) -> Lease {
        counter(&link, proto).fetch_add(1, Ordering::Relaxed);
        link.stats.opened.fetch_add(1, Ordering::Relaxed);
        let meter = link.meter();
        Lease {
            link,
            proto,
            epoch,
            via,
            meter,
        }
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn via(&self) -> Via {
        self.via
    }

    pub fn count_rx(&self, n: u64) {
        self.link.stats.rx.fetch_add(n, Ordering::Relaxed);
        self.meter.add_rx(n);
    }

    pub fn count_tx(&self, n: u64) {
        self.link.stats.tx.fetch_add(n, Ordering::Relaxed);
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        counter(&self.link, self.proto).fetch_sub(1, Ordering::Relaxed);
    }
}

fn counter(link: &Link, proto: Proto) -> &AtomicU32 {
    match proto {
        Proto::Tcp => &link.stats.tcp_active,
        Proto::Udp => &link.stats.udp_active,
    }
}

pub struct Router {
    links: Arc<Links>,
    policy: RwLock<Policy>,
    sticky: Sticky,
    direct_sticky: Sticky,
    bypass_epoch: AtomicU64,
}

impl Router {
    pub fn new(links: Arc<Links>, policy: Policy) -> Router {
        links.set_bypass_listed(!policy.bypass.is_empty());
        Router {
            links,
            policy: RwLock::new(policy),
            sticky: Sticky::default(),
            direct_sticky: Sticky::default(),
            bypass_epoch: AtomicU64::new(0),
        }
    }

    pub fn set_policy(&self, policy: Policy) {
        let (was_sticky, bypass_changed) = {
            let current = self.policy.read().unwrap();
            (current.sticky, current.bypass != policy.bypass)
        };
        if was_sticky && !policy.sticky {
            self.sticky.clear();
            self.direct_sticky.clear();
        }
        self.links.set_bypass_listed(!policy.bypass.is_empty());
        *self.policy.write().unwrap() = policy;
        if bypass_changed {
            self.bypass_epoch.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn enabled(&self, link_id: &str) -> bool {
        self.policy.read().unwrap().link(link_id).enabled
    }

    pub fn bypass_epoch(&self) -> u64 {
        self.bypass_epoch.load(Ordering::Relaxed)
    }

    fn bypass_ready(&self, dest: SocketAddr) -> bool {
        dest.is_ipv4()
            && dest.port() != DNS_PORT
            && self.links.dns_needs_tunnel()
            && !self.policy.read().unwrap().bypass.is_empty()
    }

    pub fn needs_app_lookup(&self, dest: SocketAddr) -> bool {
        self.bypass_ready(dest)
    }

    pub fn via_for(&self, dest: SocketAddr, app: impl FnOnce() -> Option<String>) -> Via {
        if !self.bypass_ready(dest) {
            return Via::Vpn;
        }
        let Some(name) = app() else {
            return Via::Vpn;
        };
        if is_refused(&name) {
            return Via::Vpn;
        }
        let listed = self
            .policy
            .read()
            .unwrap()
            .bypass
            .iter()
            .any(|entry| entry.eq_ignore_ascii_case(&name));
        if listed {
            Via::Direct
        } else {
            Via::Vpn
        }
    }

    /// The best link for a flow to `dest`, skipping `exclude`. DNS may only
    /// leave through a tunnel when the policy says so.
    pub fn choose_dest(
        &self,
        dest: SocketAddr,
        sticky_key: Option<&str>,
        exclude: &[&str],
        via: Via,
    ) -> Option<Arc<Link>> {
        if via == Via::Direct && (dest.is_ipv6() || dest.port() == DNS_PORT) {
            return None;
        }
        let tunnel_only = dest.port() == DNS_PORT && self.links.dns_needs_tunnel();
        self.choose_from(dest.is_ipv6(), sticky_key, exclude, tunnel_only, via)
    }

    /// The best link for a new flow, skipping `exclude`. Sticky keys pin a
    /// site to the link it used before, while that link is still eligible.
    pub fn choose(
        &self,
        v6: bool,
        sticky_key: Option<&str>,
        exclude: &[&str],
    ) -> Option<Arc<Link>> {
        self.choose_from(v6, sticky_key, exclude, false, Via::Vpn)
    }

    fn choose_from(
        &self,
        v6: bool,
        sticky_key: Option<&str>,
        exclude: &[&str],
        tunnel_only: bool,
        via: Via,
    ) -> Option<Arc<Link>> {
        let direct = via == Via::Direct;
        let policy = self.policy.read().unwrap();
        if v6 && (direct || policy.block_ipv6) {
            return None;
        }
        let eligible: Vec<(Arc<Link>, u32)> = self
            .links
            .all()
            .into_iter()
            .filter(|l| !exclude.contains(&l.id.as_str()))
            .filter(|l| {
                if direct {
                    l.direct_usable()
                } else {
                    l.usable()
                }
            })
            .filter(|l| !tunnel_only || matches!(l.egress(), Egress::Tunnel { .. }))
            .filter(|l| {
                if v6 {
                    l.carries_ipv6()
                } else if direct {
                    true
                } else {
                    l.egress_info().ipv4.is_some()
                }
            })
            .filter_map(|l| {
                let p = policy.link(&l.id);
                p.enabled.then_some((l, p.weight))
            })
            .collect();

        let sticky = if direct {
            &self.direct_sticky
        } else {
            &self.sticky
        };
        let key = sticky_key.filter(|_| policy.sticky);
        if let Some(key) = key {
            if let Some(id) = sticky.get(key) {
                if let Some((link, _)) = eligible.iter().find(|(l, _)| l.id == id) {
                    return Some(link.clone());
                }
            }
        }

        let candidates: Vec<Candidate> = eligible
            .iter()
            .map(|(l, weight)| Candidate {
                id: &l.id,
                weight: *weight,
                busy: l.busy(),
                peak_rx: l.stats.peak_rx.load(Ordering::Relaxed),
            })
            .collect();
        let id = balancer::pick(&candidates, policy.adaptive)?;
        let link = eligible.iter().find(|(l, _)| l.id == id)?.0.clone();
        if let Some(key) = key {
            sticky.set(key, &link.id);
        }
        Some(link)
    }

    pub async fn connect_tcp(
        &self,
        dest: SocketAddr,
        sticky_key: Option<&str>,
        via: Via,
    ) -> io::Result<(Lease, TcpStream)> {
        let mut failed: Vec<String> = Vec::new();
        let mut last_err = no_link();
        for _ in 0..ATTEMPTS {
            let exclude: Vec<&str> = failed.iter().map(String::as_str).collect();
            let Some(link) = self.choose_dest(dest, sticky_key, &exclude, via) else {
                break;
            };
            let (epoch, info) = match via {
                Via::Vpn => link.egress_snapshot(),
                Via::Direct => link.direct_snapshot(),
            };
            let lease = Lease::new(link.clone(), Proto::Tcp, epoch, via);
            match dial::tcp(&info, dest, CONNECT_TIMEOUT).await {
                Ok(stream) => match opened_on_path(&link, via, epoch, lease, stream) {
                    Ok(connected) => return Ok(connected),
                    Err(err) => {
                        log::debug!("{dest} via {}: {err}", link.id);
                        last_err = err;
                    }
                },
                Err(err) => {
                    link.stats.failed.fetch_add(1, Ordering::Relaxed);
                    log::debug!("{dest} via {}: {err}", link.id);
                    last_err = err;
                    failed.push(link.id.clone());
                }
            }
        }
        Err(last_err)
    }

    pub fn bind_udp(
        &self,
        dest: SocketAddr,
        sticky_key: Option<&str>,
        via: Via,
    ) -> io::Result<(Lease, UdpSocket)> {
        let v6 = dest.is_ipv6();
        let mut failed: Vec<String> = Vec::new();
        let mut last_err = no_link();
        for _ in 0..ATTEMPTS {
            let exclude: Vec<&str> = failed.iter().map(String::as_str).collect();
            let Some(link) = self.choose_dest(dest, sticky_key, &exclude, via) else {
                break;
            };
            let (epoch, info) = match via {
                Via::Vpn => link.egress_snapshot(),
                Via::Direct => link.direct_snapshot(),
            };
            match dial::udp(&info, v6) {
                Ok(socket) => {
                    let lease = Lease::new(link.clone(), Proto::Udp, epoch, via);
                    match opened_on_path(&link, via, epoch, lease, socket) {
                        Ok(bound) => return Ok(bound),
                        Err(err) => {
                            log::debug!("udp {dest} via {}: {err}", link.id);
                            last_err = err;
                        }
                    }
                }
                Err(err) => {
                    link.stats.failed.fetch_add(1, Ordering::Relaxed);
                    last_err = err;
                    failed.push(link.id.clone());
                }
            }
        }
        Err(last_err)
    }
}

fn opened_on_path<T>(
    link: &Link,
    via: Via,
    epoch: u64,
    lease: Lease,
    socket: T,
) -> io::Result<(Lease, T)> {
    let current = match via {
        Via::Vpn => link.epoch(),
        Via::Direct => link.direct_epoch(),
    };
    if current != epoch {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "the network's path changed while connecting",
        ));
    }
    Ok((lease, socket))
}

fn own_program_name() -> Option<&'static str> {
    static OWN: OnceLock<Option<String>> = OnceLock::new();
    OWN.get_or_init(|| {
        std::env::current_exe()
            .ok()
            .and_then(|path| path.file_name()?.to_str().map(str::to_owned))
    })
    .as_deref()
}

pub(crate) fn is_refused(name: &str) -> bool {
    name.eq_ignore_ascii_case("svchost.exe")
        || name.eq_ignore_ascii_case("System")
        || name.eq_ignore_ascii_case("MultiPath.exe")
        || own_program_name().is_some_and(|own| name.eq_ignore_ascii_case(own))
}

fn no_link() -> io::Error {
    io::Error::new(io::ErrorKind::NetworkUnreachable, "no network is available")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::balancer::LinkPolicy;
    use crate::net::links::{Egress, EgressPolicy, LinkInfo};
    use std::cell::Cell;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn link(id: &str, v4: bool, v6: bool) -> Arc<Link> {
        let link = Arc::new(Link::new(
            id.into(),
            LinkInfo {
                if_index: 1,
                name: id.into(),
                description: String::new(),
                kind: "wifi",
                ipv4: v4.then_some(Ipv4Addr::new(192, 168, 1, 2)),
                ipv6: v6.then_some(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
                gateway: None,
                speed_bps: None,
                present: true,
            },
        ));
        link.set_ipv6_ok(v6);
        link
    }

    fn router(links: Vec<Arc<Link>>, policy: Policy) -> Router {
        Router::new(Arc::new(Links::from_list(links)), policy)
    }

    fn chosen(router: &Router, key: Option<&str>) -> Option<String> {
        router.choose(false, key, &[]).map(|l| l.id.clone())
    }

    #[test]
    fn spreads_flows_by_weight() {
        let mut policy = Policy::default();
        policy.links.insert(
            "a".into(),
            LinkPolicy {
                enabled: true,
                weight: 6,
            },
        );
        policy.links.insert(
            "b".into(),
            LinkPolicy {
                enabled: true,
                weight: 3,
            },
        );
        let r = router(vec![link("a", true, false), link("b", true, false)], policy);
        let mut leases = Vec::new();
        for _ in 0..9 {
            leases.push(Lease::new(
                r.choose(false, None, &[]).unwrap(),
                Proto::Tcp,
                0,
                Via::Vpn,
            ));
        }
        let on_a = leases.iter().filter(|l| l.link.id == "a").count();
        assert_eq!(on_a, 6);
    }

    #[test]
    fn leases_release_their_slot() {
        let a = link("a", true, false);
        let lease = Lease::new(a.clone(), Proto::Udp, a.epoch(), Via::Vpn);
        assert_eq!(a.stats.udp_active.load(Ordering::Relaxed), 1);
        drop(lease);
        assert_eq!(a.stats.udp_active.load(Ordering::Relaxed), 0);
        assert_eq!(a.stats.opened.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn skips_disabled_and_down_links() {
        let mut policy = Policy::default();
        policy.links.insert(
            "off".into(),
            LinkPolicy {
                enabled: false,
                weight: 10,
            },
        );
        let down = link("down", true, false);
        down.record_failure();
        down.record_failure();
        let r = router(
            vec![link("off", true, false), down, link("ok", true, false)],
            policy,
        );
        for _ in 0..5 {
            assert_eq!(chosen(&r, None).as_deref(), Some("ok"));
        }
    }

    #[test]
    fn nothing_usable_means_no_link() {
        let down = link("down", true, false);
        down.record_failure();
        down.record_failure();
        let r = router(vec![down], Policy::default());
        assert_eq!(chosen(&r, None), None);
    }

    #[test]
    fn needs_an_address_in_the_destination_family() {
        let r = router(
            vec![link("v4", true, false), link("v6", false, true)],
            Policy::default(),
        );
        assert_eq!(r.choose(true, None, &[]).unwrap().id, "v6");
        assert_eq!(r.choose(false, None, &[]).unwrap().id, "v4");
    }

    #[test]
    fn blocked_ipv6_has_no_link() {
        let policy = Policy {
            block_ipv6: true,
            ..Policy::default()
        };
        let r = router(vec![link("dual", true, true)], policy);
        assert!(r.choose(true, None, &[]).is_none());
        assert_eq!(r.choose(false, None, &[]).unwrap().id, "dual");
    }

    #[test]
    fn ipv6_needs_a_working_probe() {
        let stale = link("stale", true, true);
        stale.set_ipv6_ok(false);
        let r = router(vec![stale], Policy::default());
        assert!(r.choose(true, None, &[]).is_none());
        assert_eq!(r.choose(false, None, &[]).unwrap().id, "stale");
    }

    #[test]
    fn exclude_drives_failover() {
        let r = router(
            vec![link("a", true, false), link("b", true, false)],
            Policy::default(),
        );
        assert_eq!(r.choose(false, None, &["a"]).unwrap().id, "b");
        assert!(r.choose(false, None, &["a", "b"]).is_none());
    }

    #[test]
    fn sticky_keeps_a_site_on_one_link() {
        let policy = Policy {
            sticky: true,
            ..Policy::default()
        };
        let r = router(vec![link("a", true, false), link("b", true, false)], policy);
        let first = chosen(&r, Some("bank.example")).unwrap();
        let busy_link = r.links.get(&first).unwrap();
        let _busy = Lease::new(busy_link.clone(), Proto::Tcp, busy_link.epoch(), Via::Vpn);
        for _ in 0..5 {
            assert_eq!(
                chosen(&r, Some("bank.example")).as_deref(),
                Some(first.as_str())
            );
        }
        // Without a key the busier link is avoided as usual.
        assert_ne!(chosen(&r, None).as_deref(), Some(first.as_str()));
    }

    #[test]
    fn sticky_moves_when_its_link_goes_away() {
        let policy = Policy {
            sticky: true,
            ..Policy::default()
        };
        let r = router(vec![link("a", true, false), link("b", true, false)], policy);
        let first = chosen(&r, Some("site")).unwrap();
        let gone = r.links.get(&first).unwrap();
        gone.record_failure();
        gone.record_failure();
        let second = chosen(&r, Some("site")).unwrap();
        assert_ne!(first, second);
    }

    #[test]
    fn sticky_off_ignores_keys() {
        let r = router(
            vec![link("a", true, false), link("b", true, false)],
            Policy::default(),
        );
        let first = r.choose(false, Some("site"), &[]).unwrap();
        let _busy = Lease::new(first.clone(), Proto::Tcp, first.epoch(), Via::Vpn);
        assert_ne!(r.choose(false, Some("site"), &[]).unwrap().id, first.id);
    }

    #[test]
    fn enabled_follows_the_link_policy() {
        let mut policy = Policy::default();
        policy.links.insert(
            "off".into(),
            LinkPolicy {
                enabled: false,
                weight: 5,
            },
        );
        let r = router(
            vec![link("off", true, false), link("on", true, false)],
            policy,
        );
        assert!(!r.enabled("off"));
        assert!(r.enabled("on"));
    }

    #[test]
    fn blocked_link_is_never_chosen() {
        let blocked = link("blocked", true, true);
        blocked.set_egress(Egress::Blocked);
        let r = router(vec![blocked], Policy::default());
        assert!(r.choose(false, None, &[]).is_none());
        assert!(r.choose(true, None, &[]).is_none());
    }

    #[test]
    fn tunnel_is_chosen_for_ipv4_only() {
        let tunneled = link("tunnel", true, true);
        tunneled.set_egress(Egress::Tunnel {
            if_index: 42,
            ipv4: Ipv4Addr::new(10, 9, 0, 2),
        });
        tunneled.set_ipv6_ok(true);
        let r = router(vec![tunneled], Policy::default());
        assert_eq!(r.choose(false, None, &[]).unwrap().id, "tunnel");
        assert!(r.choose(true, None, &[]).is_none());
    }

    #[test]
    fn tunnel_offers_ipv4_on_an_ipv6_only_card() {
        let only6 = link("only6", false, true);
        only6.set_egress(Egress::Tunnel {
            if_index: 42,
            ipv4: Ipv4Addr::new(10, 9, 0, 2),
        });
        let r = router(vec![only6], Policy::default());
        assert_eq!(r.choose(false, None, &[]).unwrap().id, "only6");
    }

    fn tunnel_egress() -> Egress {
        Egress::Tunnel {
            if_index: 42,
            ipv4: Ipv4Addr::new(10, 9, 0, 2),
        }
    }

    fn dns_policy(dns_needs_tunnel: bool) -> EgressPolicy {
        EgressPolicy {
            default: Egress::Direct,
            dns_needs_tunnel,
        }
    }

    #[test]
    fn a_connection_opened_across_a_path_change_is_refused() {
        let a = link("a", true, false);
        let (epoch, _) = a.egress_snapshot();
        let lease = Lease::new(a.clone(), Proto::Tcp, epoch, Via::Vpn);
        a.set_egress(Egress::Blocked);
        let err = opened_on_path(&a, Via::Vpn, epoch, lease, ())
            .err()
            .expect("a dial across a path change must be refused");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
        assert_eq!(a.stats.failed.load(Ordering::Relaxed), 0);

        let (epoch, _) = a.egress_snapshot();
        let lease = Lease::new(a.clone(), Proto::Tcp, epoch, Via::Vpn);
        assert!(opened_on_path(&a, Via::Vpn, epoch, lease, ()).is_ok());
    }

    #[test]
    fn dns_only_uses_tunnels() {
        let r = router(
            vec![link("a", true, false), link("b", true, false)],
            Policy::default(),
        );
        r.links.set_egress_policy(dns_policy(true));
        let b = r.links.get("b").unwrap();
        b.set_egress(tunnel_egress());
        let leases: Vec<Lease> = (0..10)
            .map(|_| Lease::new(b.clone(), Proto::Udp, b.epoch(), Via::Vpn))
            .collect();
        let dns: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let https: SocketAddr = "1.1.1.1:443".parse().unwrap();
        for _ in 0..5 {
            assert_eq!(r.choose_dest(dns, None, &[], Via::Vpn).unwrap().id, "b");
        }
        for _ in 0..5 {
            assert_eq!(r.choose_dest(https, None, &[], Via::Vpn).unwrap().id, "a");
        }
        drop(leases);
    }

    #[test]
    fn dns_fails_without_a_tunnel() {
        let r = router(vec![link("a", true, false)], Policy::default());
        let dns: SocketAddr = "8.8.8.8:53".parse().unwrap();
        r.links.set_egress_policy(dns_policy(true));
        assert!(r.choose_dest(dns, None, &[], Via::Vpn).is_none());
        r.links.set_egress_policy(dns_policy(false));
        assert_eq!(r.choose_dest(dns, None, &[], Via::Vpn).unwrap().id, "a");
    }

    #[test]
    fn a_sticky_key_never_moves_dns_to_a_direct_link() {
        let policy = Policy {
            sticky: true,
            ..Policy::default()
        };
        let r = router(vec![link("a", true, false), link("b", true, false)], policy);
        r.links.set_egress_policy(dns_policy(true));
        let b = r.links.get("b").unwrap();
        b.set_egress(tunnel_egress());
        let _busy = Lease::new(b.clone(), Proto::Udp, b.epoch(), Via::Vpn);
        let dns: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let https: SocketAddr = "1.1.1.1:443".parse().unwrap();
        assert_eq!(
            r.choose_dest(https, Some("site"), &[], Via::Vpn)
                .unwrap()
                .id,
            "a"
        );
        for _ in 0..3 {
            assert_eq!(
                r.choose_dest(dns, Some("site"), &[], Via::Vpn).unwrap().id,
                "b"
            );
        }
    }

    fn bypass_policy(names: &[&str]) -> Policy {
        Policy {
            bypass: names.iter().map(|n| (*n).to_owned()).collect(),
            ..Policy::default()
        }
    }

    fn behind_vpn(links: Vec<Arc<Link>>, policy: Policy) -> Router {
        let r = router(links, policy);
        r.links.set_egress_policy(EgressPolicy {
            default: Egress::Blocked,
            dns_needs_tunnel: true,
        });
        r
    }

    #[test]
    fn only_listed_apps_skip_the_vpn() {
        let r = behind_vpn(
            vec![link("a", true, false)],
            bypass_policy(&["Discord.exe"]),
        );
        let dest: SocketAddr = "162.159.128.233:443".parse().unwrap();
        assert_eq!(r.via_for(dest, || Some("Discord.exe".into())), Via::Direct);
        assert_eq!(r.via_for(dest, || Some("dIsCoRd.ExE".into())), Via::Direct);
        assert_eq!(r.via_for(dest, || Some("chrome.exe".into())), Via::Vpn);
        assert_eq!(r.via_for(dest, || None), Via::Vpn);
    }

    #[test]
    fn dns_ipv6_and_unknown_apps_stay_in_the_vpn() {
        let r = behind_vpn(vec![link("a", true, true)], bypass_policy(&["Discord.exe"]));
        let dns: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let v6: SocketAddr = "[2606:4700:4700::1111]:443".parse().unwrap();
        let v4: SocketAddr = "1.1.1.1:443".parse().unwrap();
        assert_eq!(r.via_for(dns, || panic!("DNS asked for the app")), Via::Vpn);
        assert_eq!(r.via_for(v6, || panic!("IPv6 asked for the app")), Via::Vpn);
        assert_eq!(r.via_for(v4, || Some("unknown.exe".into())), Via::Vpn);
        assert_eq!(r.via_for(v4, || Some("Discord.exe".into())), Via::Direct);
    }

    #[test]
    fn an_empty_list_never_looks_up_the_app() {
        let empty = behind_vpn(vec![link("a", true, false)], Policy::default());
        let dest: SocketAddr = "1.1.1.1:443".parse().unwrap();
        let calls = Cell::new(0);
        assert_eq!(
            empty.via_for(dest, || {
                calls.set(calls.get() + 1);
                Some("Discord.exe".into())
            }),
            Via::Vpn
        );
        assert_eq!(calls.get(), 0);
        assert!(!empty.needs_app_lookup(dest));

        // Control: with a list, the app is looked up and can skip the VPN.
        let listed = behind_vpn(
            vec![link("a", true, false)],
            bypass_policy(&["Discord.exe"]),
        );
        assert!(listed.needs_app_lookup(dest));
        let calls = Cell::new(0);
        assert_eq!(
            listed.via_for(dest, || {
                calls.set(calls.get() + 1);
                Some("Discord.exe".into())
            }),
            Via::Direct
        );
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn system_and_multipath_names_cannot_skip_the_vpn() {
        let own = std::env::current_exe()
            .ok()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            .expect("test executable has a name");
        let policy = bypass_policy(&[
            "svchost.exe",
            "System",
            "MultiPath.exe",
            own.as_str(),
            "Discord.exe",
        ]);
        let r = behind_vpn(vec![link("a", true, false)], policy);
        let dest: SocketAddr = "1.1.1.1:443".parse().unwrap();
        for name in [
            "svchost.exe",
            "SVCHOST.EXE",
            "System",
            "system",
            "MultiPath.exe",
            "multipath.EXE",
            own.as_str(),
        ] {
            assert_eq!(
                r.via_for(dest, || Some(name.into())),
                Via::Vpn,
                "{name} skipped the VPN"
            );
        }
        assert_eq!(r.via_for(dest, || Some("Discord.exe".into())), Via::Direct);
    }

    #[test]
    fn relaxed_mode_counts_as_vpn_mode() {
        let r = router(
            vec![link("a", true, false)],
            bypass_policy(&["Discord.exe"]),
        );
        r.links.set_egress_policy(EgressPolicy {
            default: Egress::Direct,
            dns_needs_tunnel: true,
        });
        let dest: SocketAddr = "1.1.1.1:443".parse().unwrap();
        assert_eq!(r.via_for(dest, || Some("Discord.exe".into())), Via::Direct);

        let off = router(
            vec![link("a", true, false)],
            bypass_policy(&["Discord.exe"]),
        );
        assert_eq!(off.via_for(dest, || Some("Discord.exe".into())), Via::Vpn);
    }

    #[test]
    fn a_skipping_app_uses_a_blocked_network() {
        let a = link("a", true, false);
        let r = behind_vpn(vec![a.clone()], bypass_policy(&["Discord.exe"]));
        a.set_egress(Egress::Blocked);
        let dest: SocketAddr = "1.1.1.1:443".parse().unwrap();
        assert_eq!(r.via_for(dest, || Some("Discord.exe".into())), Via::Direct);
        assert!(r.choose_dest(dest, None, &[], Via::Vpn).is_none());
        assert_eq!(r.choose_dest(dest, None, &[], Via::Direct).unwrap().id, "a");
        assert!(a.direct_usable());
    }

    #[test]
    fn a_switched_off_network_carries_no_direct_flows() {
        let mut policy = bypass_policy(&["Discord.exe"]);
        policy.links.insert(
            "off".into(),
            LinkPolicy {
                enabled: false,
                weight: 5,
            },
        );
        let r = behind_vpn(
            vec![link("off", true, false), link("on", true, false)],
            policy,
        );
        let dest: SocketAddr = "1.1.1.1:443".parse().unwrap();
        assert_eq!(r.via_for(dest, || Some("Discord.exe".into())), Via::Direct);
        assert_eq!(
            r.choose_dest(dest, None, &[], Via::Direct).unwrap().id,
            "on"
        );
        assert!(r.choose_dest(dest, None, &["on"], Via::Direct).is_none());
    }

    #[test]
    fn direct_flows_have_their_own_sticky_keys() {
        let mut policy = bypass_policy(&["Discord.exe"]);
        policy.sticky = true;
        policy.links.insert(
            "a".into(),
            LinkPolicy {
                enabled: true,
                weight: 10,
            },
        );
        policy.links.insert(
            "b".into(),
            LinkPolicy {
                enabled: true,
                weight: 1,
            },
        );
        let r = behind_vpn(vec![link("a", true, false), link("b", true, false)], policy);
        let a = r.links.get("a").unwrap();
        let b = r.links.get("b").unwrap();
        a.set_egress(tunnel_egress());
        b.set_egress(tunnel_egress());
        let dest: SocketAddr = "1.1.1.1:443".parse().unwrap();
        assert_eq!(
            r.choose_dest(dest, Some("site"), &[], Via::Vpn).unwrap().id,
            "a"
        );

        let mut flip = bypass_policy(&["Discord.exe"]);
        flip.sticky = true;
        flip.links.insert(
            "a".into(),
            LinkPolicy {
                enabled: true,
                weight: 1,
            },
        );
        flip.links.insert(
            "b".into(),
            LinkPolicy {
                enabled: true,
                weight: 10,
            },
        );
        r.set_policy(flip);
        // The VPN keeps its sticky choice; direct flows start with their own.
        assert_eq!(
            r.choose_dest(dest, Some("site"), &[], Via::Vpn).unwrap().id,
            "a"
        );
        assert_eq!(
            r.choose_dest(dest, Some("site"), &[], Via::Direct)
                .unwrap()
                .id,
            "b"
        );

        let mut back = bypass_policy(&["Discord.exe"]);
        back.sticky = true;
        back.links.insert(
            "a".into(),
            LinkPolicy {
                enabled: true,
                weight: 10,
            },
        );
        back.links.insert(
            "b".into(),
            LinkPolicy {
                enabled: true,
                weight: 1,
            },
        );
        r.set_policy(back);
        assert_eq!(
            r.choose_dest(dest, Some("site"), &[], Via::Direct)
                .unwrap()
                .id,
            "b"
        );
        assert_eq!(
            r.choose_dest(dest, Some("site"), &[], Via::Vpn).unwrap().id,
            "a"
        );
    }
}
