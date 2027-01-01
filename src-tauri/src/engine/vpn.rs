//! WireGuard tunnels, matched to the active networks while MultiPath runs.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use boringtun::noise::Tunn;
use boringtun::x25519::{PublicKey, StaticSecret};
use tokio::sync::{mpsc, watch};
use tokio::task::{JoinHandle, JoinSet};
use tun::AbstractDevice;

use super::assign::{self, Inputs};
use super::{wintun_path, VPN_TUN_PREFIX};
use crate::net::dial;
use crate::net::links::{Egress, EgressPolicy, HealthState, Link, LinkInfo, Links, VpnNote};
use crate::net::router::Router;
use crate::net::wg::config::{parse, WgConfig};
use crate::net::wg::pump;
use crate::sys::{DnsGuard, DnsPermit, Route};

/// High enough that nothing routes through a tunnel unless pinned to it.
const ROUTE_METRIC: u32 = 9000;
const KEEPALIVE_S: u16 = 25;
const CHANNEL_CAPACITY: usize = 1024;
const PACKET_BUF: usize = 65_535;
const NETMASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 255);
/// A tunnel whose health is Down this long moves away from its config.
const FAILOVER_AFTER: Duration = Duration::from_secs(20);
/// A failed (network, config) pair is remembered this long.
const RETRY_AFTER: Duration = Duration::from_secs(5 * 60);
const TICK: Duration = Duration::from_secs(1);

#[derive(Clone, Debug, PartialEq)]
pub struct PoolConfig {
    pub name: String,
    pub path: PathBuf,
    pub modified: Option<SystemTime>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct VpnConfig {
    /// Best first; empty means VPN mode is off.
    pub configs: Vec<PoolConfig>,
    /// Link ids, best first; unlisted ones come last.
    pub networks: Vec<String>,
    pub relaxed: bool,
    /// A new value asks for a rematch.
    pub reorders: u64,
}

/// The `.conf` files in `dir`. A missing folder means VPN mode is off; any
/// other read error is an error so an unreadable folder never turns it off.
pub fn pool_configs(dir: &Path) -> io::Result<Vec<PoolConfig>> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(read_error(dir, err)),
    };
    let mut configs = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| read_error(dir, err))?;
        let path = entry.path();
        let is_conf = path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("conf"));
        if !is_conf
            || !entry
                .file_type()
                .map_err(|err| read_error(dir, err))?
                .is_file()
        {
            continue;
        }
        let Some(stem) = path.file_stem() else {
            continue;
        };
        let modified = entry.metadata().ok().and_then(|meta| meta.modified().ok());
        configs.push(PoolConfig {
            name: stem.to_string_lossy().into_owned(),
            path,
            modified,
        });
    }
    configs.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(configs)
}

fn read_error(dir: &Path, err: io::Error) -> io::Error {
    io::Error::new(
        err.kind(),
        format!("reading VPN configs in {}: {err}", dir.display()),
    )
}

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

struct StartRequest {
    config: PoolConfig,
    info: LinkInfo,
    adapter: String,
    index: u32,
}

struct Started<H> {
    if_index: u32,
    ipv4: Ipv4Addr,
    handle: H,
}

trait TunnelOps: Send + Sync + 'static {
    type Handle: Send + 'static;
    fn start(&self, request: StartRequest)
        -> BoxFuture<'static, io::Result<Started<Self::Handle>>>;
    fn stop(&self, handle: Self::Handle) -> BoxFuture<'static, ()>;
}

#[derive(Clone)]
struct RealTunnels {
    dns: Option<Arc<DnsGuard>>,
}

impl RealTunnels {
    fn new(dns: Option<Arc<DnsGuard>>) -> RealTunnels {
        RealTunnels { dns }
    }
}

struct RealTunnel {
    stop: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
    _route: Route,
    permit: Option<DnsPermit>,
    dns: Option<Arc<DnsGuard>>,
}

impl RealTunnel {
    async fn stop(mut self) {
        let _ = self.stop.send(true);
        for task in self.tasks.drain(..) {
            let _ = task.await;
        }
        if let (Some(dns), Some(permit)) = (self.dns.take(), self.permit.take()) {
            dns.revoke(permit);
        }
    }
}

impl Drop for RealTunnel {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
        for task in self.tasks.drain(..) {
            task.abort();
        }
        if let (Some(dns), Some(permit)) = (self.dns.take(), self.permit.take()) {
            dns.revoke(permit);
        }
    }
}

impl TunnelOps for RealTunnels {
    type Handle = RealTunnel;

    fn start(&self, request: StartRequest) -> BoxFuture<'static, io::Result<Started<RealTunnel>>> {
        let dns = self.dns.clone();
        Box::pin(async move { start_real(request, dns).await })
    }

    fn stop(&self, handle: RealTunnel) -> BoxFuture<'static, ()> {
        Box::pin(async move { handle.stop().await })
    }
}

async fn start_real(
    request: StartRequest,
    dns: Option<Arc<DnsGuard>>,
) -> io::Result<Started<RealTunnel>> {
    let StartRequest {
        config: pool,
        info,
        adapter,
        index,
    } = request;
    let wg = read_config(&pool.path)
        .map_err(|reason| io::Error::other(format!("Config error: {reason}")))?;
    let ipv4 = wg.address;
    let (stop, stop_rx) = watch::channel(false);
    let (if_index, route, tasks) = tunnel(&info, wg, adapter, index, stop_rx).await?;
    let permit = match &dns {
        Some(guard) => match guard.permit(if_index) {
            Ok(permit) => Some(permit),
            Err(err) => {
                for task in tasks {
                    task.abort();
                    let _ = task.await;
                }
                return Err(io::Error::other(format!(
                    "Couldn't allow DNS through the tunnel: {err}"
                )));
            }
        },
        None => None,
    };
    Ok(Started {
        if_index,
        ipv4,
        handle: RealTunnel {
            stop,
            tasks,
            _route: route,
            permit,
            dns,
        },
    })
}

pub struct Vpn {
    links: Option<Arc<Links>>,
    dns: Option<Arc<DnsGuard>>,
    stop: watch::Sender<bool>,
    config: watch::Sender<VpnConfig>,
    manager: Option<JoinHandle<()>>,
}

impl Vpn {
    fn new(links: &Arc<Links>, config: VpnConfig) -> Vpn {
        Vpn {
            links: Some(links.clone()),
            dns: None,
            stop: watch::channel(false).0,
            config: watch::channel(config).0,
            manager: None,
        }
    }

    /// Allows DNS through the MultiPath adapter's interface.
    pub fn permit_dns(&self, if_index: u32) -> io::Result<()> {
        match &self.dns {
            Some(dns) => dns.permit(if_index).map(|_| ()),
            None => Ok(()),
        }
    }

    pub fn set_config(&self, config: VpnConfig) {
        self.config.send_replace(config);
    }

    pub fn is_running(&self) -> bool {
        self.manager
            .as_ref()
            .is_some_and(|task| !task.is_finished())
    }

    /// Ends the manager, which stops all tunnels, then restores the policy.
    pub async fn stop(mut self) {
        let _ = self.stop.send(true);
        // Kept in `self` while waiting: if the caller gives up, `drop` aborts it.
        if let Some(task) = self.manager.as_mut() {
            let _ = task.await;
        }
        self.manager = None;
        self.restore();
        log::info!("VPN stopped");
    }

    fn restore(&mut self) {
        if let Some(links) = self.links.take() {
            links.set_egress_policy(EgressPolicy::default());
        }
        drop(self.dns.take());
    }
}

impl Drop for Vpn {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
        if let Some(task) = self.manager.take() {
            task.abort();
        }
        self.restore();
    }
}

pub async fn start(config: VpnConfig, links: &Arc<Links>, router: &Arc<Router>) -> io::Result<Vpn> {
    start_managed(
        config,
        links,
        router,
        || DnsGuard::block().map(Some),
        RealTunnels::new,
    )
    .await
}

async fn start_managed<O: TunnelOps>(
    config: VpnConfig,
    links: &Arc<Links>,
    router: &Arc<Router>,
    block_dns: impl FnOnce() -> io::Result<Option<DnsGuard>>,
    make_ops: impl FnOnce(Option<Arc<DnsGuard>>) -> O,
) -> io::Result<Vpn> {
    links.set_egress_policy(EgressPolicy {
        default: Egress::Blocked,
        dns_needs_tunnel: true,
    });
    let mut vpn = Vpn::new(links, config);
    let guard = block_dns()
        .map_err(|err| io::Error::new(err.kind(), format!("blocking DNS for VPN mode: {err}")))?
        .map(Arc::new);
    vpn.dns = guard.clone();
    let ops = make_ops(guard);
    let stop = vpn.stop.subscribe();
    let config_rx = vpn.config.subscribe();
    let manager = Manager::new(links.clone(), router.clone(), ops, config_rx, stop);
    vpn.manager = Some(tokio::spawn(manager.run()));
    Ok(vpn)
}

struct Running<H> {
    config: PoolConfig,
    handle: H,
    slot: u32,
    epoch: u64,
    down_since: Option<tokio::time::Instant>,
}

struct Manager<O: TunnelOps> {
    links: Arc<Links>,
    router: Arc<Router>,
    ops: Arc<O>,
    config_rx: watch::Receiver<VpnConfig>,
    stop: watch::Receiver<bool>,
    held: HashMap<String, String>,
    running: HashMap<String, Running<O::Handle>>,
    managed_epochs: HashMap<String, u64>,
    failed: HashMap<(String, String), tokio::time::Instant>,
    known_configs: HashMap<String, Option<SystemTime>>,
    last_reorders: Option<u64>,
    slots: HashSet<u32>,
    next_index: u32,
}

impl<O: TunnelOps> Manager<O> {
    fn new(
        links: Arc<Links>,
        router: Arc<Router>,
        ops: O,
        config_rx: watch::Receiver<VpnConfig>,
        stop: watch::Receiver<bool>,
    ) -> Manager<O> {
        Manager {
            links,
            router,
            ops: Arc::new(ops),
            config_rx,
            stop,
            held: HashMap::new(),
            running: HashMap::new(),
            managed_epochs: HashMap::new(),
            failed: HashMap::new(),
            known_configs: HashMap::new(),
            last_reorders: None,
            slots: HashSet::new(),
            next_index: 1,
        }
    }

    fn stopping(&self) -> bool {
        *self.stop.borrow()
    }

    async fn run(mut self) {
        loop {
            if self.stopping() {
                break;
            }
            let restart = self.pass().await;
            if self.stopping() {
                break;
            }
            if restart {
                continue;
            }
            tokio::select! {
                _ = tokio::time::sleep(TICK) => {}
                changed = self.config_rx.changed() => if changed.is_err() { break },
                changed = self.stop.changed() => if changed.is_err() { break },
            }
        }
        self.shutdown().await;
    }

    async fn shutdown(&mut self) {
        let mut tasks = JoinSet::new();
        for (_, run) in self.running.drain() {
            let ops = self.ops.clone();
            tasks.spawn(async move {
                ops.stop(run.handle).await;
            });
        }
        while tasks.join_next().await.is_some() {}
        self.slots.clear();
    }

    fn free_slot(&self) -> u32 {
        let mut slot = 0;
        while self.slots.contains(&slot) {
            slot += 1;
        }
        slot
    }

    async fn pass(&mut self) -> bool {
        if self.stopping() {
            return true;
        }
        let config = self.config_rx.borrow_and_update().clone();
        let now = tokio::time::Instant::now();

        let mut present_modified = HashMap::new();
        let mut replaced = HashSet::new();
        for cfg in &config.configs {
            if self.known_configs.get(&cfg.name) != Some(&cfg.modified) {
                self.failed.retain(|(_, name), _| name != &cfg.name);
                replaced.insert(cfg.name.clone());
            }
            present_modified.insert(cfg.name.clone(), cfg.modified);
        }
        self.failed
            .retain(|(_, name), _| present_modified.contains_key(name));
        self.failed
            .retain(|_, at| now.duration_since(*at) < RETRY_AFTER);
        self.known_configs = present_modified;

        let all_links = self.links.all();
        let mut active = Vec::new();
        for link in &all_links {
            if link.info().present && self.router.enabled(&link.id) {
                active.push(link.id.clone());
            }
        }
        let networks = assign::ordered(&config.networks, &active);
        let config_names: Vec<String> = config.configs.iter().map(|c| c.name.clone()).collect();

        for link in &all_links {
            if let Some(expected) = self.managed_epochs.get(&link.id).copied() {
                if link.epoch() != expected {
                    self.managed_epochs.remove(&link.id);
                    self.failed.retain(|(network, _), _| network != &link.id);
                }
            }
            if !active.contains(&link.id) {
                self.failed.retain(|(network, _), _| network != &link.id);
            }
        }

        let mut down_failed = Vec::new();
        let mut recovered = Vec::new();
        for (network, run) in self.running.iter_mut() {
            let Some(link) = all_links.iter().find(|l| &l.id == network) else {
                continue;
            };
            if link.epoch() != run.epoch {
                continue;
            }
            let health = link.health.lock().unwrap().state;
            if health == HealthState::Up {
                recovered.push((network.clone(), run.config.name.clone()));
            }
            if health == HealthState::Down {
                let since = *run.down_since.get_or_insert(now);
                if now.duration_since(since) >= FAILOVER_AFTER {
                    down_failed.push((network.clone(), run.config.name.clone()));
                }
            } else {
                run.down_since = None;
            }
        }
        for pair in &recovered {
            self.failed.remove(pair);
        }
        for (network, config_name) in down_failed {
            self.failed.insert((network, config_name), now);
        }

        let failing: HashSet<String> = networks
            .iter()
            .filter(|network| {
                self.held.get(*network).is_some_and(|name| {
                    self.failed
                        .contains_key(&((*network).clone(), name.clone()))
                })
            })
            .cloned()
            .collect();
        let failed_set: HashSet<(String, String)> = self.failed.keys().cloned().collect();
        let rematch = self.last_reorders != Some(config.reorders);
        let assigned = assign::assign(&Inputs {
            networks: &networks,
            configs: &config_names,
            held: &self.held,
            failing: &failing,
            failed: &failed_set,
            rematch,
        });
        self.last_reorders = Some(config.reorders);
        self.held = assigned.clone();

        for link in &all_links {
            let note = if active.contains(&link.id) {
                match assigned.get(&link.id) {
                    Some(name) => {
                        let old = link.vpn_note();
                        let error = if old.config.as_deref() == Some(name.as_str())
                            && !replaced.contains(name)
                        {
                            old.error
                        } else {
                            None
                        };
                        VpnNote {
                            config: Some(name.clone()),
                            error,
                        }
                    }
                    None => VpnNote::default(),
                }
            } else {
                VpnNote::default()
            };
            link.set_vpn_note(note);
        }

        let desired: HashMap<String, PoolConfig> = config
            .configs
            .iter()
            .map(|c| (c.name.clone(), c.clone()))
            .collect();

        let mut stop_list = Vec::new();
        for link in &all_links {
            let Some(run) = self.running.get(&link.id) else {
                continue;
            };
            let wanted = assigned.get(&link.id).and_then(|name| desired.get(name));
            let same = wanted.is_some_and(|wanted| same_config(&run.config, wanted));
            let current = link.epoch() == run.epoch;
            // A silent tunnel with no spare to move to keeps running: WireGuard
            // retries by itself, so it's back as soon as the network is.
            if !(same && current) {
                stop_list.push(link.id.clone());
            }
        }

        // Everything that may not send directly is blocked before anything slow.
        let may_send_directly =
            |id: &String| config.relaxed && active.contains(id) && !assigned.contains_key(id);
        for link in &all_links {
            let keeps_tunnel = self.running.contains_key(&link.id) && !stop_list.contains(&link.id);
            if keeps_tunnel || may_send_directly(&link.id) {
                continue;
            }
            if !self.set_path(link, Egress::Blocked) {
                return true;
            }
        }

        for network in stop_list {
            if self.stopping() {
                return true;
            }
            let Some(link) = all_links.iter().find(|l| l.id == network).cloned() else {
                if let Some(run) = self.running.remove(&network) {
                    let ops = self.ops.clone();
                    ops.stop(run.handle).await;
                    self.slots.remove(&run.slot);
                }
                continue;
            };
            let epoch = link.epoch();
            if self.stopping() {
                return true;
            }
            if let Some(new_epoch) = link.set_egress_if(epoch, Egress::Blocked) {
                self.managed_epochs.insert(network.clone(), new_epoch);
            }
            let Some(run) = self.running.remove(&network) else {
                continue;
            };
            let ops = self.ops.clone();
            ops.stop(run.handle).await;
            self.slots.remove(&run.slot);
            if self.stopping() || self.config_rx.has_changed().unwrap_or(false) {
                return true;
            }
        }

        for link in &all_links {
            if may_send_directly(&link.id) && !self.set_path(link, Egress::Direct) {
                return true;
            }
        }
        for network in &networks {
            if self.stopping() || self.config_rx.has_changed().unwrap_or(false) {
                return true;
            }
            let Some(name) = assigned.get(network).cloned() else {
                continue;
            };
            if self.running.contains_key(network) {
                continue;
            }
            let Some(pool) = desired.get(&name).cloned() else {
                continue;
            };
            if self.failed.contains_key(&(network.clone(), name.clone())) {
                continue;
            }
            let Some(link) = all_links.iter().find(|l| &l.id == network).cloned() else {
                continue;
            };

            link.set_vpn_note(VpnNote {
                config: Some(name.clone()),
                error: None,
            });
            let epoch = link.epoch();
            let info = link.info();
            if !info.present || !self.router.enabled(&link.id) {
                return true;
            }
            if self.stopping() || self.config_rx.has_changed().unwrap_or(false) {
                return true;
            }
            let slot = self.free_slot();
            self.slots.insert(slot);
            let index = self.next_index;
            self.next_index += 1;
            let request = StartRequest {
                config: pool.clone(),
                info,
                adapter: format!("{VPN_TUN_PREFIX}{slot}"),
                index,
            };
            let ops = self.ops.clone();
            let started = ops.start(request).await;
            match started {
                Err(err) => {
                    self.slots.remove(&slot);
                    if self.stopping() || self.config_rx.has_changed().unwrap_or(false) {
                        return true;
                    }
                    let reason = format!("Couldn't start the tunnel: {err}");
                    log::warn!("{}: {reason}", network);
                    self.failed
                        .insert((network.clone(), name.clone()), tokio::time::Instant::now());
                    link.set_vpn_note(VpnNote {
                        config: Some(name.clone()),
                        error: Some(reason),
                    });
                }
                Ok(Started {
                    if_index,
                    ipv4,
                    handle,
                }) => {
                    if self.stopping() {
                        let ops = self.ops.clone();
                        ops.stop(handle).await;
                        self.slots.remove(&slot);
                        return true;
                    }
                    let applied = link.set_egress_if(epoch, Egress::Tunnel { if_index, ipv4 });
                    if self.stopping() {
                        let ops = self.ops.clone();
                        ops.stop(handle).await;
                        self.slots.remove(&slot);
                        return true;
                    }
                    match applied {
                        Some(new_epoch) => {
                            self.managed_epochs.insert(network.clone(), new_epoch);
                            self.running.insert(
                                network.clone(),
                                Running {
                                    config: pool,
                                    handle,
                                    slot,
                                    epoch: new_epoch,
                                    down_since: None,
                                },
                            );
                            link.set_vpn_note(VpnNote {
                                config: Some(name.clone()),
                                error: None,
                            });
                            log::info!("{}: tunnel up on interface {if_index}", network);
                        }
                        None => {
                            let ops = self.ops.clone();
                            ops.stop(handle).await;
                            self.slots.remove(&slot);
                            return true;
                        }
                    }
                    if self.stopping() || self.config_rx.has_changed().unwrap_or(false) {
                        return true;
                    }
                }
            }
        }

        false
    }

    /// Sets a network's path and remembers its epoch. False once stopping.
    fn set_path(&mut self, link: &Link, egress: Egress) -> bool {
        // Read before the stop check: after a stop restores the policy, this
        // epoch is out of date and the change below is refused.
        let epoch = link.epoch();
        if self.stopping() {
            return false;
        }
        if link.egress() == egress && self.managed_epochs.get(&link.id) == Some(&epoch) {
            return true;
        }
        if let Some(epoch) = link.set_egress_if(epoch, egress) {
            self.managed_epochs.insert(link.id.clone(), epoch);
        }
        true
    }
}

fn same_config(a: &PoolConfig, b: &PoolConfig) -> bool {
    a.name == b.name && a.modified == b.modified
}

fn read_config(path: &Path) -> Result<WgConfig, String> {
    let text = fs::read_to_string(path).map_err(|err| format!("could not read: {err}"))?;
    parse(&text)
}

fn create_adapter(
    name: &str,
    address: Ipv4Addr,
    mtu: u16,
    wintun: PathBuf,
) -> io::Result<tun::Device> {
    let mut config = tun::Configuration::default();
    config
        .tun_name(name)
        .address(address)
        .netmask(NETMASK)
        .mtu(mtu)
        .up()
        .platform_config(move |p| p.wintun_file(wintun.into_os_string()));
    tun::create(&config).map_err(io::Error::other)
}

/// Creates the tunnel adapter, route, outer socket and pump, returning
/// everything that must stay alive for the tunnel to keep working.
async fn tunnel(
    info: &LinkInfo,
    config: WgConfig,
    adapter_name: String,
    index: u32,
    stop: watch::Receiver<bool>,
) -> io::Result<(u32, Route, Vec<JoinHandle<()>>)> {
    let wintun = wintun_path();
    let (address, mtu) = (config.address, config.mtu);
    let device =
        tokio::task::spawn_blocking(move || create_adapter(&adapter_name, address, mtu, wintun))
            .await
            .map_err(io::Error::other)??;
    let if_index = device.tun_index().map_err(io::Error::other)? as u32;
    let device = tun::AsyncDevice::new(device)?;
    let route =
        Route::add_with_metric(if_index, IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0, ROUTE_METRIC)?;
    // The encrypted socket leaves through the real card, never the tunnel.
    let socket = dial::udp(info, false)?;
    socket.connect(config.endpoint).await?;
    let tunn = Tunn::new(
        StaticSecret::from(config.private_key),
        PublicKey::from(config.peer_public_key),
        config.preshared_key,
        Some(KEEPALIVE_S),
        index,
        None,
    );
    let (to_pump, from_adapter) = mpsc::channel(CHANNEL_CAPACITY);
    let (to_adapter, from_pump) = mpsc::channel(CHANNEL_CAPACITY);
    let device = Arc::new(device);
    let tasks = vec![
        tokio::spawn(pump::run(
            tunn,
            socket,
            from_adapter,
            to_adapter,
            stop.clone(),
        )),
        tokio::spawn(read_adapter(device.clone(), to_pump, stop.clone())),
        tokio::spawn(write_adapter(device, from_pump, stop)),
    ];
    Ok((if_index, route, tasks))
}

// A cancelled Wintun read parks a blocking thread, so reads get their own task and only stop cancels one.
async fn read_adapter(
    device: Arc<tun::AsyncDevice>,
    to_pump: mpsc::Sender<Vec<u8>>,
    mut stop: watch::Receiver<bool>,
) {
    let mut buf = vec![0u8; PACKET_BUF];
    loop {
        let read = tokio::select! {
            _ = super::stopped(&mut stop) => break,
            read = device.recv(&mut buf) => read,
        };
        match read {
            Ok(len) => match to_pump.try_send(buf[..len].to_vec()) {
                Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => {}
                Err(mpsc::error::TrySendError::Closed(_)) => break,
            },
            Err(err) => {
                log::debug!("vpn adapter read failed: {err}");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }
}

// Writes get their own task too, so a slow adapter write never holds up reads.
async fn write_adapter(
    device: Arc<tun::AsyncDevice>,
    mut from_pump: mpsc::Receiver<Vec<u8>>,
    mut stop: watch::Receiver<bool>,
) {
    loop {
        let packet = tokio::select! {
            _ = super::stopped(&mut stop) => break,
            packet = from_pump.recv() => match packet {
                Some(packet) => packet,
                None => break,
            },
        };
        tokio::select! {
            _ = super::stopped(&mut stop) => break,
            result = device.send(&packet) => {
                // A transient write error must not end the tunnel task.
                if let Err(err) = result {
                    log::debug!("vpn adapter write failed: {err}");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::balancer::{LinkPolicy, Policy};
    use crate::net::links::{Egress, HealthState, Link, LinkInfo, Links};
    use crate::net::router::Router;
    use std::collections::{HashMap, HashSet};
    use std::fs;
    use std::net::Ipv4Addr;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, UNIX_EPOCH};
    use tokio::sync::Notify;

    fn temp_dir(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("multipath-vpn-{}-{name}", std::process::id()))
    }

    fn test_info(name: &str, index: u32, ipv4: Ipv4Addr, present: bool) -> LinkInfo {
        LinkInfo {
            if_index: index,
            name: name.into(),
            description: String::new(),
            kind: "wifi",
            ipv4: Some(ipv4),
            ipv6: None,
            gateway: None,
            speed_bps: None,
            present,
        }
    }

    fn test_links(names: &[&str]) -> Arc<Links> {
        let list = names
            .iter()
            .enumerate()
            .map(|(i, name)| {
                Arc::new(Link::new(
                    (*name).into(),
                    test_info(
                        name,
                        i as u32 + 1,
                        Ipv4Addr::new(192, 168, 1, (i + 2) as u8),
                        true,
                    ),
                ))
            })
            .collect();
        Arc::new(Links::from_list(list))
    }

    fn found(entries: &[(&str, u32, Ipv4Addr, bool)]) -> Vec<(String, LinkInfo)> {
        entries
            .iter()
            .map(|(name, index, ipv4, present)| {
                ((*name).to_owned(), test_info(name, *index, *ipv4, *present))
            })
            .collect()
    }

    fn test_configs(names: &[&str]) -> Vec<PoolConfig> {
        names
            .iter()
            .enumerate()
            .map(|(i, name)| PoolConfig {
                name: (*name).into(),
                path: PathBuf::from(format!("{name}.conf")),
                modified: Some(UNIX_EPOCH + Duration::from_secs(i as u64 + 1)),
            })
            .collect()
    }

    fn vpn_config(networks: &[&str], configs: &[&str], relaxed: bool) -> VpnConfig {
        VpnConfig {
            configs: test_configs(configs),
            networks: networks.iter().map(|s| (*s).to_owned()).collect(),
            relaxed,
            reorders: 0,
        }
    }

    fn router(links: &Arc<Links>) -> Arc<Router> {
        Arc::new(Router::new(links.clone(), Policy::default()))
    }

    fn disable(router: &Router, id: &str) {
        let mut policy = Policy::default();
        policy.links.insert(
            id.to_owned(),
            LinkPolicy {
                enabled: false,
                weight: 5,
            },
        );
        router.set_policy(policy);
    }

    async fn wait_until(mut cond: impl FnMut() -> bool) {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if cond() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("condition was not reached");
    }

    #[derive(Clone)]
    struct Gate {
        entered: Arc<Notify>,
        release: Arc<Notify>,
    }

    impl Gate {
        async fn enter(&self) {
            self.entered.notified().await;
        }

        fn release(&self) {
            self.release.notify_one();
        }
    }

    #[derive(Clone, Default)]
    struct Fake {
        state: Arc<FakeState>,
    }

    #[derive(Default)]
    struct FakeState {
        inner: Mutex<FakeInner>,
        start_gates: Mutex<HashMap<String, Gate>>,
        stop_gates: Mutex<HashMap<String, Gate>>,
        panics: Mutex<HashSet<String>>,
    }

    #[derive(Default)]
    struct FakeInner {
        active: HashSet<String>,
        stopping: HashSet<String>,
        starts: Vec<StartRecord>,
        stop_starts: Vec<String>,
        stops: Vec<String>,
        violations: Vec<String>,
        fail: HashSet<String>,
        next_if: u32,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct StartRecord {
        network: String,
        config: String,
        adapter: String,
        index: u32,
    }

    struct FakeTunnel {
        name: String,
    }

    impl Fake {
        fn new() -> Fake {
            Fake::default()
        }

        fn gate_start(&self, config: &str) -> Gate {
            let gate = Gate {
                entered: Arc::new(Notify::new()),
                release: Arc::new(Notify::new()),
            };
            self.state
                .start_gates
                .lock()
                .unwrap()
                .insert(config.to_owned(), gate.clone());
            gate
        }

        fn gate_stop(&self, config: &str) -> Gate {
            let gate = Gate {
                entered: Arc::new(Notify::new()),
                release: Arc::new(Notify::new()),
            };
            self.state
                .stop_gates
                .lock()
                .unwrap()
                .insert(config.to_owned(), gate.clone());
            gate
        }

        fn fail_start(&self, config: &str) {
            self.state
                .inner
                .lock()
                .unwrap()
                .fail
                .insert(config.to_owned());
        }

        fn unfail_start(&self, config: &str) {
            self.state.inner.lock().unwrap().fail.remove(config);
        }

        fn panic_start(&self, config: &str) {
            self.state.panics.lock().unwrap().insert(config.to_owned());
        }

        fn starts(&self) -> Vec<StartRecord> {
            self.state.inner.lock().unwrap().starts.clone()
        }

        fn starts_of(&self, config: &str) -> usize {
            self.starts().iter().filter(|s| s.config == config).count()
        }

        fn start_on(&self, network: &str, config: &str) -> usize {
            self.starts()
                .iter()
                .filter(|s| s.network == network && s.config == config)
                .count()
        }

        fn stop_starts(&self) -> Vec<String> {
            self.state.inner.lock().unwrap().stop_starts.clone()
        }

        fn stops(&self) -> Vec<String> {
            self.state.inner.lock().unwrap().stops.clone()
        }

        fn active(&self) -> HashSet<String> {
            self.state.inner.lock().unwrap().active.clone()
        }

        fn violations(&self) -> Vec<String> {
            self.state.inner.lock().unwrap().violations.clone()
        }
    }

    impl TunnelOps for Fake {
        type Handle = FakeTunnel;

        fn start(
            &self,
            request: StartRequest,
        ) -> BoxFuture<'static, io::Result<Started<Self::Handle>>> {
            let state = self.state.clone();
            Box::pin(async move {
                let name = request.config.name.clone();
                let gate = state.start_gates.lock().unwrap().remove(&name);
                if let Some(gate) = gate {
                    gate.entered.notify_one();
                    gate.release.notified().await;
                }
                if state.panics.lock().unwrap().contains(&name) {
                    panic!("fake tunnel panic");
                }
                let mut inner = state.inner.lock().unwrap();
                inner.starts.push(StartRecord {
                    network: request.info.name.clone(),
                    config: name.clone(),
                    adapter: request.adapter.clone(),
                    index: request.index,
                });
                if inner.fail.contains(&name) {
                    return Err(io::Error::other("fake tunnel failed"));
                }
                if inner.active.contains(&name) || inner.stopping.contains(&name) {
                    inner
                        .violations
                        .push(format!("{name} started while still running or stopping"));
                }
                inner.active.insert(name.clone());
                inner.next_if += 1;
                let if_index = inner.next_if;
                Ok(Started {
                    if_index,
                    ipv4: Ipv4Addr::new(10, 99, 0, if_index as u8),
                    handle: FakeTunnel { name },
                })
            })
        }

        fn stop(&self, handle: Self::Handle) -> BoxFuture<'static, ()> {
            let state = self.state.clone();
            Box::pin(async move {
                let name = handle.name;
                {
                    let mut inner = state.inner.lock().unwrap();
                    inner.stop_starts.push(name.clone());
                    inner.stopping.insert(name.clone());
                }
                let gate = state.stop_gates.lock().unwrap().remove(&name);
                if let Some(gate) = gate {
                    gate.entered.notify_one();
                    gate.release.notified().await;
                }
                let mut inner = state.inner.lock().unwrap();
                inner.stopping.remove(&name);
                inner.active.remove(&name);
                inner.stops.push(name);
            })
        }
    }

    async fn start_fake(
        config: VpnConfig,
        links: &Arc<Links>,
        router: &Arc<Router>,
        fake: &Fake,
    ) -> Vpn {
        start_managed(config, links, router, || Ok(None), |_| fake.clone())
            .await
            .unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn swapping_a_network_leaves_the_others_alone() {
        let links = test_links(&["A", "B"]);
        let router = router(&links);
        let fake = Fake::new();
        let vpn = start_fake(
            vpn_config(&["A", "B"], &["c1", "c2"], false),
            &links,
            &router,
            &fake,
        )
        .await;
        wait_until(|| fake.active().contains("c1") && fake.active().contains("c2")).await;
        let a = links.get("A").unwrap();
        let a_epoch = a.epoch();
        assert_eq!(fake.start_on("A", "c1"), 1);

        links.refresh_with(found(&[
            ("A", 1, Ipv4Addr::new(192, 168, 1, 2), true),
            ("C", 3, Ipv4Addr::new(192, 168, 1, 4), true),
        ]));
        wait_until(|| fake.start_on("C", "c2") == 1).await;
        assert_eq!(a.epoch(), a_epoch);
        assert_eq!(fake.start_on("A", "c1"), 1);
        assert!(!fake.stop_starts().contains(&"c1".to_owned()));
        assert!(fake.stops().contains(&"c2".to_owned()));
        assert!(fake.violations().is_empty(), "{:?}", fake.violations());
        vpn.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_network_that_leaves_while_starting_frees_its_config() {
        let links = test_links(&["A", "B"]);
        let router = router(&links);
        let fake = Fake::new();
        let gate = fake.gate_start("c1");
        let vpn = start_fake(
            vpn_config(&["A", "B"], &["c1"], false),
            &links,
            &router,
            &fake,
        )
        .await;
        gate.enter().await;
        links.refresh_with(found(&[("B", 2, Ipv4Addr::new(192, 168, 1, 3), true)]));
        gate.release();

        wait_until(|| fake.start_on("B", "c1") == 1 && fake.active().contains("c1")).await;
        assert_eq!(fake.start_on("A", "c1"), 1);
        assert_eq!(fake.stops().iter().filter(|name| *name == "c1").count(), 1);
        assert_eq!(links.get("A").unwrap().egress(), Egress::Blocked);
        assert!(fake.violations().is_empty(), "{:?}", fake.violations());
        vpn.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn relaxed_never_sends_a_new_network_directly_while_a_spare_exists() {
        let links = test_links(&["A"]);
        let router = router(&links);
        let fake = Fake::new();
        let vpn = start_fake(
            vpn_config(&["A", "B"], &["c1", "c2"], true),
            &links,
            &router,
            &fake,
        )
        .await;
        wait_until(|| fake.active().contains("c1")).await;

        let gate = fake.gate_start("c2");
        links.refresh_with(found(&[
            ("A", 1, Ipv4Addr::new(192, 168, 1, 2), true),
            ("B", 2, Ipv4Addr::new(192, 168, 1, 3), true),
        ]));
        let b = links.get("B").unwrap();
        assert_eq!(b.egress(), Egress::Blocked);
        gate.enter().await;
        assert_eq!(b.egress(), Egress::Blocked);
        gate.release();

        wait_until(|| fake.start_on("B", "c2") == 1 && fake.active().contains("c2")).await;
        assert!(matches!(b.egress(), Egress::Tunnel { .. }));
        assert!(fake.violations().is_empty(), "{:?}", fake.violations());
        vpn.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_direct_network_is_blocked_before_its_tunnel_starts() {
        let links = test_links(&["A", "B"]);
        let router = router(&links);
        let fake = Fake::new();
        let vpn = start_fake(
            vpn_config(&["A", "B"], &["c1"], true),
            &links,
            &router,
            &fake,
        )
        .await;
        let b = links.get("B").unwrap();
        wait_until(|| fake.active().contains("c1") && b.egress() == Egress::Direct).await;
        assert_eq!(fake.starts()[0].network, "A");

        let gate = fake.gate_start("c1");
        let mut cfg = vpn_config(&["B", "A"], &["c1"], true);
        cfg.reorders = 1;
        vpn.set_config(cfg);
        gate.enter().await;
        assert_eq!(b.egress(), Egress::Blocked);
        gate.release();

        wait_until(|| fake.start_on("B", "c1") == 1 && matches!(b.egress(), Egress::Tunnel { .. }))
            .await;
        assert_eq!(fake.start_on("A", "c1"), 1);
        assert!(fake.violations().is_empty(), "{:?}", fake.violations());
        vpn.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn an_address_change_restarts_only_that_tunnel() {
        let links = test_links(&["A", "B"]);
        let router = router(&links);
        let fake = Fake::new();
        let vpn = start_fake(
            vpn_config(&["A", "B"], &["c1", "c2"], false),
            &links,
            &router,
            &fake,
        )
        .await;
        wait_until(|| fake.active().contains("c1") && fake.active().contains("c2")).await;
        let a = links.get("A").unwrap();
        let b = links.get("B").unwrap();
        let a_epoch = a.epoch();
        let b_epoch = b.epoch();

        links.refresh_with(found(&[
            ("A", 1, Ipv4Addr::new(192, 168, 1, 9), true),
            ("B", 2, Ipv4Addr::new(192, 168, 1, 3), true),
        ]));
        wait_until(|| fake.start_on("A", "c1") == 2 && fake.active().contains("c1")).await;
        assert!(a.epoch() > a_epoch);
        assert!(matches!(a.egress(), Egress::Tunnel { .. }));
        assert_eq!(b.epoch(), b_epoch);
        assert_eq!(fake.start_on("B", "c2"), 1);
        assert!(!fake.stop_starts().contains(&"c2".to_owned()));
        assert_eq!(fake.stops().iter().filter(|name| *name == "c1").count(), 1);
        assert!(fake.violations().is_empty(), "{:?}", fake.violations());
        vpn.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_config_moves_to_a_spare_after_20_seconds() {
        let links = test_links(&["A"]);
        let router = router(&links);
        let fake = Fake::new();
        let vpn = start_fake(
            vpn_config(&["A"], &["c1", "c2"], false),
            &links,
            &router,
            &fake,
        )
        .await;
        wait_until(|| fake.active().contains("c1")).await;
        let a = links.get("A").unwrap();
        a.record_failure();
        a.record_failure();
        assert_eq!(a.health.lock().unwrap().state, HealthState::Down);

        tokio::time::sleep(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_secs(18)).await;
        tokio::task::yield_now().await;
        assert_eq!(fake.start_on("A", "c2"), 0);
        assert!(fake.active().contains("c1"));

        tokio::time::sleep(Duration::from_secs(2)).await;
        wait_until(|| fake.start_on("A", "c2") == 1 && fake.active().contains("c2")).await;
        assert_eq!(fake.stops().iter().filter(|name| *name == "c1").count(), 1);
        assert!(fake.violations().is_empty(), "{:?}", fake.violations());
        vpn.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_stop_that_takes_too_long_still_ends_the_manager() {
        let links = test_links(&["A"]);
        let router = router(&links);
        let fake = Fake::new();
        let vpn = start_fake(vpn_config(&["A"], &["c1"], false), &links, &router, &fake).await;
        wait_until(|| fake.active().contains("c1")).await;
        let _never_released = fake.gate_stop("c1");
        let stopped = tokio::time::timeout(Duration::from_secs(5), vpn.stop()).await;
        assert!(stopped.is_err());
        // The manager's share of the tunnels, and so of the DNS block, is gone.
        wait_until(|| Arc::strong_count(&fake.state) == 1).await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_config_without_a_spare_keeps_its_tunnel() {
        let links = test_links(&["A"]);
        let router = router(&links);
        let fake = Fake::new();
        let vpn = start_fake(vpn_config(&["A"], &["c1"], false), &links, &router, &fake).await;
        wait_until(|| fake.active().contains("c1")).await;
        let a = links.get("A").unwrap();
        let epoch = a.epoch();
        a.record_failure();
        a.record_failure();
        for _ in 0..60 {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        // WireGuard keeps trying by itself, so the tunnel must still be there
        // when the network comes back.
        assert!(fake.stop_starts().is_empty());
        assert_eq!(a.epoch(), epoch);

        a.record_success(Some(10));
        tokio::time::sleep(Duration::from_secs(2)).await;
        vpn.set_config(vpn_config(&["A"], &["c1", "c2"], false));
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(
            fake.starts_of("c2"),
            0,
            "a recovered tunnel moved to a spare"
        );
        assert_eq!(a.epoch(), epoch);
        vpn.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn lockdown_blocks_networks_before_any_tunnel_starts() {
        let links = test_links(&["A", "B"]);
        let router = router(&links);
        let fake = Fake::new();
        let mut cfg = vpn_config(&["A", "B"], &["c1"], true);
        let vpn = start_fake(cfg.clone(), &links, &router, &fake).await;
        let b = links.get("B").unwrap();
        wait_until(|| fake.active().contains("c1") && b.egress() == Egress::Direct).await;

        let stop_gate = fake.gate_stop("c1");
        cfg.relaxed = false;
        cfg.configs[0].modified = Some(UNIX_EPOCH + Duration::from_secs(99));
        vpn.set_config(cfg);
        stop_gate.enter().await;
        assert_eq!(b.egress(), Egress::Blocked);
        stop_gate.release();
        wait_until(|| fake.start_on("A", "c1") == 2).await;
        vpn.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_dead_network_doesnt_cycle_through_spares() {
        let links = test_links(&["A"]);
        let router = router(&links);
        let fake = Fake::new();
        for name in ["c1", "c2", "c3"] {
            fake.fail_start(name);
        }
        let vpn = start_fake(
            vpn_config(&["A"], &["c1", "c2", "c3"], false),
            &links,
            &router,
            &fake,
        )
        .await;
        wait_until(|| fake.starts_of("c3") == 1).await;
        let a = links.get("A").unwrap();
        wait_until(|| a.vpn_note().error.is_some()).await;
        assert_eq!(fake.starts().len(), 3);
        assert_eq!(a.egress(), Egress::Blocked);
        assert_eq!(a.vpn_note().config.as_deref(), Some("c3"));

        for _ in 0..120 {
            tokio::time::sleep(Duration::from_secs(1)).await;
            tokio::task::yield_now().await;
        }
        assert_eq!(fake.starts().len(), 3);

        tokio::time::advance(Duration::from_secs(200)).await;
        wait_until(|| fake.starts().len() > 3).await;
        for _ in 0..5 {
            tokio::time::sleep(Duration::from_secs(1)).await;
            tokio::task::yield_now().await;
        }
        let after = fake.starts().len();
        assert!(after <= 6, "too many retries: {after}");
        assert!(fake.violations().is_empty(), "{:?}", fake.violations());
        vpn.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_replaced_file_restarts_its_tunnel() {
        let links = test_links(&["A"]);
        let router = router(&links);
        let fake = Fake::new();
        let mut cfg = vpn_config(&["A"], &["c1"], false);
        let vpn = start_fake(cfg.clone(), &links, &router, &fake).await;
        wait_until(|| fake.active().contains("c1")).await;
        let a = links.get("A").unwrap();
        let epoch = a.epoch();

        cfg.configs[0].modified = Some(UNIX_EPOCH + Duration::from_secs(99));
        vpn.set_config(cfg);
        wait_until(|| fake.start_on("A", "c1") == 2 && fake.active().contains("c1")).await;
        assert_eq!(
            fake.stop_starts()
                .iter()
                .filter(|name| *name == "c1")
                .count(),
            1
        );
        assert_ne!(a.epoch(), epoch);
        assert!(fake.violations().is_empty(), "{:?}", fake.violations());
        vpn.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_replaced_file_clears_its_failed_pairs() {
        let links = test_links(&["A"]);
        let router = router(&links);
        let fake = Fake::new();
        fake.fail_start("c1");
        let mut cfg = vpn_config(&["A"], &["c1"], false);
        let vpn = start_fake(cfg.clone(), &links, &router, &fake).await;
        let a = links.get("A").unwrap();
        wait_until(|| a.vpn_note().error.is_some()).await;
        assert_eq!(fake.starts_of("c1"), 1);

        fake.unfail_start("c1");
        cfg.configs[0].modified = Some(UNIX_EPOCH + Duration::from_secs(99));
        vpn.set_config(cfg);
        wait_until(|| fake.starts_of("c1") == 2 && fake.active().contains("c1")).await;
        assert!(a.vpn_note().error.is_none());
        assert!(fake.violations().is_empty(), "{:?}", fake.violations());
        vpn.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_key_never_runs_twice() {
        let links = test_links(&["A", "B"]);
        let router = router(&links);
        let fake = Fake::new();
        let vpn = start_fake(
            vpn_config(&["A", "B"], &["c1"], false),
            &links,
            &router,
            &fake,
        )
        .await;
        wait_until(|| fake.active().contains("c1")).await;
        assert_eq!(fake.start_on("A", "c1"), 1);

        let stop_gate = fake.gate_stop("c1");
        let mut cfg = vpn_config(&["B", "A"], &["c1"], false);
        cfg.reorders = 1;
        vpn.set_config(cfg);
        stop_gate.enter().await;
        assert_eq!(fake.start_on("B", "c1"), 0);
        assert!(fake.active().contains("c1"));
        stop_gate.release();

        wait_until(|| fake.start_on("B", "c1") == 1 && fake.active().contains("c1")).await;
        let record = fake
            .starts()
            .into_iter()
            .find(|s| s.network == "B" && s.config == "c1")
            .unwrap();
        assert_eq!(record.adapter, format!("{VPN_TUN_PREFIX}0"));
        assert_eq!(record.index, 2);
        assert!(fake.violations().is_empty(), "{:?}", fake.violations());
        vpn.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn changing_the_mode_touches_only_networks_without_a_config() {
        let links = test_links(&["A", "B"]);
        let router = router(&links);
        let fake = Fake::new();
        let vpn = start_fake(
            vpn_config(&["A", "B"], &["c1"], true),
            &links,
            &router,
            &fake,
        )
        .await;
        let a = links.get("A").unwrap();
        let b = links.get("B").unwrap();
        wait_until(|| fake.active().contains("c1") && b.egress() == Egress::Direct).await;
        let a_epoch = a.epoch();

        vpn.set_config(vpn_config(&["A", "B"], &["c1"], false));
        wait_until(|| b.egress() == Egress::Blocked).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(a.epoch(), a_epoch);
        assert_eq!(fake.start_on("A", "c1"), 1);
        assert!(!fake.stop_starts().contains(&"c1".to_owned()));

        vpn.set_config(vpn_config(&["A", "B"], &["c1"], true));
        wait_until(|| b.egress() == Egress::Direct).await;
        assert_eq!(a.epoch(), a_epoch);
        assert_eq!(fake.start_on("A", "c1"), 1);
        assert!(fake.violations().is_empty(), "{:?}", fake.violations());
        vpn.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_switched_off_network_gives_up_its_config() {
        let links = test_links(&["A", "B", "C"]);
        let router = router(&links);
        let fake = Fake::new();
        let vpn = start_fake(
            vpn_config(&["A", "B", "C"], &["c1", "c2"], false),
            &links,
            &router,
            &fake,
        )
        .await;
        wait_until(|| fake.active().contains("c1") && fake.active().contains("c2")).await;
        let b_epoch = links.get("B").unwrap().epoch();

        disable(&router, "A");
        wait_until(|| fake.start_on("C", "c1") == 1 && fake.active().contains("c1")).await;
        let a = links.get("A").unwrap();
        assert_eq!(a.egress(), Egress::Blocked);
        assert_eq!(a.vpn_note(), VpnNote::default());
        assert_eq!(links.get("B").unwrap().epoch(), b_epoch);
        assert!(!fake.stop_starts().contains(&"c2".to_owned()));
        let record = fake
            .starts()
            .into_iter()
            .find(|s| s.network == "C" && s.config == "c1")
            .unwrap();
        assert_eq!(record.adapter, format!("{VPN_TUN_PREFIX}0"));
        assert_eq!(record.index, 3);
        assert!(fake.violations().is_empty(), "{:?}", fake.violations());
        vpn.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn stopping_restores_direct() {
        let links = test_links(&["A", "B"]);
        let router = router(&links);
        let fake = Fake::new();
        let vpn = start_fake(
            vpn_config(&["A", "B"], &["c1"], false),
            &links,
            &router,
            &fake,
        )
        .await;
        wait_until(|| fake.active().contains("c1")).await;
        vpn.stop().await;
        for link in links.all() {
            assert_eq!(link.egress(), Egress::Direct);
            assert!(link.usable());
            assert_eq!(link.vpn_note(), VpnNote::default());
        }
        assert!(!links.dns_needs_tunnel());
        assert!(fake.active().is_empty());
        assert_eq!(fake.stops().iter().filter(|name| *name == "c1").count(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn stopping_waits_for_tunnels_side_by_side() {
        let links = test_links(&["A", "B"]);
        let router = router(&links);
        let fake = Fake::new();
        let vpn = start_fake(
            vpn_config(&["A", "B"], &["c1", "c2"], false),
            &links,
            &router,
            &fake,
        )
        .await;
        wait_until(|| fake.active().contains("c1") && fake.active().contains("c2")).await;
        let g1 = fake.gate_stop("c1");
        let g2 = fake.gate_stop("c2");
        let stop = tokio::spawn(async move { vpn.stop().await });
        tokio::time::timeout(Duration::from_secs(1), async {
            g1.enter().await;
            g2.enter().await;
        })
        .await
        .expect("both stops must start before either finishes");
        g1.release();
        g2.release();
        stop.await.unwrap();
        assert_eq!(links.get("A").unwrap().egress(), Egress::Direct);
        assert_eq!(links.get("B").unwrap().egress(), Egress::Direct);
    }

    #[tokio::test(start_paused = true)]
    async fn health_leaving_down_resets_the_timer() {
        let links = test_links(&["A"]);
        let router = router(&links);
        let fake = Fake::new();
        let vpn = start_fake(
            vpn_config(&["A"], &["c1", "c2"], false),
            &links,
            &router,
            &fake,
        )
        .await;
        wait_until(|| fake.active().contains("c1")).await;
        let a = links.get("A").unwrap();
        a.record_failure();
        a.record_failure();
        tokio::time::sleep(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_secs(15)).await;
        tokio::task::yield_now().await;
        a.record_success(Some(10));
        tokio::time::sleep(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        a.record_failure();
        a.record_failure();
        tokio::time::sleep(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_secs(15)).await;
        tokio::task::yield_now().await;
        assert_eq!(fake.start_on("A", "c2"), 0);
        assert!(fake.active().contains("c1"));

        tokio::time::sleep(Duration::from_secs(6)).await;
        wait_until(|| fake.start_on("A", "c2") == 1).await;
        assert!(fake.violations().is_empty(), "{:?}", fake.violations());
        vpn.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_rematch_still_respects_failed_pairs() {
        let links = test_links(&["A"]);
        let router = router(&links);
        let fake = Fake::new();
        fake.fail_start("c1");
        let vpn = start_fake(
            vpn_config(&["A"], &["c1", "c2"], false),
            &links,
            &router,
            &fake,
        )
        .await;
        wait_until(|| fake.active().contains("c2")).await;
        let starts_c1 = fake.starts_of("c1");
        let starts_c2 = fake.starts_of("c2");
        let a = links.get("A").unwrap();
        let epoch = a.epoch();

        let mut cfg = vpn_config(&["A"], &["c1", "c2"], false);
        cfg.reorders = 1;
        vpn.set_config(cfg);
        tokio::time::sleep(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(fake.starts_of("c1"), starts_c1);
        assert_eq!(fake.starts_of("c2"), starts_c2);
        assert_eq!(a.epoch(), epoch);
        assert!(fake.active().contains("c2"));
        assert!(fake.violations().is_empty(), "{:?}", fake.violations());
        vpn.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn failing_dns_guard_restores_direct() {
        let links = test_links(&["A", "B"]);
        let router = router(&links);
        let fake = Fake::new();
        let denied = || Err(io::ErrorKind::PermissionDenied.into());
        let result = start_managed(
            vpn_config(&["A"], &["c1"], false),
            &links,
            &router,
            denied,
            |_| fake.clone(),
        )
        .await;
        assert!(result.is_err());
        for link in links.all() {
            assert_eq!(link.egress(), Egress::Direct);
        }
        assert!(fake.starts().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn dropping_a_vpn_restores_direct() {
        let links = test_links(&["A", "B"]);
        let router = router(&links);
        let fake = Fake::new();
        let vpn = start_fake(vpn_config(&["A"], &["c1"], false), &links, &router, &fake).await;
        wait_until(|| fake.active().contains("c1")).await;
        drop(vpn);
        for link in links.all() {
            assert_eq!(link.egress(), Egress::Direct);
            assert_eq!(link.vpn_note(), VpnNote::default());
        }
        assert!(!links.dns_needs_tunnel());
    }

    #[tokio::test(start_paused = true)]
    async fn dropping_a_vpn_during_a_start_leaves_links_direct() {
        let links = test_links(&["A"]);
        let router = router(&links);
        let fake = Fake::new();
        let gate = fake.gate_start("c1");
        let vpn = start_fake(vpn_config(&["A"], &["c1"], false), &links, &router, &fake).await;
        gate.enter().await;
        drop(vpn);
        assert_eq!(links.get("A").unwrap().egress(), Egress::Direct);
        gate.release();
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(links.get("A").unwrap().egress(), Egress::Direct);
    }

    #[tokio::test(start_paused = true)]
    async fn a_panicking_manager_stops_running() {
        let links = test_links(&["A"]);
        let router = router(&links);
        let fake = Fake::new();
        fake.panic_start("c1");
        let vpn = start_fake(vpn_config(&["A"], &["c1"], false), &links, &router, &fake).await;
        wait_until(|| !vpn.is_running()).await;
        assert!(!vpn.is_running());
        drop(vpn);
        assert_eq!(links.get("A").unwrap().egress(), Egress::Direct);
    }

    #[tokio::test(start_paused = true)]
    async fn a_broken_config_blocks_its_network_in_both_modes() {
        let dir = temp_dir("broken");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("Wi-Fi.conf"),
            "not a wireguard config SECRET-MARKER",
        )
        .unwrap();
        let configs = pool_configs(&dir).unwrap();
        assert_eq!(configs.len(), 1);

        for relaxed in [false, true] {
            let links = test_links(&["Wi-Fi", "Ethernet"]);
            let router = router(&links);
            let vpn = VpnConfig {
                configs: configs.clone(),
                networks: Vec::new(),
                relaxed,
                reorders: 0,
            };
            let vpn = start_managed(vpn, &links, &router, || Ok(None), RealTunnels::new)
                .await
                .unwrap();
            let wifi = links.get("Wi-Fi").unwrap();
            wait_until(|| wifi.vpn_note().error.is_some()).await;
            let error = wifi.vpn_note().error.unwrap();
            assert!(!error.contains("not a wireguard config"));
            assert!(!error.contains("SECRET-MARKER"));
            assert_eq!(wifi.egress(), Egress::Blocked);
            if relaxed {
                let ethernet = links.get("Ethernet").unwrap();
                wait_until(|| ethernet.egress() == Egress::Direct).await;
            } else {
                assert_eq!(links.get("Ethernet").unwrap().egress(), Egress::Blocked);
            }
            vpn.stop().await;
            assert_eq!(wifi.vpn_note(), VpnNote::default());
            assert_eq!(wifi.egress(), Egress::Direct);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn vpn_mode_needs_a_conf_file() {
        let missing = temp_dir("missing");
        let _ = fs::remove_dir_all(&missing);
        assert!(pool_configs(&missing).unwrap().is_empty());

        let dir = temp_dir("empty");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert!(pool_configs(&dir).unwrap().is_empty());

        let path = dir.join("Wi-Fi.conf");
        fs::write(&path, "[Interface]\n").unwrap();
        let found = pool_configs(&dir).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].name, "Wi-Fi");
        assert_eq!(found[0].path, path);
        assert!(found[0].modified.is_some());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn only_conf_files_sorted_by_name() {
        let dir = temp_dir("filter");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("folder.conf")).unwrap();
        fs::write(dir.join("b.CONF"), "x").unwrap();
        fs::write(dir.join("a.Conf"), "x").unwrap();
        fs::write(dir.join("notes.txt"), "x").unwrap();
        let found = pool_configs(&dir).unwrap();
        let names: Vec<&str> = found.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["a", "b"]);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn unreadable_config_folder_is_an_error() {
        let path = temp_dir("not-a-folder");
        let _ = fs::remove_dir_all(&path);
        fs::write(&path, "file, not folder").unwrap();
        assert!(pool_configs(&path).is_err());
        fs::remove_file(&path).unwrap();
    }
}
