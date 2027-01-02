//! Captures the PC's traffic on a virtual adapter and relays every flow out
//! through one of the physical networks.
//!
//! The engine owns the adapter, the capture routes and the relays. Keeping
//! the link list fresh and probing health is the caller's job.

#[cfg(windows)]
mod adapter;
#[cfg_attr(not(windows), allow(dead_code))]
mod assign;
mod flows;
mod gate;
mod icmp;
mod owners;
#[cfg(target_os = "macos")]
mod privileged;
mod sniff;
mod tcp;
mod udp;
#[cfg(windows)]
mod vpn;

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
#[cfg(windows)]
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use ipstack::{IpStack, IpStackConfig, IpStackStream, TcpConfig};
use tokio::sync::watch;
use tokio::task::JoinHandle;
#[cfg(target_os = "linux")]
use tun::AbstractDevice;

#[cfg(windows)]
pub use adapter::SharedAdapter;
pub use assign::ordered;
pub use flows::{Flow, Flows};
#[cfg(target_os = "macos")]
pub use privileged::{run_helper, HELPER_ARG};
#[cfg(windows)]
pub use vpn::{pool_configs, PoolConfig, VpnConfig};

use crate::net::links::Links;
use crate::net::router::{Proto, Router, Via};
#[cfg(target_os = "linux")]
use crate::sys;
#[cfg(target_os = "linux")]
use crate::sys::LooseRpFilter;
#[cfg(windows)]
use crate::sys::PreferIpv4;
use crate::sys::Route;
use flows::FlowGuard;
use owners::Owners;

/// Name of the virtual adapter MultiPath creates. macOS names every utun
/// itself (`utunN`), so there the adapter is known by its address.
pub const TUN_NAME: &str = "MultiPath";
pub const TUN_V4: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 1);
/// A unique local address, so IPv6 can be captured too.
pub const TUN_V6: Ipv6Addr = Ipv6Addr::new(0xfd77, 0x6d70, 0, 0, 0, 0, 0, 1);
const MTU: u16 = 1500;
#[cfg(windows)]
const TUN_METRIC: u16 = 5;

/// Two halves of the address space: more specific than any default route,
/// so they win without touching the real routes.
#[cfg(not(target_os = "macos"))]
const CAPTURE_V4: [(IpAddr, u8); 2] = [
    (IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 1),
    (IpAddr::V4(Ipv4Addr::new(128, 0, 0, 0)), 1),
];
#[cfg(not(target_os = "macos"))]
const CAPTURE_V6: [(IpAddr, u8); 2] = [
    (IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0)), 1),
    (IpAddr::V6(Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0)), 1),
];

/// Idle connections (chat, push) stay up this long without traffic.
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Larger than the stack's 16 KB default, which caps a flow's throughput.
const TCP_WINDOW: usize = 256 * 1024;

pub struct EngineConfig {
    /// DNS servers set on the adapter, so lookups go through MultiPath too.
    pub dns: Vec<IpAddr>,
    /// VPN configs and order; VPN mode is on when configs are non-empty.
    #[cfg(windows)]
    pub vpn: Option<VpnConfig>,
    #[cfg(windows)]
    pub adapter: Arc<SharedAdapter>,
}

pub struct Engine {
    pub flows: Arc<Flows>,
    #[cfg(not(target_os = "macos"))]
    routes: Vec<Route>,
    /// The routes and DNS, held by the privileged helper or by this process.
    #[cfg(target_os = "macos")]
    tunnel: privileged::Tunnel,
    #[cfg(windows)]
    adapter: Arc<SharedAdapter>,
    #[cfg(windows)]
    ipv6_address: crate::sys::Address,
    #[cfg(windows)]
    adapter_dns: crate::sys::AdapterDns,
    #[cfg(windows)]
    metric: crate::sys::InterfaceMetric,
    #[cfg(windows)]
    prefer_ipv4: Option<PreferIpv4>,
    #[cfg(windows)]
    vpn: Option<vpn::Vpn>,
    #[cfg(target_os = "linux")]
    loose_rp_filter: Option<LooseRpFilter>,
    stop: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl Engine {
    /// Starts capturing. Needs administrator rights.
    pub async fn start(
        config: EngineConfig,
        links: Arc<Links>,
        router: Arc<Router>,
    ) -> io::Result<Engine> {
        #[cfg(windows)]
        {
            start_windows(config, links, router).await
        }
        #[cfg(not(windows))]
        {
            start_unix(config, links, router).await
        }
    }

    /// False once the packet stack, VPN manager or adapter reader has stopped.
    pub fn is_running(&self) -> bool {
        let stack_running = self.tasks.iter().all(|t| !t.is_finished());
        #[cfg(windows)]
        let vpn_running = self.vpn.as_ref().is_none_or(vpn::Vpn::is_running);
        #[cfg(windows)]
        let adapter_running = self.adapter.is_running();
        #[cfg(not(windows))]
        let vpn_running = true;
        #[cfg(not(windows))]
        let adapter_running = true;
        stack_running && vpn_running && adapter_running
    }

    /// Applied by the app when the VPN list changes while running.
    #[cfg(windows)]
    pub fn set_vpn(&self, config: VpnConfig) {
        if let Some(vpn) = &self.vpn {
            vpn.set_config(config);
        }
    }

    /// Stops capturing and leaves the shared adapter idle.
    pub async fn stop(self) {
        // Routes first, so traffic goes straight back to the real networks.
        #[cfg(not(target_os = "macos"))]
        drop(self.routes);
        #[cfg(target_os = "macos")]
        self.tunnel.close().await;
        #[cfg(target_os = "linux")]
        drop(self.loose_rp_filter);
        let _ = self.stop.send(true);
        for task in self.tasks {
            let _ = task.await;
        }
        // Wait until no flow can dial before links may send directly again.
        #[cfg(windows)]
        if let Some(vpn) = self.vpn {
            vpn.stop().await;
        }
        // Last, as Windows can take seconds over these, and the VPN blocks DNS
        // on the real networks until it has stopped.
        #[cfg(windows)]
        {
            drop(self.ipv6_address);
            drop(self.adapter_dns);
            drop(self.metric);
            drop(self.prefer_ipv4);
            drop(self.adapter);
        }
        log::info!("engine stopped");
    }
}

#[cfg(not(windows))]
async fn start_unix(
    config: EngineConfig,
    links: Arc<Links>,
    router: Arc<Router>,
) -> io::Result<Engine> {
    #[cfg(not(target_os = "macos"))]
    let (device, routes) = open_adapter(config.dns).await?;
    #[cfg(target_os = "macos")]
    let (device, tunnel) = privileged::open(config.dns).await?;

    // glibc already does this on Linux, and so does macOS: the adapter's
    // unique local address doesn't share a label with global IPv6
    // (RFC 6724, rule 5).
    #[cfg(target_os = "linux")]
    let loose_rp_filter = LooseRpFilter::apply()
        .inspect_err(|err| log::warn!("couldn't loosen reverse-path filtering: {err}"))
        .ok();

    let stack = IpStack::new(stack_config(), gate::Gate::new(device, router.clone()));
    let flows = Arc::new(Flows::default());
    let owners = Arc::new(Owners::new());
    let (stop, stopped) = watch::channel(false);
    let sweep_router = router.clone();
    let tasks = vec![
        tokio::spawn(accept(
            stack,
            router,
            flows.clone(),
            owners,
            stopped.clone(),
        )),
        tokio::spawn(close_flows_on_lost_links(
            links,
            sweep_router,
            flows.clone(),
            stopped,
        )),
    ];
    log::info!("engine started");
    Ok(Engine {
        flows,
        #[cfg(not(target_os = "macos"))]
        routes,
        #[cfg(target_os = "macos")]
        tunnel,
        #[cfg(target_os = "linux")]
        loose_rp_filter,
        stop,
        tasks,
    })
}

#[cfg(windows)]
async fn start_windows(
    config: EngineConfig,
    links: Arc<Links>,
    router: Arc<Router>,
) -> io::Result<Engine> {
    let EngineConfig {
        dns,
        vpn: vpn_config,
        adapter,
    } = config;
    // Fail closed first: links and DNS are blocked before any route exists,
    // and the shared adapter is allowed through the DNS guard.
    let mut vpn = match vpn_config {
        Some(config) if !config.configs.is_empty() => {
            log::info!("VPN mode on: {} config(s)", config.configs.len());
            Some(vpn::Vpn::prepare(config, &links, adapter.if_index()).await?)
        }
        _ => None,
    };

    let ipv6_address = crate::sys::Address::add(adapter.if_index(), IpAddr::V6(TUN_V6), 64, false)?;
    let metric = crate::sys::InterfaceMetric::set(adapter.if_index(), TUN_METRIC.into())?;
    let adapter_dns = crate::sys::AdapterDns::set(adapter.if_index(), &dns)?;
    // Sites with both families are reached over IPv4, which every network has,
    // so their connections can be spread across all of them.
    let prefer_ipv4 = PreferIpv4::apply()
        .inspect_err(|err| log::warn!("couldn't make IPv4 preferred: {err}"))
        .ok();

    let stack_port = adapter.attach_stack();
    let stack = IpStack::new(stack_config(), gate::Gate::new(stack_port, router.clone()));
    let flows = Arc::new(Flows::default());
    let owners = Arc::new(Owners::new());
    let (stop, stopped) = watch::channel(false);
    let tasks = vec![
        tokio::spawn(accept(
            stack,
            router.clone(),
            flows.clone(),
            owners,
            stopped.clone(),
        )),
        tokio::spawn(close_flows_on_lost_links(
            links.clone(),
            router.clone(),
            flows.clone(),
            stopped,
        )),
    ];

    let routes = match capture_routes()
        .map(|(prefix, len)| Route::add(adapter.if_index(), prefix, len))
        .collect::<io::Result<Vec<_>>>()
    {
        Ok(routes) => routes,
        Err(err) => {
            let _ = stop.send(true);
            flows.abort_all();
            for task in &tasks {
                task.abort();
            }
            for task in tasks {
                let _ = task.await;
            }
            return Err(err);
        }
    };

    if let Some(vpn) = vpn.as_mut() {
        vpn.start_real_manager(&router, adapter.clone());
    }
    log::info!("engine started");
    Ok(Engine {
        flows,
        routes,
        adapter,
        ipv6_address,
        adapter_dns,
        metric,
        prefer_ipv4,
        vpn,
        stop,
        tasks,
    })
}

/// Creates the adapter, points its DNS at `dns` and adds the capture routes.
#[cfg(target_os = "linux")]
async fn open_adapter(dns: Vec<IpAddr>) -> io::Result<(tun::AsyncDevice, Vec<Route>)> {
    clean_up_stale();
    let device = tokio::task::spawn_blocking(create_adapter)
        .await
        .map_err(io::Error::other)??;
    let if_index = device.tun_index().map_err(io::Error::other)? as u32;
    let device = tun::AsyncDevice::new(device)?;
    if let Err(err) = sys::set_dns(if_index, &dns) {
        log::info!("DNS stays with the system resolver: {err}");
    }
    log::info!("adapter up on interface {if_index}");
    Ok((device, add_capture(if_index)?))
}

/// `wintun.dll` is installed in `resources/` next to the executable; in
/// development it's read from the source tree.
#[cfg(windows)]
fn wintun_path() -> PathBuf {
    let installed = std::env::current_exe()
        .ok()
        .and_then(|exe| Some(exe.parent()?.join("resources/wintun.dll")));
    match installed {
        Some(path) if path.is_file() => path,
        _ => PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/resources/wintun.dll")),
    }
}

/// The routes that send everything into the adapter, IPv6 included: it's
/// always captured, even when no network has it yet or it's switched off,
/// otherwise it would go straight out of whichever network has an IPv6
/// route, around MultiPath. Flows the router has no link for are refused.
/// Needs administrator rights.
#[cfg(not(windows))]
fn add_capture(if_index: u32) -> io::Result<Vec<Route>> {
    crate::sys::add_unicast_address(if_index, IpAddr::V6(TUN_V6), 64)?;
    capture_routes()
        .map(|(prefix, len)| Route::add(if_index, prefix, len))
        .collect()
}

#[cfg(not(target_os = "macos"))]
fn capture_routes() -> impl Iterator<Item = (IpAddr, u8)> {
    CAPTURE_V4.into_iter().chain(CAPTURE_V6)
}

/// macOS: everything but 0.0.0.0/8 and ::/16 (1.0.0.0/8, 2.0.0.0/7, …
/// 128.0.0.0/1, and 1::/16 … 8000::/1), which are never destinations.
/// A socket pinned to the primary network finds no scoped default route
/// (configd only adds those for the other networks), so XNU falls back to
/// the unscoped default by looking up 0.0.0.0 (or ::). A capture route
/// covering that address would win the lookup, and every relay would have
/// no route.
#[cfg(target_os = "macos")]
fn capture_routes() -> impl Iterator<Item = (IpAddr, u8)> {
    let v4 = (1..=8u8)
        .rev()
        .map(|len| (IpAddr::V4(Ipv4Addr::from(1u32 << (32 - len))), len));
    let v6 = (1..=16u8)
        .rev()
        .map(|len| (IpAddr::V6(Ipv6Addr::from(1u128 << (128 - len))), len));
    v4.chain(v6)
}

fn tun_config() -> tun::Configuration {
    let mut config = tun::Configuration::default();
    #[cfg(not(target_os = "macos"))]
    config.tun_name(TUN_NAME);
    // A utun is point-to-point; naming itself as the other end is how macOS
    // VPNs configure one.
    #[cfg(target_os = "macos")]
    config.destination(TUN_V4);
    config
        .address(TUN_V4)
        .netmask(Ipv4Addr::new(255, 255, 255, 0))
        .mtu(MTU)
        .up();
    config
}

#[cfg(target_os = "linux")]
fn create_adapter() -> io::Result<tun::Device> {
    tun::create(&tun_config()).map_err(io::Error::other)
}

fn stack_config() -> IpStackConfig {
    let mut tcp = TcpConfig::default();
    tcp.timeout = TCP_IDLE_TIMEOUT;
    tcp.max_unacked_bytes = TCP_WINDOW as u32;
    tcp.read_buffer_size = TCP_WINDOW;
    let mut config = IpStackConfig::default();
    config
        .mtu_unchecked(MTU)
        .udp_timeout(UDP_IDLE_TIMEOUT)
        .with_tcp_config(tcp);
    config
}

/// Windows names the adapter in its friendly name, Linux in the interface
/// name; on macOS (`utunN`) only its address tells it from a VPN's utun.
pub fn is_tun(itf: &netdev::Interface) -> bool {
    itf.name == TUN_NAME
        || itf.friendly_name.as_deref() == Some(TUN_NAME)
        || itf.ipv4.iter().any(|net| net.addr() == TUN_V4)
}

/// Removes capture routes a crashed run left on the adapter, which would
/// otherwise send all traffic into an adapter nobody reads.
pub fn clean_up_stale() {
    #[cfg(target_os = "macos")]
    if crate::sys::ResolverOverride::remove_stale() {
        log::info!("removed stale DNS servers");
    }
    let Some(adapter) = netdev::get_interfaces().into_iter().find(is_tun) else {
        return;
    };
    for (prefix, len) in capture_routes() {
        if Route::remove_stale(adapter.index, prefix, len) {
            log::info!("removed stale route {prefix}/{len}");
        }
    }
}

#[cfg(all(test, windows))]
pub fn capture_routes_on(if_index: u32) -> Vec<String> {
    capture_routes()
        .filter(|(prefix, len)| Route::exists(if_index, *prefix, *len))
        .map(|(prefix, len)| format!("{prefix}/{len}"))
        .collect()
}

/// Returns once the engine is told to stop, or once it's gone.
async fn stopped(stop: &mut watch::Receiver<bool>) {
    while !*stop.borrow_and_update() {
        if stop.changed().await.is_err() {
            return;
        }
    }
}

async fn accept(
    mut stack: IpStack,
    router: Arc<Router>,
    flows: Arc<Flows>,
    owners: Arc<Owners>,
    mut stop: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            stream = stack.accept() => match stream {
                Ok(stream) => dispatch(stream, &router, &flows, &owners),
                Err(err) => {
                    log::error!("packet stack stopped: {err}");
                    break;
                }
            },
            _ = stopped(&mut stop) => break,
        }
    }
    flows.abort_all();
}

fn dispatch(stream: IpStackStream, router: &Arc<Router>, flows: &Arc<Flows>, owners: &Arc<Owners>) {
    match stream {
        IpStackStream::Tcp(tcp) => {
            let flow = flows.open(Proto::Tcp, tcp.local_addr(), tcp.peer_addr());
            let tcp = tcp::AppStream::new(tcp);
            spawn_flow(
                flows,
                flow.clone(),
                tcp::handle(tcp, router.clone(), flow, owners.clone()),
            );
        }
        IpStackStream::Udp(udp) => {
            let flow = flows.open(Proto::Udp, udp.local_addr(), udp.peer_addr());
            spawn_flow(
                flows,
                flow.clone(),
                udp::handle(udp, router.clone(), flow, owners.clone()),
            );
        }
        IpStackStream::UnknownTransport(packet) => {
            tokio::spawn(icmp::handle(packet, router.clone()));
        }
        IpStackStream::UnknownNetwork(_) => {}
    }
}

fn spawn_flow(
    flows: &Arc<Flows>,
    flow: Arc<Flow>,
    relay: impl Future<Output = ()> + Send + 'static,
) {
    let id = flow.id;
    let guard = FlowGuard {
        flows: flows.clone(),
        flow,
    };
    let task = tokio::spawn(async move {
        let _guard = guard;
        relay.await;
    });
    flows.set_abort(id, task.abort_handle());
}

/// New flows already avoid a network that's gone or failing its probes; this
/// closes the flows still on it, so apps reconnect instead of hanging.
async fn close_flows_on_lost_links(
    links: Arc<Links>,
    router: Arc<Router>,
    flows: Arc<Flows>,
    mut stop: watch::Receiver<bool>,
) {
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    // Once after a sleep is enough, not once for every second of it.
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = stopped(&mut stop) => return,
        }
        close_lost_flows(&links, &router, &flows);
    }
}

fn close_lost_flows(links: &Links, router: &Router, flows: &Flows) {
    for link in links.all() {
        let vpn = link.usable().then(|| link.epoch());
        let direct =
            (router.enabled(&link.id) && link.direct_usable()).then(|| link.direct_epoch());
        let closed = flows.abort_lost_paths(&link.id, vpn, direct);
        if closed > 0 {
            log::info!(
                "{}: closed {closed} flows after the network's path changed",
                link.id
            );
        }
    }
}

/// Works out whether a flow's program is on the skip-VPN list, off the async
/// threads. Nothing is looked up while the list is empty or VPN mode is off.
pub(crate) async fn flow_via(router: &Router, flow: &Flow, owners: &Owners) -> Via {
    if !router.needs_app_lookup(flow.dst) {
        return Via::Vpn;
    }
    let tcp = flow.proto == Proto::Tcp;
    let epoch = router.bypass_epoch();
    if !tcp && owners.negative_hit(flow.src, epoch) {
        return Via::Vpn;
    }
    let Some(rows) = owners.rows(tcp).await else {
        return Via::Vpn;
    };
    let remote = tcp.then_some(flow.dst);
    let Some(pid) = crate::sys::owner(&rows, tcp, flow.src, remote) else {
        return Via::Vpn;
    };
    let Some(app) = owners.process_name(pid).await else {
        return Via::Vpn;
    };
    let via = router.via_for(flow.dst, || Some(app));
    if !tcp && via == Via::Vpn {
        // Only "not listed" is cached: a late list change keeps an app in the VPN for up to 5 s, never sends it Direct by mistake.
        owners.cache_negative(flow.src, epoch);
    }
    via
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The addresses `prefix/len` covers, as a range of integers.
    fn span(prefix: IpAddr, len: u8) -> (u128, u128) {
        let (start, bits) = match prefix {
            IpAddr::V4(ip) => (u32::from(ip) as u128, 32),
            IpAddr::V6(ip) => (u128::from(ip), 128),
        };
        let size_minus_one = if len == 0 {
            u128::MAX >> (128 - bits)
        } else {
            (1u128 << (bits - len) as u32) - 1
        };
        (start, start + size_minus_one)
    }

    fn covers(prefix: IpAddr, len: u8, ip: IpAddr) -> bool {
        let addr = match ip {
            IpAddr::V4(ip) => u32::from(ip) as u128,
            IpAddr::V6(ip) => u128::from(ip),
        };
        let (start, end) = span(prefix, len);
        prefix.is_ipv4() == ip.is_ipv4() && (start..=end).contains(&addr)
    }

    #[test]
    fn capture_covers_every_internet_address_once() {
        let probes: [IpAddr; 8] = [
            "1.1.1.1".parse().unwrap(),
            "8.8.8.8".parse().unwrap(),
            "100.64.0.1".parse().unwrap(),
            "255.255.255.254".parse().unwrap(),
            "2606:4700:4700::1111".parse().unwrap(),
            "64:ff9b::808:808".parse().unwrap(),
            "fd00::1".parse().unwrap(),
            "ffff::1".parse().unwrap(),
        ];
        let routes: Vec<_> = capture_routes().collect();
        for ip in probes {
            let hits = routes.iter().filter(|(p, l)| covers(*p, *l, ip)).count();
            assert_eq!(hits, 1, "{ip} is captured by {hits} routes");
        }
        // No two routes overlap.
        for (i, a) in routes.iter().enumerate() {
            for b in &routes[i + 1..] {
                let (a0, a1) = span(a.0, a.1);
                let (b0, b1) = span(b.0, b.1);
                assert!(a.0.is_ipv4() != b.0.is_ipv4() || a1 < b0 || b1 < a0);
            }
        }
    }

    /// A socket pinned with `IP_BOUND_IF` to the primary network (which has
    /// only the unscoped default, no scoped one) falls back to XNU's
    /// `node_lookup_default`: a longest-prefix match for 0.0.0.0 (or ::).
    /// A capture route covering that address wins the match, the interface
    /// doesn't fit, and every relay and probe has no route.
    #[cfg(target_os = "macos")]
    #[test]
    fn capture_spares_the_default_route_lookup() {
        for (prefix, len) in capture_routes() {
            for unspecified in [
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            ] {
                assert!(
                    !covers(prefix, len, unspecified),
                    "{prefix}/{len} hides the default route from pinned sockets"
                );
            }
        }
        // Everything else is captured: all of IPv4 but 0.0.0.0/8, all of
        // IPv6 but ::/16.
        let size = |(prefix, len)| {
            let (start, end) = span(prefix, len);
            end - start + 1
        };
        let v4: u128 = capture_routes().filter(|r| r.0.is_ipv4()).map(size).sum();
        assert_eq!(v4, (1 << 32) - (1 << 24));
        let v6: u128 = capture_routes().filter(|r| r.0.is_ipv6()).map(size).sum();
        assert_eq!(v6, u128::MAX - ((1 << 112) - 1));
    }

    use crate::net::balancer::Policy;
    use crate::net::links::{Egress, EgressPolicy, HealthState, Link, LinkInfo, Links};
    use crate::net::router::Lease;
    use std::net::{Ipv4Addr, SocketAddr};

    struct Sweep {
        link: Arc<Link>,
        links: Arc<Links>,
        router: Arc<Router>,
        flows: Arc<Flows>,
    }

    fn test_info() -> LinkInfo {
        LinkInfo {
            if_index: 1,
            name: "wifi".into(),
            description: String::new(),
            kind: "wifi",
            ipv4: Some(Ipv4Addr::new(192, 168, 1, 2)),
            ipv6: None,
            gateway: None,
            speed_bps: None,
            present: true,
        }
    }

    fn tunnel() -> Egress {
        Egress::Tunnel {
            if_index: 42,
            ipv4: Ipv4Addr::new(10, 9, 0, 2),
        }
    }

    fn sweep_setup() -> Sweep {
        let link = Arc::new(Link::new("wifi".into(), test_info()));
        let links = Arc::new(Links::from_list(vec![link.clone()]));
        let router = Arc::new(Router::new(links.clone(), Policy::default()));
        links.set_egress_policy(EgressPolicy {
            default: Egress::Blocked,
            dns_needs_tunnel: true,
        });
        link.set_egress(tunnel());
        Sweep {
            link,
            links,
            router,
            flows: Arc::new(Flows::default()),
        }
    }

    fn flow_with(flows: &Flows, link: &Arc<Link>, port: u16, via: Via) -> Arc<Flow> {
        let epoch = match via {
            Via::Vpn => link.epoch(),
            Via::Direct => link.direct_epoch(),
        };
        let flow = flows.open(
            Proto::Tcp,
            SocketAddr::from(([10, 77, 0, 1], port)),
            SocketAddr::from(([1, 1, 1, 1], 443)),
        );
        let lease = Lease::new(link.clone(), Proto::Tcp, epoch, via);
        flow.carried_by(&lease);
        flow
    }

    async fn is_lost(flow: &Flow) -> bool {
        tokio::time::timeout(Duration::from_millis(20), flow.lost.notified())
            .await
            .is_ok()
    }

    #[tokio::test]
    async fn a_vpn_change_keeps_direct_flows() {
        let s = sweep_setup();
        let direct = flow_with(&s.flows, &s.link, 1, Via::Direct);
        close_lost_flows(&s.links, &s.router, &s.flows);
        assert!(
            !is_lost(&direct).await,
            "an unchanged VPN path closed a direct flow"
        );

        s.link.set_egress(Egress::Blocked);
        close_lost_flows(&s.links, &s.router, &s.flows);
        assert!(!is_lost(&direct).await, "a VPN change closed a direct flow");

        s.link.set_egress(tunnel());
        s.link.record_failure();
        s.link.record_failure();
        close_lost_flows(&s.links, &s.router, &s.flows);
        assert!(
            !is_lost(&direct).await,
            "a dead tunnel closed a direct flow"
        );
    }

    #[tokio::test]
    async fn a_new_address_closes_direct_flows() {
        let s = sweep_setup();
        let direct = flow_with(&s.flows, &s.link, 1, Via::Direct);
        s.links.refresh_with(vec![("wifi".into(), test_info())]);
        close_lost_flows(&s.links, &s.router, &s.flows);
        assert!(
            !is_lost(&direct).await,
            "an unchanged card closed a direct flow"
        );

        let mut fresh = test_info();
        fresh.ipv4 = Some(Ipv4Addr::new(192, 168, 1, 9));
        s.links.refresh_with(vec![("wifi".into(), fresh)]);
        close_lost_flows(&s.links, &s.router, &s.flows);
        assert!(
            is_lost(&direct).await,
            "a new address kept a direct flow open"
        );
    }

    #[tokio::test]
    async fn a_direct_flow_survives_the_links_normal_health_going_down() {
        let s = sweep_setup();
        let direct = flow_with(&s.flows, &s.link, 1, Via::Direct);
        s.link.record_failure();
        s.link.record_failure();
        assert_eq!(s.link.health.lock().unwrap().state, HealthState::Down);
        close_lost_flows(&s.links, &s.router, &s.flows);
        assert!(
            !is_lost(&direct).await,
            "tunnel health down closed a direct flow"
        );
    }

    #[tokio::test]
    async fn direct_health_down_closes_only_direct_flows() {
        let s = sweep_setup();
        s.link.record_success(Some(10));
        let direct = flow_with(&s.flows, &s.link, 1, Via::Direct);
        let vpn = flow_with(&s.flows, &s.link, 2, Via::Vpn);
        close_lost_flows(&s.links, &s.router, &s.flows);
        assert!(
            !is_lost(&direct).await,
            "a healthy link closed a direct flow"
        );
        assert!(!is_lost(&vpn).await, "a healthy link closed a VPN flow");

        s.link.record_direct_failure();
        s.link.record_direct_failure();
        close_lost_flows(&s.links, &s.router, &s.flows);
        assert!(
            is_lost(&direct).await,
            "direct health down kept a direct flow"
        );
        assert!(!is_lost(&vpn).await, "direct health down closed a VPN flow");
    }

    #[tokio::test]
    async fn a_switched_off_link_closes_direct_flows() {
        let s = sweep_setup();
        let direct = flow_with(&s.flows, &s.link, 1, Via::Direct);
        close_lost_flows(&s.links, &s.router, &s.flows);
        assert!(
            !is_lost(&direct).await,
            "a healthy link closed a direct flow"
        );

        let mut policy = Policy::default();
        policy.links.insert(
            "wifi".into(),
            crate::net::balancer::LinkPolicy {
                enabled: false,
                weight: 5,
            },
        );
        s.router.set_policy(policy);
        close_lost_flows(&s.links, &s.router, &s.flows);
        assert!(
            is_lost(&direct).await,
            "a switched off link kept a direct flow"
        );
    }

    /// Hands the stack one SYN per app port, then stays silent.
    struct Syns {
        ports: std::ops::Range<u16>,
    }

    impl tokio::io::AsyncRead for Syns {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            let Some(port) = self.ports.next() else {
                return std::task::Poll::Pending;
            };
            let builder = etherparse::PacketBuilder::ipv4([10, 77, 0, 1], [1, 1, 1, 1], 64)
                .tcp(port, 443, 1000, 64240)
                .syn();
            let mut packet = Vec::new();
            builder.write(&mut packet, &[]).unwrap();
            buf.put_slice(&packet);
            std::task::Poll::Ready(Ok(()))
        }
    }

    impl tokio::io::AsyncWrite for Syns {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            std::task::Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    /// More connections than the runtime has threads (512) used to freeze it.
    #[test]
    fn stopping_with_many_open_connections_does_not_freeze() {
        const CONNECTIONS: u16 = 2000;
        let (done, finished) = std::sync::mpsc::channel();
        // On its own thread, as a frozen runtime can't time itself out.
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Runtime::new().unwrap();
            runtime.block_on(async {
                let flows = Arc::new(Flows::default());
                let mut stack = IpStack::new(
                    stack_config(),
                    Syns {
                        ports: 10_000..10_000 + CONNECTIONS,
                    },
                );
                for _ in 0..CONNECTIONS {
                    let Ok(IpStackStream::Tcp(tcp)) = stack.accept().await else {
                        panic!("expected a TCP connection");
                    };
                    let flow = flows.open(Proto::Tcp, tcp.local_addr(), tcp.peer_addr());
                    let tcp = tcp::AppStream::new(tcp);
                    spawn_flow(&flows, flow, async move {
                        let _open = tcp;
                        std::future::pending().await
                    });
                }
                flows.abort_all();
                while flows.len() > 0 {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            });
            // Waits for the streams still being dropped.
            drop(runtime);
            done.send(()).unwrap();
        });
        finished
            .recv_timeout(Duration::from_secs(20))
            .expect("the runtime froze");
    }
}
