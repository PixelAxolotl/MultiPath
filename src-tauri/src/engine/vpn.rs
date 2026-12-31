//! One WireGuard tunnel per network. Links with a config are blocked before
//! anything else runs, so they never send directly without a working tunnel.

use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use boringtun::noise::Tunn;
use boringtun::x25519::{PublicKey, StaticSecret};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tun::AbstractDevice;

use super::{wintun_path, VPN_TUN_PREFIX};
use crate::net::dial;
use crate::net::links::{Egress, EgressPolicy, Link, Links};
use crate::net::wg::config::{parse, WgConfig};
use crate::net::wg::pump;
use crate::sys::{DnsGuard, Route};

/// High enough that nothing routes through a tunnel unless pinned to it.
const ROUTE_METRIC: u32 = 9000;
const KEEPALIVE_S: u16 = 25;
const CHANNEL_CAPACITY: usize = 1024;
const PACKET_BUF: usize = 65_535;
const NETMASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 255);

/// The `.conf` files in `dir`, as `(stem, path)` sorted by stem. A missing
/// folder means VPN mode is off; any other read error is an error so an
/// unreadable folder never silently turns VPN mode off.
pub fn configs(dir: &Path) -> io::Result<Vec<(String, PathBuf)>> {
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
        configs.push((stem.to_string_lossy().into_owned(), path));
    }
    configs.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(configs)
}

fn read_error(dir: &Path, err: io::Error) -> io::Error {
    io::Error::new(
        err.kind(),
        format!("reading VPN configs in {}: {err}", dir.display()),
    )
}

pub struct Vpn {
    links: Option<Arc<Links>>,
    stop: watch::Sender<bool>,
    routes: Vec<Route>,
    tasks: Vec<JoinHandle<()>>,
    dns: Option<DnsGuard>,
}

impl Vpn {
    fn new(links: &Arc<Links>) -> Vpn {
        Vpn {
            links: Some(links.clone()),
            stop: watch::channel(false).0,
            routes: Vec::new(),
            tasks: Vec::new(),
            dns: None,
        }
    }

    /// Allows DNS through the MultiPath adapter's interface.
    pub fn permit_dns(&self, if_index: u32) -> io::Result<()> {
        match &self.dns {
            Some(dns) => dns.permit(if_index),
            None => Ok(()),
        }
    }

    /// Stops the tunnels and waits for their adapters to go before links
    /// send directly again.
    pub async fn stop(mut self) {
        let _ = self.stop.send(true);
        while let Some(task) = self.tasks.pop() {
            let _ = task.await;
        }
        self.restore();
        log::info!("VPN stopped");
    }

    fn shutdown(&mut self) {
        let _ = self.stop.send(true);
        for task in self.tasks.drain(..) {
            task.abort();
        }
    }

    fn restore(&mut self) {
        self.routes.clear();
        if let Some(links) = self.links.take() {
            links.set_egress_policy(EgressPolicy::default());
        }
        drop(self.dns.take());
    }
}

impl Drop for Vpn {
    fn drop(&mut self) {
        self.shutdown();
        self.restore();
    }
}

/// Applies the egress policy, blocks DNS outside MultiPath's adapters, then
/// starts a tunnel for every present network with a config file. One bad
/// config, unmatched name or failed adapter leaves only that network
/// blocked and is logged without its contents.
pub async fn start(
    configs: Vec<(String, PathBuf)>,
    relaxed: bool,
    links: &Arc<Links>,
) -> io::Result<Vpn> {
    start_with(configs, relaxed, links, || DnsGuard::block().map(Some)).await
}

/// `block_dns` is a parameter because the real guard needs administrator
/// rights, which tests don't have.
async fn start_with(
    configs: Vec<(String, PathBuf)>,
    relaxed: bool,
    links: &Arc<Links>,
    block_dns: impl FnOnce() -> io::Result<Option<DnsGuard>>,
) -> io::Result<Vpn> {
    links.set_egress_policy(EgressPolicy {
        default: if relaxed {
            Egress::Direct
        } else {
            Egress::Blocked
        },
        tunnelled: configs.iter().map(|(name, _)| name.clone()).collect(),
        dns_needs_tunnel: true,
    });
    let mut vpn = Vpn::new(links);
    vpn.dns = block_dns()
        .map_err(|err| io::Error::new(err.kind(), format!("blocking DNS for VPN mode: {err}")))?;
    add_tunnels(configs, links, &mut vpn).await;
    Ok(vpn)
}

async fn add_tunnels(configs: Vec<(String, PathBuf)>, links: &Arc<Links>, vpn: &mut Vpn) {
    let stop_rx = vpn.stop.subscribe();
    let present = links.present();
    let present_names: Vec<String> = present.iter().map(|link| link.info().name).collect();
    let mut next_adapter = 0u32;
    let mut next_index = 1u32;

    for (name, path) in configs {
        let Some(link) = present
            .iter()
            .find(|link| link.info().name.eq_ignore_ascii_case(&name))
        else {
            log::warn!(
                "{}: no present network named \"{name}\" (present: {})",
                path.display(),
                present_names.join(", ")
            );
            continue;
        };
        let config = match read_config(&path) {
            Ok(config) => config,
            Err(reason) => {
                let error = format!("Config error: {reason}");
                log::warn!("{}: {error}", path.display());
                link.set_vpn_error(Some(error));
                continue;
            }
        };
        let adapter_name = format!("{VPN_TUN_PREFIX}{next_adapter}");
        next_adapter += 1;
        let index = next_index;
        next_index += 1;
        let ipv4 = config.address;
        match tunnel(link, config, adapter_name, index, stop_rx.clone()).await {
            Ok((if_index, route, tasks)) => {
                if let Err(err) = vpn.permit_dns(if_index) {
                    let error = format!("Couldn't allow DNS through the tunnel: {err}");
                    log::warn!("{}: {error}", path.display());
                    link.set_vpn_error(Some(error));
                    for task in tasks {
                        task.abort();
                        let _ = task.await;
                    }
                    continue;
                }
                link.set_egress(Egress::Tunnel { if_index, ipv4 });
                link.set_vpn_error(None);
                vpn.routes.push(route);
                vpn.tasks.extend(tasks);
                log::info!("{}: tunnel up on interface {if_index}", link.id);
            }
            Err(err) => {
                let error = format!("Couldn't start the tunnel: {err}");
                log::warn!("{}: {error}", path.display());
                link.set_vpn_error(Some(error));
            }
        }
    }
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
    link: &Link,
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
    let socket = dial::udp(&link.info(), false)?;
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
    use super::{configs, start_with};
    use crate::net::links::{Egress, Link, LinkInfo, Links};
    use std::fs;
    use std::net::Ipv4Addr;
    use std::path::PathBuf;
    use std::sync::Arc;

    fn temp_dir(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("multipath-vpn-{}-{name}", std::process::id()))
    }

    async fn start_without_dns(
        configs: Vec<(String, PathBuf)>,
        relaxed: bool,
        links: &Arc<Links>,
    ) -> super::Vpn {
        start_with(configs, relaxed, links, || Ok(None))
            .await
            .unwrap()
    }

    fn test_links(names: &[&str]) -> Arc<Links> {
        Arc::new(Links::from_list(
            names
                .iter()
                .map(|name| {
                    Arc::new(Link::new(
                        (*name).into(),
                        LinkInfo {
                            if_index: 1,
                            name: (*name).into(),
                            description: String::new(),
                            kind: "wifi",
                            ipv4: Some(Ipv4Addr::new(192, 168, 1, 2)),
                            ipv6: None,
                            gateway: None,
                            speed_bps: None,
                            present: true,
                        },
                    ))
                })
                .collect(),
        ))
    }

    #[test]
    fn vpn_mode_needs_a_conf_file() {
        let missing = temp_dir("missing");
        let _ = fs::remove_dir_all(&missing);
        assert!(configs(&missing).unwrap().is_empty());

        let dir = temp_dir("empty");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert!(configs(&dir).unwrap().is_empty());

        let path = dir.join("Wi-Fi.conf");
        fs::write(&path, "[Interface]\n").unwrap();
        assert_eq!(configs(&dir).unwrap(), vec![("Wi-Fi".to_owned(), path)]);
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
        let found = configs(&dir).unwrap();
        let names: Vec<&str> = found.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, ["a", "b"]);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn unreadable_config_folder_is_an_error() {
        let path = temp_dir("not-a-folder");
        let _ = fs::remove_dir_all(&path);
        fs::write(&path, "file, not folder").unwrap();
        assert!(configs(&path).is_err());
        fs::remove_file(&path).unwrap();
    }

    #[tokio::test]
    async fn broken_config_blocks_every_link_and_stop_restores_direct() {
        let dir = temp_dir("broken");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("Wi-Fi.conf"), "not a wireguard config").unwrap();
        let links = test_links(&["Wi-Fi", "Ethernet"]);

        let vpn = start_without_dns(configs(&dir).unwrap(), false, &links).await;
        for link in links.all() {
            assert_eq!(link.egress(), Egress::Blocked);
            assert!(!link.usable());
        }
        vpn.stop().await;
        for link in links.all() {
            assert_eq!(link.egress(), Egress::Direct);
            assert!(link.usable());
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn dropping_a_vpn_restores_direct() {
        let dir = temp_dir("drop");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("Wi-Fi.conf"), "not a wireguard config").unwrap();
        let links = test_links(&["Wi-Fi", "Ethernet"]);
        let vpn = start_without_dns(configs(&dir).unwrap(), false, &links).await;
        for link in links.all() {
            assert_eq!(link.egress(), Egress::Blocked);
        }
        drop(vpn);
        for link in links.all() {
            assert_eq!(link.egress(), Egress::Direct);
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn unmatched_config_blocks_every_link() {
        let dir = temp_dir("unmatched");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("Other Network.conf"), "not a wireguard config").unwrap();
        let links = test_links(&["Wi-Fi"]);
        let vpn = start_without_dns(configs(&dir).unwrap(), false, &links).await;
        assert_eq!(links.all()[0].egress(), Egress::Blocked);
        vpn.stop().await;
        assert_eq!(links.all()[0].egress(), Egress::Direct);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn relaxed_leaves_networks_without_a_config_direct() {
        let dir = temp_dir("relaxed");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("Wi-Fi.conf"), "not a wireguard config").unwrap();
        let links = test_links(&["Wi-Fi", "Ethernet"]);

        let vpn = start_without_dns(configs(&dir).unwrap(), true, &links).await;
        assert_eq!(links.get("Wi-Fi").unwrap().egress(), Egress::Blocked);
        assert_eq!(links.get("Ethernet").unwrap().egress(), Egress::Direct);
        assert!(links.dns_needs_tunnel());
        vpn.stop().await;

        let vpn = start_without_dns(configs(&dir).unwrap(), false, &links).await;
        for link in links.all() {
            assert_eq!(link.egress(), Egress::Blocked);
        }
        vpn.stop().await;
        fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn a_failed_config_says_why() {
        let dir = temp_dir("error");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let text = "not a wireguard config SECRET-MARKER";
        fs::write(dir.join("Wi-Fi.conf"), text).unwrap();
        let links = test_links(&["Wi-Fi"]);
        let wifi = links.get("Wi-Fi").unwrap();

        let vpn = start_without_dns(configs(&dir).unwrap(), false, &links).await;
        let error = wifi.vpn_error().expect("failed config should say why");
        assert!(!error.contains(text));
        assert!(!error.contains("SECRET-MARKER"));
        vpn.stop().await;
        assert_eq!(wifi.vpn_error(), None);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn failing_dns_guard_restores_direct() {
        let dir = temp_dir("guard");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("Wi-Fi.conf"), "not a wireguard config").unwrap();
        let links = test_links(&["Wi-Fi", "Ethernet"]);
        let denied = || Err(std::io::ErrorKind::PermissionDenied.into());
        let result = start_with(configs(&dir).unwrap(), false, &links, denied).await;
        assert!(result.is_err());
        for link in links.all() {
            assert_eq!(link.egress(), Egress::Direct);
        }
        fs::remove_dir_all(&dir).unwrap();
    }
}
