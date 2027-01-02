//! What the popup shows, gathered in one place and sent as JSON.

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::time::Instant;

use serde::Serialize;

use super::settings::VpnMode;
use super::state::{AppState, FlowCount};
use crate::engine::{TUN_V4, TUN_V6};
use crate::net::links::{smooth, Egress, HealthState};
use crate::net::router::{Proto, Via};
use crate::sys;

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    /// "windows", "linux" or "macos", for the wording that differs.
    pub platform: &'static str,
    /// The running version, shown next to "Check for updates".
    pub version: &'static str,
    pub on: bool,
    pub busy: bool,
    pub elevated: bool,
    /// Whether turning on can ask for the permissions it needs: not from an
    /// AppImage on Linux.
    pub can_elevate: bool,
    pub error: Option<String>,
    pub ipv6: bool,
    /// Bytes per second across every network.
    pub rx_rate: u64,
    pub tx_rate: u64,
    pub connections: usize,
    pub today_bytes: u64,
    pub links: Vec<LinkStatus>,
    pub settings: SettingsStatus,
    pub vpn: VpnPool,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnPool {
    pub active: bool,
    pub configs: Vec<VpnPoolConfig>,
    pub networks: Vec<String>,
    pub bypass: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnPoolConfig {
    pub name: String,
    /// Link id, when a running network holds this config.
    pub network: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LinkStatus {
    pub id: String,
    pub name: String,
    pub description: String,
    /// "wifi", "ethernet", "phone", "cellular" or "other".
    pub kind: &'static str,
    pub address: Option<String>,
    pub gateway: Option<String>,
    /// Speed the adapter reports, bits per second.
    pub speed_bps: Option<u64>,
    pub latency_ms: Option<u32>,
    /// "up", "down" or "unknown".
    pub health: &'static str,
    /// Connected, with an address and a gateway.
    pub present: bool,
    /// The network the system uses on its own.
    pub is_default: bool,
    pub enabled: bool,
    pub weight: u32,
    pub rx_rate: u64,
    pub tx_rate: u64,
    /// Percent of the current traffic, for the share ring.
    pub share: u8,
    pub connections: u32,
    pub vpn: VpnStatus,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnStatus {
    pub state: &'static str,
    pub config: Option<String>,
    pub reason: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingsStatus {
    pub adaptive: bool,
    pub sticky: bool,
    pub capture_ipv6: bool,
    pub dns: Vec<String>,
    pub start_on_login: bool,
    pub check_updates: bool,
    pub hide_unavailable: bool,
    pub vpn_enabled: bool,
    pub vpn_mode: VpnMode,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Connection {
    pub id: u64,
    /// "tcp" or "udp".
    pub proto: &'static str,
    /// Executable name of the app, such as `chrome.exe`.
    pub app: Option<String>,
    pub host: Option<String>,
    pub destination: String,
    pub link_id: Option<String>,
    pub link_name: Option<String>,
    pub rx: u64,
    pub tx: u64,
    pub rx_rate: u64,
    pub tx_rate: u64,
    pub seconds: u64,
    pub skips_vpn: bool,
}

/// Below this much download, in bytes/s, the ring turns to showing connections.
const IDLE_RATE: u64 = 4 * 1024;
/// Why a tunnel is up but its probes fail.
const NO_ANSWER: &str = "The VPN server isn't answering";

/// The VPN state shown for one network.
pub fn vpn_status(
    active: bool,
    present: bool,
    enabled: bool,
    egress: Egress,
    health: HealthState,
    config: Option<&str>,
    error: Option<&str>,
) -> VpnStatus {
    let status = |state, config: Option<&str>, reason: Option<&str>| VpnStatus {
        state,
        config: config.map(str::to_owned),
        reason: reason.map(str::to_owned),
    };
    if !active || !present || !enabled {
        return status("none", None, None);
    }
    if let Some(error) = error {
        return status("failed", config, Some(error));
    }
    match egress {
        Egress::Tunnel { .. } => match health {
            HealthState::Unknown => status("connecting", config, None),
            HealthState::Up => status("connected", config, None),
            HealthState::Down => status("failed", config, Some(NO_ANSWER)),
        },
        Egress::Blocked if config.is_some() => status("connecting", config, None),
        Egress::Blocked => status("blocked", None, None),
        Egress::Direct => status("direct", None, None),
    }
}

/// What each network's share is measured by: where the downloads go, matching
/// the rates beside the ring; with next to nothing flowing, where the
/// connections are. In between the two are mixed, so the ring doesn't flip
/// back and forth while the traffic hovers around the limit.
fn share_basis(rates: &[u64], connections: &[u64]) -> Vec<u64> {
    /// Fine enough that turning fractions into whole numbers doesn't show.
    const SCALE: f64 = 1_000_000.0;
    let total_rate: u64 = rates.iter().sum();
    let total_connections: u64 = connections.iter().sum();
    if total_rate >= IDLE_RATE || total_connections == 0 {
        return rates.to_vec();
    }
    let by_rate = total_rate as f64 / IDLE_RATE as f64;
    rates
        .iter()
        .zip(connections)
        .map(|(&rate, &connections)| {
            let rate_share = rate as f64 / total_rate.max(1) as f64;
            let connection_share = connections as f64 / total_connections as f64;
            ((rate_share * by_rate + connection_share * (1.0 - by_rate)) * SCALE) as u64
        })
        .collect()
}

/// Each value's share of the total as whole percents that add up to 100
/// (largest remainder), or all zeros when there's nothing to share.
pub fn percents(values: &[u64]) -> Vec<u8> {
    let total: u64 = values.iter().sum();
    if total == 0 {
        return vec![0; values.len()];
    }
    let exact: Vec<f64> = values
        .iter()
        .map(|&v| v as f64 * 100.0 / total as f64)
        .collect();
    let mut out: Vec<u8> = exact.iter().map(|e| e.floor() as u8).collect();
    let mut left = 100 - out.iter().map(|&p| p as u32).sum::<u32>();
    let mut order: Vec<usize> = (0..values.len()).collect();
    order.sort_by(|&a, &b| (exact[b] - exact[b].floor()).total_cmp(&(exact[a] - exact[a].floor())));
    for i in order {
        if left == 0 {
            break;
        }
        out[i] += 1;
        left -= 1;
    }
    out
}

pub fn build(state: &AppState) -> Status {
    let settings = state.settings();
    let default_id = state.links.default_link().map(|l| l.id.clone());
    let flows = state.flows.read().unwrap().clone();
    let on = flows.is_some();
    let active = on && state.links.dns_needs_tunnel();
    let all_links = state.links.all();
    #[cfg(windows)]
    let folder: Vec<String> = match crate::engine::pool_configs(state.vpn_dir()) {
        Ok(configs) => configs
            .into_iter()
            .map(|config| config.name)
            .collect::<Vec<_>>(),
        Err(err) => {
            log::debug!("couldn't read VPN configs: {err}");
            Vec::new()
        }
    };
    #[cfg(not(windows))]
    let folder: Vec<String> = Vec::new();
    let pool_configs_order = crate::engine::ordered(&settings.vpn_configs, &folder);
    let present_ids: Vec<(String, bool)> = all_links
        .iter()
        .map(|link| (link.id.clone(), link.info().present))
        .collect();
    let pool_networks = settings.vpn_networks_visible(&present_ids);
    let mut links: Vec<LinkStatus> = all_links
        .iter()
        .map(|link| {
            let info = link.info();
            let prefs = settings.link(&link.id);
            let (health, latency_ms) = {
                let h = link.health.lock().unwrap();
                (h.state, h.latency_ms)
            };
            let (rx_rate, tx_rate) = {
                let r = link.rates.lock().unwrap();
                (r.rx_rate, r.tx_rate)
            };
            let note = link.vpn_note();
            let vpn = vpn_status(
                active,
                info.present,
                prefs.enabled,
                link.egress(),
                health,
                note.config.as_deref(),
                note.error.as_deref(),
            );
            LinkStatus {
                id: link.id.clone(),
                name: prefs.label.clone().unwrap_or(info.name),
                description: info.description,
                kind: info.kind,
                address: info
                    .ipv4
                    .map(|a| a.to_string())
                    .or(info.ipv6.map(|a| a.to_string())),
                gateway: info.gateway,
                speed_bps: info.speed_bps,
                latency_ms,
                health: match health {
                    HealthState::Up => "up",
                    HealthState::Down => "down",
                    HealthState::Unknown => "unknown",
                },
                present: info.present,
                is_default: default_id.as_deref() == Some(link.id.as_str()),
                enabled: prefs.enabled,
                weight: prefs.weight,
                rx_rate,
                tx_rate,
                share: 0,
                connections: link.stats.tcp_active.load(Ordering::Relaxed)
                    + link.stats.udp_active.load(Ordering::Relaxed),
                vpn,
            }
        })
        .collect();

    let rates: Vec<u64> = links.iter().map(|l| l.rx_rate).collect();
    let connections: Vec<u64> = links.iter().map(|l| l.connections as u64).collect();
    let shares = percents(&share_basis(&rates, &connections));
    for (link, share) in links.iter_mut().zip(shares) {
        link.share = share;
    }
    // The default network first, then connected ones, as in the design.
    links.sort_by_key(|l| (!l.is_default, !l.present));

    let vpn = VpnPool {
        active,
        configs: pool_configs_order
            .iter()
            .map(|name| {
                let network = if on && settings.vpn_enabled {
                    all_links
                        .iter()
                        .find(|link| {
                            let info = link.info();
                            info.present
                                && settings.link(&link.id).enabled
                                && link.vpn_note().config.as_deref() == Some(name.as_str())
                        })
                        .map(|link| link.id.clone())
                } else {
                    None
                };
                VpnPoolConfig {
                    name: name.clone(),
                    network,
                }
            })
            .collect(),
        networks: pool_networks,
        bypass: settings.vpn_bypass.clone(),
    };
    Status {
        platform: std::env::consts::OS,
        version: env!("CARGO_PKG_VERSION"),
        on,
        busy: state.busy.load(Ordering::Relaxed),
        elevated: sys::is_elevated(),
        can_elevate: sys::can_elevate(),
        error: state.error.lock().unwrap().clone(),
        ipv6: on && settings.capture_ipv6,
        rx_rate: links.iter().map(|l| l.rx_rate).sum(),
        tx_rate: links.iter().map(|l| l.tx_rate).sum(),
        connections: flows.map_or(0, |f| f.len()),
        today_bytes: state.usage.lock().unwrap().today(sys::local_date()),
        links,
        settings: SettingsStatus {
            adaptive: settings.adaptive,
            sticky: settings.sticky,
            capture_ipv6: settings.capture_ipv6,
            dns: settings.dns.iter().map(|d| d.to_string()).collect(),
            start_on_login: state.start_on_login.load(Ordering::Relaxed),
            check_updates: settings.check_updates,
            hide_unavailable: settings.hide_unavailable,
            vpn_enabled: settings.vpn_enabled,
            vpn_mode: settings.vpn_mode,
        },
        vpn,
    }
}

/// The text shown when hovering over the tray icon.
pub fn tooltip(status: &Status) -> String {
    if !status.on {
        return "MultiPath — off".into();
    }
    let combining = status
        .links
        .iter()
        .filter(|l| l.present && l.enabled && l.health != "down")
        .filter(|l| !matches!(l.vpn.state, "blocked" | "failed"))
        .count();
    match combining {
        1 => "MultiPath — on, 1 network".into(),
        n => format!("MultiPath — combining {n} networks"),
    }
}

/// Every flow being relayed, busiest first.
pub fn connections(state: &AppState) -> Vec<Connection> {
    let Some(flows) = state.flows.read().unwrap().clone() else {
        return Vec::new();
    };
    let flows = flows.snapshot();
    let owners = sys::socket_owners(TUN_V4, TUN_V6);
    let mut names: HashMap<u32, Option<String>> = HashMap::new();
    let link_names: HashMap<String, String> = build_link_names(state);

    let now = Instant::now();
    let mut counts = state.flow_counts.lock().unwrap();
    let elapsed = counts
        .at
        .map(|at| now.duration_since(at))
        .filter(|e| !e.is_zero());
    let mut seen = HashMap::with_capacity(flows.len());
    let mut list: Vec<Connection> = flows
        .iter()
        .map(|flow| {
            let rx = flow.rx.load(Ordering::Relaxed);
            let tx = flow.tx.load(Ordering::Relaxed);
            let before = counts.flows.get(&flow.id).copied().unwrap_or(FlowCount {
                rx,
                tx,
                rx_rate: 0,
                tx_rate: 0,
            });
            // Smoothed like the networks' speeds, which also keeps the list,
            // sorted by speed, from reshuffling every second.
            let rate = |now: u64, before: u64, shown: u64| match elapsed {
                Some(elapsed) => {
                    let sample = now.saturating_sub(before) as f64 / elapsed.as_secs_f64();
                    smooth(shown, sample as u64, elapsed)
                }
                None => shown,
            };
            let rx_rate = rate(rx, before.rx, before.rx_rate);
            let tx_rate = rate(tx, before.tx, before.tx_rate);
            seen.insert(
                flow.id,
                FlowCount {
                    rx,
                    tx,
                    rx_rate,
                    tx_rate,
                },
            );
            let tcp = flow.proto == Proto::Tcp;
            let app = owners.get(&(tcp, flow.src.port())).and_then(|&pid| {
                names
                    .entry(pid)
                    .or_insert_with(|| sys::process_name(pid))
                    .clone()
            });
            let link_id = flow.link.get().cloned();
            Connection {
                id: flow.id,
                proto: if tcp { "tcp" } else { "udp" },
                app,
                host: flow.host.get().cloned(),
                destination: flow.dst.to_string(),
                link_name: link_id.as_ref().and_then(|id| link_names.get(id).cloned()),
                link_id,
                rx,
                tx,
                rx_rate,
                tx_rate,
                seconds: now.duration_since(flow.started).as_secs(),
                skips_vpn: flow.via() == Via::Direct,
            }
        })
        .collect();
    counts.at = Some(now);
    counts.flows = seen;
    list.sort_by_key(|c| std::cmp::Reverse((c.rx_rate + c.tx_rate, c.rx + c.tx)));
    list
}

fn build_link_names(state: &AppState) -> HashMap<String, String> {
    let settings = state.settings();
    state
        .links
        .all()
        .iter()
        .map(|l| {
            let name = settings.link(&l.id).label.unwrap_or_else(|| l.info().name);
            (l.id.clone(), name)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::Flows;
    use crate::net::links::{Egress, HealthState, Link, LinkInfo};
    use crate::net::router::{Lease, Via};
    use std::sync::Arc;

    fn tunnel() -> Egress {
        Egress::Tunnel {
            if_index: 42,
            ipv4: std::net::Ipv4Addr::new(10, 9, 0, 2),
        }
    }

    #[test]
    fn settings_status_lists_the_vpn_switch() {
        let status = SettingsStatus {
            adaptive: true,
            sticky: false,
            capture_ipv6: false,
            dns: Vec::new(),
            start_on_login: false,
            check_updates: false,
            hide_unavailable: false,
            vpn_enabled: false,
            vpn_mode: VpnMode::Lockdown,
        };
        let json = serde_json::to_string(&status).unwrap();
        assert!(json.contains(r#""vpnEnabled":false"#), "{json}");
    }

    fn expect(state: &'static str, config: Option<&str>, reason: Option<&str>) -> VpnStatus {
        VpnStatus {
            state,
            config: config.map(str::to_owned),
            reason: reason.map(str::to_owned),
        }
    }

    #[test]
    fn vpn_status_covers_every_state() {
        assert_eq!(
            vpn_status(
                false,
                true,
                true,
                Egress::Direct,
                HealthState::Unknown,
                None,
                None
            ),
            expect("none", None, None)
        );
        assert_eq!(
            vpn_status(
                false,
                true,
                true,
                Egress::Direct,
                HealthState::Unknown,
                Some("home"),
                None
            ),
            expect("none", None, None)
        );
        assert_eq!(
            vpn_status(
                true,
                true,
                true,
                tunnel(),
                HealthState::Unknown,
                Some("home"),
                None
            ),
            expect("connecting", Some("home"), None)
        );
        assert_eq!(
            vpn_status(
                true,
                true,
                true,
                tunnel(),
                HealthState::Up,
                Some("home"),
                None
            ),
            expect("connected", Some("home"), None)
        );
        assert_eq!(
            vpn_status(
                true,
                true,
                true,
                tunnel(),
                HealthState::Down,
                Some("home"),
                None
            ),
            expect(
                "failed",
                Some("home"),
                Some("The VPN server isn't answering")
            )
        );
        assert_eq!(
            vpn_status(
                true,
                true,
                true,
                Egress::Blocked,
                HealthState::Unknown,
                Some("home"),
                Some("Config error: missing Endpoint")
            ),
            expect(
                "failed",
                Some("home"),
                Some("Config error: missing Endpoint")
            )
        );
        assert_eq!(
            vpn_status(
                true,
                true,
                true,
                tunnel(),
                HealthState::Up,
                Some("home"),
                Some("Config error: missing Endpoint")
            ),
            expect(
                "failed",
                Some("home"),
                Some("Config error: missing Endpoint")
            )
        );
        assert_eq!(
            vpn_status(
                true,
                true,
                true,
                Egress::Blocked,
                HealthState::Unknown,
                Some("home"),
                None
            ),
            expect("connecting", Some("home"), None)
        );
        assert_eq!(
            vpn_status(
                true,
                true,
                true,
                Egress::Blocked,
                HealthState::Unknown,
                None,
                None
            ),
            expect("blocked", None, None)
        );
        assert_eq!(
            vpn_status(
                true,
                true,
                true,
                Egress::Direct,
                HealthState::Unknown,
                Some("home"),
                None
            ),
            expect("direct", None, None)
        );
        assert_eq!(
            vpn_status(
                true,
                true,
                true,
                Egress::Direct,
                HealthState::Unknown,
                None,
                None
            ),
            expect("direct", None, None)
        );
    }

    #[test]
    fn vpn_status_is_none_when_absent_or_switched_off() {
        assert_eq!(
            vpn_status(
                true,
                false,
                true,
                tunnel(),
                HealthState::Down,
                Some("home"),
                Some("Config error")
            ),
            expect("none", None, None)
        );
        assert_eq!(
            vpn_status(
                true,
                true,
                false,
                tunnel(),
                HealthState::Up,
                Some("home"),
                None
            ),
            expect("none", None, None)
        );
        assert_eq!(
            vpn_status(
                true,
                false,
                false,
                Egress::Blocked,
                HealthState::Unknown,
                None,
                None
            ),
            expect("none", None, None)
        );
    }

    #[test]
    fn shares_turn_gradually_from_connections_to_downloads() {
        let share = |rates: &[u64]| percents(&share_basis(rates, &[1, 3]))[0];
        assert_eq!(share(&[0, 0]), 25);
        assert_eq!(share(&[IDLE_RATE / 2, 0]), 63);
        assert_eq!(share(&[IDLE_RATE - 1, 0]), 100);
        assert_eq!(share(&[IDLE_RATE, 0]), 100);
        assert_eq!(percents(&share_basis(&[10, 30], &[0, 0])), vec![25, 75]);
    }

    #[test]
    fn percents_add_up_to_100() {
        assert_eq!(percents(&[296, 182]), vec![62, 38]);
        assert_eq!(percents(&[1, 1, 1]), vec![34, 33, 33]);
        assert_eq!(percents(&[5, 0]), vec![100, 0]);
        assert_eq!(percents(&[0, 0]), vec![0, 0]);
        assert_eq!(percents(&[]), Vec::<u8>::new());
    }

    fn test_state(name: &str) -> AppState {
        let dir =
            std::env::temp_dir().join(format!("multipath-status-{name}-{}", std::process::id()));
        AppState::new(dir, false)
    }

    #[test]
    fn status_carries_the_bypass_list() {
        let state = test_state("bypass");
        state.settings.lock().unwrap().vpn_bypass = vec!["Discord.exe".into(), "Zoom.exe".into()];
        let status = build(&state);
        assert_eq!(status.vpn.bypass, ["Discord.exe", "Zoom.exe"]);
        let json = serde_json::to_value(&status.vpn).unwrap();
        assert_eq!(
            json["bypass"],
            serde_json::json!(["Discord.exe", "Zoom.exe"])
        );
    }

    #[test]
    fn connections_mark_only_direct_flows_as_skipping_the_vpn() {
        let state = test_state("skips");
        let link = Arc::new(Link::new(
            "wifi".into(),
            LinkInfo {
                if_index: 1,
                name: "wifi".into(),
                description: String::new(),
                kind: "wifi",
                ipv4: Some(std::net::Ipv4Addr::new(192, 168, 1, 2)),
                ipv6: None,
                gateway: None,
                speed_bps: None,
                present: true,
            },
        ));
        let flows = Arc::new(Flows::default());
        let direct = flows.open(
            Proto::Tcp,
            "10.77.0.1:40001".parse().unwrap(),
            "1.1.1.1:443".parse().unwrap(),
        );
        let lease = Lease::new(link.clone(), Proto::Tcp, link.direct_epoch(), Via::Direct);
        direct.carried_by(&lease);
        let vpn = flows.open(
            Proto::Tcp,
            "10.77.0.1:40002".parse().unwrap(),
            "8.8.8.8:443".parse().unwrap(),
        );
        let lease = Lease::new(link.clone(), Proto::Tcp, link.epoch(), Via::Vpn);
        vpn.carried_by(&lease);
        *state.flows.write().unwrap() = Some(flows);

        let list = connections(&state);
        let find = |id| list.iter().find(|c| c.id == id).unwrap();
        assert!(find(direct.id).skips_vpn);
        assert!(!find(vpn.id).skips_vpn);
        assert!(serde_json::to_string(find(direct.id))
            .unwrap()
            .contains(r#""skipsVpn":true"#));
    }
}
