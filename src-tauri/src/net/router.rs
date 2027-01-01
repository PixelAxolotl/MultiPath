//! Turns "open a connection to X" into a socket on the right network, with
//! one retry on another network if the first one fails.

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, RwLock};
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

/// A flow counted against its link for as long as this is alive.
pub struct Lease {
    pub link: Arc<Link>,
    proto: Proto,
    epoch: u64,
    meter: Arc<Meter>,
}

impl Lease {
    fn new(link: Arc<Link>, proto: Proto, epoch: u64) -> Lease {
        counter(&link, proto).fetch_add(1, Ordering::Relaxed);
        link.stats.opened.fetch_add(1, Ordering::Relaxed);
        let meter = link.meter();
        Lease {
            link,
            proto,
            epoch,
            meter,
        }
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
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
}

impl Router {
    pub fn new(links: Arc<Links>, policy: Policy) -> Router {
        Router {
            links,
            policy: RwLock::new(policy),
            sticky: Sticky::default(),
        }
    }

    pub fn set_policy(&self, policy: Policy) {
        let was_sticky = self.policy.read().unwrap().sticky;
        if was_sticky && !policy.sticky {
            self.sticky.clear();
        }
        *self.policy.write().unwrap() = policy;
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn enabled(&self, link_id: &str) -> bool {
        self.policy.read().unwrap().link(link_id).enabled
    }

    /// The best link for a flow to `dest`, skipping `exclude`. DNS may only
    /// leave through a tunnel when the policy says so.
    pub fn choose_dest(
        &self,
        dest: SocketAddr,
        sticky_key: Option<&str>,
        exclude: &[&str],
    ) -> Option<Arc<Link>> {
        let tunnel_only = dest.port() == DNS_PORT && self.links.dns_needs_tunnel();
        self.choose_from(dest.is_ipv6(), sticky_key, exclude, tunnel_only)
    }

    /// The best link for a new flow, skipping `exclude`. Sticky keys pin a
    /// site to the link it used before, while that link is still eligible.
    pub fn choose(
        &self,
        v6: bool,
        sticky_key: Option<&str>,
        exclude: &[&str],
    ) -> Option<Arc<Link>> {
        self.choose_from(v6, sticky_key, exclude, false)
    }

    fn choose_from(
        &self,
        v6: bool,
        sticky_key: Option<&str>,
        exclude: &[&str],
        tunnel_only: bool,
    ) -> Option<Arc<Link>> {
        let policy = self.policy.read().unwrap();
        if v6 && policy.block_ipv6 {
            return None;
        }
        let eligible: Vec<(Arc<Link>, u32)> = self
            .links
            .all()
            .into_iter()
            .filter(|l| !exclude.contains(&l.id.as_str()))
            .filter(|l| l.usable())
            .filter(|l| !tunnel_only || matches!(l.egress(), Egress::Tunnel { .. }))
            .filter(|l| {
                if v6 {
                    l.carries_ipv6()
                } else {
                    l.egress_info().ipv4.is_some()
                }
            })
            .filter_map(|l| {
                let p = policy.link(&l.id);
                p.enabled.then_some((l, p.weight))
            })
            .collect();

        let key = sticky_key.filter(|_| policy.sticky);
        if let Some(key) = key {
            if let Some(id) = self.sticky.get(key) {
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
            self.sticky.set(key, &link.id);
        }
        Some(link)
    }

    pub async fn connect_tcp(
        &self,
        dest: SocketAddr,
        sticky_key: Option<&str>,
    ) -> io::Result<(Lease, TcpStream)> {
        let mut failed: Vec<String> = Vec::new();
        let mut last_err = no_link();
        for _ in 0..ATTEMPTS {
            let exclude: Vec<&str> = failed.iter().map(String::as_str).collect();
            let Some(link) = self.choose_dest(dest, sticky_key, &exclude) else {
                break;
            };
            let (epoch, info) = link.egress_snapshot();
            let lease = Lease::new(link.clone(), Proto::Tcp, epoch);
            match dial::tcp(&info, dest, CONNECT_TIMEOUT).await {
                Ok(stream) => match opened_on_path(&link, epoch, lease, stream) {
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
    ) -> io::Result<(Lease, UdpSocket)> {
        let v6 = dest.is_ipv6();
        let mut failed: Vec<String> = Vec::new();
        let mut last_err = no_link();
        for _ in 0..ATTEMPTS {
            let exclude: Vec<&str> = failed.iter().map(String::as_str).collect();
            let Some(link) = self.choose_dest(dest, sticky_key, &exclude) else {
                break;
            };
            let (epoch, info) = link.egress_snapshot();
            match dial::udp(&info, v6) {
                Ok(socket) => {
                    let lease = Lease::new(link.clone(), Proto::Udp, epoch);
                    match opened_on_path(&link, epoch, lease, socket) {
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

fn opened_on_path<T>(link: &Link, epoch: u64, lease: Lease, socket: T) -> io::Result<(Lease, T)> {
    if link.epoch() != epoch {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "the network's path changed while connecting",
        ));
    }
    Ok((lease, socket))
}

fn no_link() -> io::Error {
    io::Error::new(io::ErrorKind::NetworkUnreachable, "no network is available")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::balancer::LinkPolicy;
    use crate::net::links::{Egress, EgressPolicy, LinkInfo};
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
            ));
        }
        let on_a = leases.iter().filter(|l| l.link.id == "a").count();
        assert_eq!(on_a, 6);
    }

    #[test]
    fn leases_release_their_slot() {
        let a = link("a", true, false);
        let lease = Lease::new(a.clone(), Proto::Udp, a.epoch());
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
        let _busy = Lease::new(busy_link.clone(), Proto::Tcp, busy_link.epoch());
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
        let _busy = Lease::new(first.clone(), Proto::Tcp, first.epoch());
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
        let lease = Lease::new(a.clone(), Proto::Tcp, epoch);
        a.set_egress(Egress::Blocked);
        let err = opened_on_path(&a, epoch, lease, ())
            .err()
            .expect("a dial across a path change must be refused");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
        assert_eq!(a.stats.failed.load(Ordering::Relaxed), 0);

        let (epoch, _) = a.egress_snapshot();
        let lease = Lease::new(a.clone(), Proto::Tcp, epoch);
        assert!(opened_on_path(&a, epoch, lease, ()).is_ok());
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
            .map(|_| Lease::new(b.clone(), Proto::Udp, b.epoch()))
            .collect();
        let dns: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let https: SocketAddr = "1.1.1.1:443".parse().unwrap();
        for _ in 0..5 {
            assert_eq!(r.choose_dest(dns, None, &[]).unwrap().id, "b");
        }
        for _ in 0..5 {
            assert_eq!(r.choose_dest(https, None, &[]).unwrap().id, "a");
        }
        drop(leases);
    }

    #[test]
    fn dns_fails_without_a_tunnel() {
        let r = router(vec![link("a", true, false)], Policy::default());
        let dns: SocketAddr = "8.8.8.8:53".parse().unwrap();
        r.links.set_egress_policy(dns_policy(true));
        assert!(r.choose_dest(dns, None, &[]).is_none());
        r.links.set_egress_policy(dns_policy(false));
        assert_eq!(r.choose_dest(dns, None, &[]).unwrap().id, "a");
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
        let _busy = Lease::new(b.clone(), Proto::Udp, b.epoch());
        let dns: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let https: SocketAddr = "1.1.1.1:443".parse().unwrap();
        assert_eq!(r.choose_dest(https, Some("site"), &[]).unwrap().id, "a");
        for _ in 0..3 {
            assert_eq!(r.choose_dest(dns, Some("site"), &[]).unwrap().id, "b");
        }
    }
}
