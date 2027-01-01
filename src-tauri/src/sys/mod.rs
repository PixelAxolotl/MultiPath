//! Thin wrappers over the OS APIs MultiPath needs: elevation, single
//! instance, adapter and clock queries, egress pinning, routes on the
//! virtual adapter, IPv4/IPv6 preference, socket owner lookup, and ICMP.
//!
//! Each OS has its own module with the same functions and types, so the
//! rest of the app doesn't need to know which one it runs on.

use std::collections::HashMap;
use std::net::SocketAddr;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "linux")]
pub use linux::*;
#[cfg(target_os = "macos")]
pub use macos::*;
#[cfg(windows)]
pub use windows::*;

/// Which process owns a local socket, keyed by (is_tcp, local port).
pub type SocketOwners = HashMap<(bool, u16), u32>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SocketRow {
    pub local: SocketAddr,
    pub remote: Option<SocketAddr>,
    pub pid: u32,
}

fn ip_matches(row: std::net::IpAddr, wanted: std::net::IpAddr, wildcard: bool) -> bool {
    if row == wanted {
        return true;
    }
    let mapped = |ip: std::net::IpAddr| match ip {
        std::net::IpAddr::V6(v6) => v6.to_ipv4_mapped().map(std::net::IpAddr::V4),
        std::net::IpAddr::V4(_) => None,
    };
    if mapped(row) == Some(wanted) || mapped(wanted) == Some(row) {
        return true;
    }
    if !wildcard {
        return false;
    }
    match (row, wanted) {
        (std::net::IpAddr::V6(row), std::net::IpAddr::V4(_)) => {
            row.is_unspecified() || row.to_ipv4_mapped().is_some_and(|v4| v4.is_unspecified())
        }
        (std::net::IpAddr::V4(row), std::net::IpAddr::V4(_)) => row.is_unspecified(),
        (std::net::IpAddr::V6(row), std::net::IpAddr::V6(_)) => row.is_unspecified(),
        (std::net::IpAddr::V4(_), std::net::IpAddr::V6(_)) => false,
    }
}

fn addr_matches(row: SocketAddr, wanted: SocketAddr, wildcard: bool) -> bool {
    row.port() == wanted.port() && ip_matches(row.ip(), wanted.ip(), wildcard)
}

/// The owning process of one local/remote socket pair, or `None` if unclear.
pub fn owner(
    rows: &[SocketRow],
    tcp: bool,
    local: SocketAddr,
    remote: Option<SocketAddr>,
) -> Option<u32> {
    let mut owner = None;
    for row in rows {
        if row.pid == 0 || !addr_matches(row.local, local, !tcp) {
            continue;
        }
        if tcp {
            let (Some(row_remote), Some(want_remote)) = (row.remote, remote) else {
                continue;
            };
            if !addr_matches(row_remote, want_remote, false) {
                continue;
            }
        }
        match owner {
            None => owner = Some(row.pid),
            Some(pid) if pid != row.pid => return None,
            Some(_) => {}
        }
    }
    owner
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(local: &str, remote: Option<&str>, pid: u32) -> SocketRow {
        SocketRow {
            local: local.parse().unwrap(),
            remote: remote.map(|r| r.parse().unwrap()),
            pid,
        }
    }

    #[test]
    fn tcp_needs_both_local_and_remote() {
        let rows = [
            row("10.77.0.1:52000", Some("1.1.1.1:443"), 42),
            row("10.77.0.1:52000", Some("8.8.8.8:443"), 43),
        ];
        let local: SocketAddr = "10.77.0.1:52000".parse().unwrap();
        assert_eq!(
            owner(&rows, true, local, Some("1.1.1.1:443".parse().unwrap())),
            Some(42)
        );
        assert_eq!(
            owner(&rows, true, local, Some("9.9.9.9:443".parse().unwrap())),
            None
        );
        assert_eq!(owner(&rows, true, local, None), None);
    }

    #[test]
    fn dual_stack_matches_on_both_sides() {
        let rows = [row(
            "[::ffff:10.77.0.1]:52000",
            Some("[::ffff:1.1.1.1]:443"),
            7,
        )];
        let local: SocketAddr = "10.77.0.1:52000".parse().unwrap();
        let remote: SocketAddr = "1.1.1.1:443".parse().unwrap();
        assert_eq!(owner(&rows, true, local, Some(remote)), Some(7));
    }

    #[test]
    fn udp_matches_local_address_and_wildcard_only() {
        let local: SocketAddr = "10.77.0.1:5353".parse().unwrap();
        for wildcard in ["0.0.0.0:5353", "[::]:5353", "[::ffff:0.0.0.0]:5353"] {
            let rows = [row(wildcard, None, 9)];
            assert_eq!(owner(&rows, false, local, None), Some(9), "{wildcard}");
        }
        let rows = [
            row("10.77.0.1:5353", None, 0),
            row("10.77.0.1:5353", None, 9),
        ];
        assert_eq!(owner(&rows, false, local, None), Some(9));
        let rows = [
            row("10.77.0.1:5353", None, 8),
            row("10.77.0.1:5353", None, 9),
        ];
        assert_eq!(owner(&rows, false, local, None), None);
    }
}
