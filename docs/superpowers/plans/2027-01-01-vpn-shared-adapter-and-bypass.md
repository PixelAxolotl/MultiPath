# Shared VPN Adapter and App Bypass Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** VPNs connect without waiting for Windows to start an adapter each, and chosen apps can skip the VPN.

**Architecture:** One long-lived `MultiPath` Wintun adapter owned by the app. A reader task sorts its packets between the packet stack and the tunnels by source address; each tunnel translates an internal 10.77.1.x address to its config's address. Relay sockets still use `Egress::Tunnel { if_index, ipv4 }`, now with the shared adapter's index and the internal address. Bypassed flows dial with the link's real `info()` and have their own health and epoch.

**Tech Stack:** Rust, tokio, tun 0.8 / Wintun, boringtun, etherparse, windows-sys; React + TypeScript popup.

**Spec:** `docs/superpowers/specs/2027-01-01-vpn-shared-adapter-and-bypass-design.md`

## Global Constraints

- Windows only behaviour; Linux and macOS must compile without warnings and behave as before.
- `unsafe`, `windows_sys` and `libc` only in `sys/`. `net/` knows nothing of the TUN or Tauri.
- Never log, show or commit keys or `.conf` contents. Never touch `%APPDATA%\dev.multipath.app`, start the app or run ignored tests.
- Fail closed: when anything is unclear, traffic stays in the VPN or is dropped.
- TDD. Each task: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`; popup changes also `npm run lint`, `npm test`, `npm run build`. Build in `C:\Users\thorz\.cargo-target\multipath-next`.
- Commit locally by path. No push, no attribution lines. Leave `MultiPath/` and `docs/superpowers/plans/2026-12-31-vpn-per-network.md` untracked.
- One-line comments, only for a why the code can't show.

## Review Focus

1. Two configs with the same address: each network's packets go only to its own tunnel.
2. A tunnel stops while its sockets still send: packets are dropped, never passed to the packet stack or another tunnel.
3. Off and on again quickly, or quitting while the adapter is being created: no second adapter, no routes, DNS servers or addresses left while off.
4. A port shared by a listed and an unlisted program: the flow stays in the VPN.
5. A 1500-byte UDP packet or a TCP site with full-size segments: both get through a 1280-1420 byte tunnel.

### Task 1: Translate packets between internal and VPN addresses

**Files:** Create `src-tauri/src/net/wg/translate.rs`; modify `src-tauri/src/net/wg/mod.rs`.

**Produces:**
```rust
pub struct Translator { /* internal, external: Ipv4Addr, mtu: u16 */ }
impl Translator {
    pub fn new(internal: Ipv4Addr, external: Ipv4Addr, mtu: u16) -> Translator;
    /// Empty when the packet must be dropped.
    pub fn outgoing(&self, packet: Vec<u8>) -> Vec<Vec<u8>>;
    pub fn incoming(&self, packet: Vec<u8>) -> Option<Vec<u8>>;
}
/// The IPv4 source, `None` for anything else or a malformed header.
pub fn ipv4_source(packet: &[u8]) -> Option<Ipv4Addr>;
```

- `outgoing` requires source == internal; `incoming` requires destination == external. Anything else, IPv6, or a malformed or truncated header is dropped and never panics.
- Checksums are updated incrementally (RFC 1624): IPv4 header, TCP, UDP. A UDP checksum of 0 stays 0, and a computed 0 becomes 0xffff. Only a first fragment has a TCP/UDP header.
- The MSS option of every SYN, both directions, is lowered to `mtu - 40`, never raised. A SYN without the option is left alone.
- Incoming ICMP errors quote our own packet: the quoted source is translated back too, with the quoted IPv4 checksum and the ICMP checksum corrected.
- An outgoing packet over `mtu` is split into fragments with offsets in multiples of 8, unless Don't Fragment is set; then it's dropped. An already fragmented packet keeps its offset and "more fragments" flag.

- [ ] **Step 1: Failing tests:** `a_round_trip_restores_the_packet` (TCP, UDP, ICMP echo, all checksums recomputed from scratch and compared); `udp_without_a_checksum_stays_without`; `later_fragments_change_only_the_ip_header`; `syn_mss_is_lowered_never_raised`; `an_icmp_error_finds_its_socket`; `a_large_udp_packet_is_split_and_reassembles`; `dont_fragment_packets_over_the_mtu_are_dropped`; `foreign_and_broken_packets_are_dropped` (every truncation length of a valid packet, IP options, IPv6, wrong address).
- [ ] **Step 2:** They fail.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** All checks pass; clippy may need one `#[cfg_attr(not(test), allow(dead_code))]`, removed in Task 2.
- [ ] **Step 5:** Commit `Translate packets for VPNs that share an adapter`.

### Task 2: Run every VPN on the MultiPath adapter

**Files:** Create `src-tauri/src/engine/adapter.rs` (Windows); modify `engine/mod.rs`, `engine/vpn.rs`, `net/links.rs` (drop the `VPN_TUN_PREFIX` filter), `sys/windows/{routes,mod}.rs`, new `sys/windows/dns.rs`.

**Consumes:** `Translator`, `ipv4_source`.

**Produces:**
```rust
pub struct SharedAdapter { /* device writer, if_index, sorter, reader task */ }
impl SharedAdapter {
    pub async fn open() -> io::Result<Arc<SharedAdapter>>;   // no routes, DNS or IPv6
    pub fn if_index(&self) -> u32;
    pub fn is_running(&self) -> bool;                        // the reader task is alive
    pub fn attach_stack(self: &Arc<Self>) -> StackPort;      // AsyncRead + AsyncWrite, detaches on drop
    pub fn add_tunnel(self: &Arc<Self>, external: Ipv4Addr, mtu: u16) -> io::Result<TunnelPort>;
}
pub struct TunnelPort { pub internal: Ipv4Addr, pub from_adapter: mpsc::Receiver<Vec<u8>>, pub to_adapter: mpsc::Sender<Vec<u8>>, /* guard */ }
// sys, Windows only
pub struct Address; // removes the address on drop
impl Address { pub fn add(if_index: u32, ip: IpAddr, prefix_len: u8, skip_as_source: bool) -> io::Result<Address>; }
pub struct AdapterDns; // clears the servers on drop
impl AdapterDns { pub fn set(if_index: u32, servers: &[IpAddr]) -> io::Result<AdapterDns>; } // SetInterfaceDnsSettings, IPv4 and IPv6
```

- `EngineConfig` gains `#[cfg(windows)] adapter: Arc<SharedAdapter>`. Windows start order: egress policy and DNS block, `permit_dns(adapter.if_index())`, IPv6 address, DNS servers, `PreferIpv4`, packet stack on `attach_stack()`, capture routes, then the tunnel manager. Nothing may be captured before the stack reads. Stop order: routes first as now, flows, tunnels, then the policy; DNS servers and IPv6 address go with the routes.
- The sorting decision is a pure function over `ipv4_source` and the registered tunnels, tested without a device: internal range 10.77.1.0/24 and registered -> that tunnel; in the range and not registered -> drop; else -> stack, or drop with no stack attached.
- One reader task owns reading. It never waits for the stack or a tunnel: full channels drop the packet, as a network card would. Count drops and log them at debug at most once a second. Stack channel 4096 packets, tunnel channels 1024.
- Internal addresses cycle through 1-254, skipping those in use, so one just freed is the last to be used again.
- `add_tunnel` returns only once a socket can bind to the new address (retry up to 1 s), so the first health check can't fail on it.
- `RealTunnels` uses `add_tunnel`; `Egress::Tunnel { if_index: adapter, ipv4: internal }`. Delete per-VPN adapters, their routes, DNS permits, slots and adapter names, with the code only they used. The manager's rules and the `TunnelOps` seam stay; tests change only where a removed field forces it.
- The outer socket is still pinned to the real card. A tunnel's stop drops its port before the next start, so a key never runs twice.
- `Engine::is_running` is false once `SharedAdapter::is_running` is.

- [ ] **Step 1: Failing tests:** sorting, including `the_same_vpn_address_twice_stays_apart` and `packets_from_a_stopped_tunnel_are_dropped`; `internal_addresses_arent_reused_at_once`; `a_full_stack_channel_doesnt_hold_up_tunnels`; a `StackPort` returns one packet per read and ends when the reader does.
- [ ] **Step 2:** They fail.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** All checks pass.
- [ ] **Step 5:** Commit `Run every VPN on the MultiPath adapter`.

### Task 3: Have the adapter ready before it's needed

**Files:** `src-tauri/src/app/state.rs`, `src-tauri/src/lib.rs`, `src-tauri/src/app/headless.rs` if it needs it.

**Produces:** `AppState::warm_adapter(&self)` (Windows), called in `setup` when elevated, after `clean_up_stale`, without delaying the popup.

- The adapter lives in its own async mutex in `AppState`. Turning on waits for a warm-up under way rather than starting a second one. A missing or dead adapter is replaced when turning on. A failed warm-up is only logged.
- Turning off, a DNS change, a restart and the VPN switch keep it. `RunEvent::Exit` and the macOS/Linux paths are otherwise as before; quitting drops it after the engine has stopped, and quitting during a warm-up must not hang.
- Log at info how long the adapter took, and how long each VPN took from start to its first successful check, with the network id and config name only.

- [ ] **Step 1: Failing tests** with an injected opener: `turning_on_waits_for_the_warm_up`, `a_dead_adapter_is_replaced`, `a_failed_warm_up_is_tried_again`, `off_and_on_keeps_the_adapter`.
- [ ] **Step 2:** They fail.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** All checks pass.
- [ ] **Step 5:** Commit `Have the adapter ready before MultiPath turns on`.

**Checkpoint:** controller review, debug build, and the user measures turning on and the A/B/C swap.

### Task 4: Send chosen apps around the VPN

**Files:** `net/balancer.rs` (`Policy.bypass: Vec<String>`), `net/links.rs`, `net/health.rs`, `net/router.rs`, `engine/{flows,tcp,udp,mod}.rs`, `sys/` (all three systems).

**Produces:**
```rust
// net::router
pub enum Via { Vpn, Direct }                       // Direct = skips the VPN
pub async fn connect_tcp(&self, dest: SocketAddr, sticky_key: Option<&str>, via: Via) -> io::Result<(Lease, TcpStream)>;
pub fn bind_udp(&self, dest: SocketAddr, sticky_key: Option<&str>, via: Via) -> io::Result<(Lease, UdpSocket)>;
pub fn via_for(&self, dest: SocketAddr, app: impl FnOnce() -> Option<String>) -> Via;
// net::links
pub fn direct_snapshot(&self) -> (u64, LinkInfo);   // direct epoch and the real card
pub fn direct_usable(&self) -> bool;
// sys
pub fn socket_owner(tcp: bool, local: SocketAddr) -> Option<u32>; // None if several processes match
```

- `via_for` is `Direct` only when VPN mode is active, the list isn't empty, `dest` is IPv4 and not port 53, and `app()` is listed (ASCII case-insensitive). `app` isn't called when an earlier condition fails. Non-Windows `socket_owner` may return `None`.
- The owner is looked up when the flow arrives, before reading its first bytes, off the async threads. UDP considers sockets on the adapter's address and the wildcard, IPv4 and IPv6 tables; two different processes -> `None`.
- The direct epoch grows when presence, IPv4 address or interface index changes, never for a VPN change. Direct health is separate, reset with that epoch, and checked only while VPN mode is active, the list isn't empty and the link isn't already `Egress::Direct`.
- A direct flow needs its link present, enabled, with an IPv4 address and direct health not Down. Sticky choices for direct flows use their own keys. `tcp::handle`'s early "can any network carry it" check respects `via`.
- `Lease` and `Flow` remember `via`; `close_flows_on_lost_links` compares a flow with the state of its own path, so a VPN change doesn't close direct flows, and a real address change does.

- [ ] **Step 1: Failing tests:** `only_listed_apps_skip_the_vpn`; `dns_ipv6_and_unknown_apps_stay_in_the_vpn`; `a_skipping_app_uses_a_blocked_network`; `a_vpn_change_keeps_direct_flows`; `a_new_address_closes_direct_flows`; `direct_flows_avoid_a_dead_network`; `a_shared_port_has_no_owner`; `an_empty_list_never_looks_up_the_app`; `a_switched_off_network_carries_no_direct_flows`.
- [ ] **Step 2:** They fail.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** All checks pass.
- [ ] **Step 5:** Commit `Let chosen apps skip the VPN`.

### Task 5: The "Skip the VPN" list in the popup

**Files:** `app/{settings,commands,status}.rs`, `lib.rs`, `sys/` (names of processes with sockets), `src/api/{types,commands}.ts`, `src/components/VpnPanel.tsx`, new `src/components/SkipVpnList.tsx`, `src/views/Connections.tsx`, styles.

**Produces:** `Settings.vpn_bypass: Vec<String>`; `status.vpn.bypass: string[]`; `Connection.skipsVpn: boolean`; commands `list_network_apps() -> string[]`, `add_bypass_app(name) -> Status`, `pick_bypass_app() -> Status`, `remove_bypass_app(name) -> Status`.

- Names are file names ending in `.exe`, without a path, at most 255 characters, unique without regard to case, in alphabetical order. `svchost.exe`, `System` and MultiPath's own program are refused with `<name> can't skip the VPN: Windows or MultiPath itself needs it.` and left out of `list_network_apps`, as are names already listed.
- No restart: a change goes through `update_settings` and the policy. One file picker at a time, shared with the config picker.
- Popup copy: title `Skip the VPN`; description `These apps connect directly and show your real address, even in Lockdown.`; empty `No apps skip the VPN.`; picker `Choose a file…`, and under it `An app that uses several programs needs each one added.`; after adding `Restart the app if it's already open.`
- Follows VpnPanel's busy, focus and Escape handling and existing tokens; long names end in an ellipsis with the full name as title. The app list scrolls inside the popup.

- [ ] **Step 1: Failing tests:** old settings load with an empty list; adding normalises and refuses as above; the running-app list is unique, sorted and filtered; popup helper tests in the existing style.
- [ ] **Step 2:** They fail.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** All checks pass.
- [ ] **Step 5:** Commit `Choose apps that skip the VPN`.

### Task 6: Review and live test

- [ ] Linux checks in WSL; controller review of each task; final review by the `reviewer` agent, each finding checked before fixing.
- [ ] CLAUDE.md describes the shared adapter, internal addresses and the bypass rule.
- [ ] User: turning on with two VPNs, and the A/B/C swap, timed from the log and compared with 33 s.
- [ ] User: download speed through a VPN is no worse than before.
- [ ] User: no DNS leak; a listed app shows the real address, an unlisted one the VPN's.
- [ ] User: while off, browsing works normally; after quitting no `MultiPath` adapter remains.
