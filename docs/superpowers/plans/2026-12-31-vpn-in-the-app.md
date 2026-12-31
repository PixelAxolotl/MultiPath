# VPN Configs in the App Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Attach a WireGuard config to any network from the popup, with a Lockdown and a Relaxed mode.

**Architecture:** `net/` learns which links may send directly and that DNS needs a tunnel. `engine/vpn.rs` applies the mode and records why a tunnel failed. `app/` stores configs, opens the file picker and reports states. The popup gets a VPN section and shields.

**Tech Stack:** Rust, Tauri v2, `tauri-plugin-dialog` 2 (from Rust only), React, TypeScript, Vitest.

**Spec:** `docs/superpowers/specs/2026-12-31-vpn-in-the-app-design.md`

## Global Constraints

- VPN code is Windows only, behind `#[cfg(windows)]`; Linux and macOS must build and pass clippy `-D warnings` with nothing unused.
- `unsafe` and `windows_sys` only in `src-tauri/src/sys/`. `net/` knows nothing about the TUN or Tauri. Only `src/api/` calls Tauri.
- Keys and config contents never reach the popup, a log, an error message or `settings.json`.
- No new entries in `src-tauri/capabilities/default.json`.
- UI uses the tokens in `src/styles/tokens.css` and existing classes where they fit; popup width 360 px.
- With no config attached, behaviour is unchanged.
- Branch `spike/per-network-wireguard`. Commit locally by path, no attribution trailers. Never push.
- Never read, list, change or log anything in `%APPDATA%\dev.multipath.app`. Never start the app or run ignored tests. Tests use temporary folders and keys made at test time.
- `$env:CARGO_TARGET_DIR="C:\Users\thorz\.cargo-target\multipath"`

## Review Focus

1. Relaxed, and a network with a config is plugged in after turning on: blocked, never direct (Task 1).
2. Relaxed, DNS while a direct network is less busy: still uses a tunnel, and fails if there is none (Task 1).
3. Picking the same file for two networks: refused, naming the other network (Task 3).
4. Cancelling the file picker: nothing changes, no error (Task 3).
5. Replacing a config with a broken file: refused, and the old config stays (Task 3).

---

### Task 1: Decide per network, and keep DNS in tunnels

**Files:** Modify `src-tauri/src/net/links.rs`, `net/router.rs`, `engine/tcp.rs`, `engine/udp.rs`, `engine/vpn.rs`.

**Interfaces — Produces:**
```rust
#[derive(Clone, Debug, Default, PartialEq)]
pub struct EgressPolicy {
    /// What a link without a config does.
    pub default: Egress,
    /// Adapter names that need a tunnel: Blocked until they get one.
    pub tunnelled: Vec<String>,
    /// DNS may only leave through a tunnel.
    pub dns_needs_tunnel: bool,
}
impl Links { pub fn set_egress_policy(&self, policy: EgressPolicy); pub fn dns_needs_tunnel(&self) -> bool; }
impl Link  { pub fn set_vpn_error(&self, error: Option<String>); pub fn vpn_error(&self) -> Option<String>; }
impl Router { pub fn bind_udp(&self, dest: SocketAddr, sticky_key: Option<&str>) -> io::Result<(Lease, UdpSocket)>; }
```
`set_egress_policy` replaces `set_default_egress`, is atomic with `refresh()`, applies to all links present and future, and clears every `vpn_error`. Names match ASCII case-insensitively. `EgressPolicy::default()` means everything Direct.

- [x] **Step 1: Failing tests**
  - `links.rs` `a_tunnelled_network_added_later_is_blocked`: policy `{default: Direct, tunnelled: ["wi-fi"], ..}`; adding "Wi-Fi" gives `Blocked`, adding "Ethernet" gives `Direct`.
  - `links.rs` `a_new_policy_clears_vpn_errors`.
  - `router.rs` `dns_only_uses_tunnels`: links a (Direct) and b (Tunnel), `dns_needs_tunnel` true. The choice for port 53 is always `b`, even with several leases on `b`; for port 443 `a` is chosen when `b` is busier.
  - `router.rs` `dns_fails_without_a_tunnel`: only a Direct link, port 53 gives no link; with `dns_needs_tunnel` false it gives the link.
  - `router.rs` `a_sticky_key_never_moves_dns_to_a_direct_link`.
- [x] **Step 2:** `cargo test net::` fails on the new tests.
- [x] **Step 3:** Implement. The port-53 rule covers TCP and UDP and lives in `Router`, in one place, shared by `connect_tcp` and `bind_udp`. `choose(v6, key, exclude)` keeps its signature for its other callers.
- [x] **Step 4:** fmt, clippy `-D warnings`, full tests pass.
- [x] **Step 5:** Commit `Let some networks need a tunnel while others send directly`.

### Task 2: Lockdown and Relaxed in the engine

**Files:** Modify `src-tauri/src/engine/vpn.rs`, `engine/mod.rs`, `app/state.rs`, `app/settings.rs`.

**Interfaces — Consumes:** Task 1. **Produces:**
```rust
// app/settings.rs, all systems; serialised "lockdown" / "relaxed"
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum VpnMode { #[default] Lockdown, Relaxed }
// Settings gains: pub vpn_mode: VpnMode
// engine/mod.rs, Windows only; replaces EngineConfig.vpn_dir
pub struct VpnConfig { pub dir: PathBuf, pub relaxed: bool }
// EngineConfig gains: #[cfg(windows)] pub vpn: Option<VpnConfig>
```

- [x] **Step 1: Failing tests**
  - `vpn.rs` `relaxed_leaves_networks_without_a_config_direct`: a broken `Wi-Fi.conf`, links Wi-Fi and Ethernet, relaxed: Wi-Fi `Blocked`, Ethernet `Direct`. Not relaxed: both `Blocked`.
  - `vpn.rs` `a_failed_config_says_why`: Wi-Fi's `vpn_error()` is `Some` and doesn't contain the file's text; after `stop` it is `None`.
  - `settings.rs` `lockdown_unless_chosen`: `{"on":false}` gives `Lockdown`; `{"vpnMode":"relaxed"}` gives `Relaxed`.
- [x] **Step 2:** They fail.
- [x] **Step 3:** Implement. Every reason that is logged for a present network is also its `vpn_error`. `tunnelled` holds all config names, present or not. `dns_needs_tunnel` is true in both modes.
- [x] **Step 4:** fmt, clippy, full tests pass.
- [x] **Step 5:** Commit `Add Lockdown and Relaxed VPN modes`.

### Task 3: Store configs, commands and status

**Files:** Create `src-tauri/src/app/vpn.rs`. Modify `app/mod.rs`, `app/commands.rs`, `app/state.rs`, `app/status.rs`, `app/settings.rs`, `lib.rs`, `Cargo.toml`.

**Interfaces — Produces:**
```rust
// app/vpn.rs, #[cfg(windows)]
pub fn attach(dir: &Path, adapter: &str, source: &Path) -> Result<(), String>;
pub fn detach(dir: &Path, adapter: &str) -> io::Result<()>;
// commands.rs, all systems (other systems answer Err)
async fn attach_vpn(app, id: String) -> Result<Status, String>
async fn detach_vpn(app, id: String) -> Result<Status, String>
// OptionChange gains vpn_mode: Option<VpnMode>; SettingsStatus gains vpn_mode
// LinkPrefs gains vpn_file: Option<String>  (the original file name, for display only)
// LinkStatus gains vpn: VpnStatus
pub struct VpnStatus { pub state: &'static str, pub file: Option<String>, pub reason: Option<String> }
```
JSON is camelCase. `state` is one of `none ready connecting connected failed blocked direct`.

- [x] **Step 1: Failing tests**
  - `app/vpn.rs`: `attach_copies_a_valid_config`; `attach_refuses_a_broken_file_and_keeps_the_old_one`; `attach_refuses_a_key_used_by_another_network` (the error names the network and not the key); `attaching_the_same_file_again_to_the_same_network_is_fine`; `attach_refuses_files_over_64_kib`; `detach_removes_only_that_config` (and a missing file is Ok).
  - `status.rs`: a pure `vpn_status(on, vpn_mode_on, egress, health, file, error) -> VpnStatus`, one assertion per state. A Tunnel whose health is Down is `failed` with reason `The VPN server isn't answering`.
- [x] **Step 2:** They fail.
- [x] **Step 3:** Implement. `attach` checks with `net::wg::config::parse`, writes a temporary file in `dir` and renames it over `<adapter>.conf`. The adapter name is `link.info().name`, never the label; refuse names holding path separators. `attach_vpn` opens the picker with `tauri-plugin-dialog` from Rust, off the async threads, with the popup as parent and a `.conf` filter. Cancelling returns the current status. After a change, `state.restart()` if on. `file` falls back to `<adapter>.conf` when `vpn_file` is unknown.
- [x] **Step 4:** fmt, clippy, full tests pass.
- [x] **Step 5:** Commit `Attach VPN configs to networks from the app`.

### Task 4: The popup

**Files:** Create `src/components/VpnPanel.tsx`, `src/components/VpnShield.tsx`, `src/lib/vpn.ts`, `src/lib/vpn.test.ts`. Modify `src/api/types.ts`, `src/api/commands.ts`, `src/views/Settings.tsx`, `src/views/Main.tsx`, `src/components/NetworkRow.tsx`, `src/lib/summary.ts`, `src/lib/summary.test.ts`, `src/lib/format.test.ts`, `src/styles/global.css`.

**Interfaces — Consumes** Task 3's JSON:
```ts
export type VpnMode = "lockdown" | "relaxed";
export type VpnState = "none" | "ready" | "connecting" | "connected" | "failed" | "blocked" | "direct";
export interface VpnStatus { state: VpnState; file: string | null; reason: string | null }
// LinkStatus.vpn: VpnStatus; SettingsStatus.vpnMode: VpnMode; OptionChange.vpnMode?: VpnMode
export const attachVpn = (id: string) => invoke<Status>("attach_vpn", { id });
export const detachVpn = (id: string) => invoke<Status>("detach_vpn", { id });
```
**Produces** in `lib/vpn.ts`: `vpnLinks(links)` (present or with a file), `vpnLabel(vpn)`, `vpnActive(status)` (on, and any link has a file), `vpnNotice(status): string | null`.

- [x] **Step 1: Failing tests** in `vpn.test.ts` and `summary.test.ts`:
  - Labels: ready `Ready`, connecting `Connecting…`, connected `Connected`, failed `Not working`, blocked `Blocked`, direct `Not protected`, none `No config`.
  - `vpnNotice`: on, a file attached, no link connecting or connected gives `No VPN is working, so nothing can connect.` in Lockdown and `No VPN is working, so sites can't be looked up.` in Relaxed; otherwise `null`.
  - `inUse` leaves out `blocked` and `failed` links.
- [x] **Step 2:** `npm test` fails on them.
- [x] **Step 3:** Implement. The section sits between "Share of new connections" and "App", on Windows only:
  - Title `VPN`. Mode: two-option segmented control (`role="radiogroup"`, arrow keys work), `Lockdown` and `Relaxed`. Below it `Networks without a working VPN are blocked.` or `Networks without a config connect normally and show your real address.`
  - A row per `vpnLinks`: name with its colour dot; below it the file name and label, or the reason when failed (yellow). Right side: `Add…` or a remove icon button. Remove swaps the row's right side for `Remove` and `Keep`.
  - While a command runs, that section's buttons are disabled. Errors use the page's existing notice.
  - Main: `VpnShield` after the network name while `vpnActive`: green `ShieldCheck` when connected, yellow `ShieldAlert` when failed or blocked, nothing otherwise, each with a text label for screen readers. `vpnNotice` shows in the existing notice when there's no other error.
- [x] **Step 4:** `npm run lint`, `npm test`, `npm run build` pass.
- [x] **Step 5:** Commit `Manage VPN configs in the popup`.

### Task 5: Live test (needs the user)

- [ ] Current configs appear in Settings › VPN and connect in Lockdown.
- [ ] Remove one: that network says Blocked. Switch to Relaxed: it says Not protected and carries traffic.
- [ ] `https://mullvad.net/en/check` shows no DNS leak in either mode.
- [ ] Add the config back through the picker. Adding the same file to the other network is refused.
- [ ] Turn off: internet works, no MultiPath adapters remain.
