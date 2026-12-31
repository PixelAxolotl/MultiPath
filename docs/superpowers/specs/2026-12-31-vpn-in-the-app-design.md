# VPN configs in the app: design

**Why:** VPN per network works, but needs files with the right names in a hidden folder and an administrator terminal to see errors. It should be usable day to day from the popup.

**Approved in chat on 2026-12-31.** This is step 1. Step 2, apps that bypass the VPN (split tunnelling), gets its own design after step 1 works on the user's PC.

## Approaches

| Approach | Trade-off | Decision |
|---|---|---|
| A VPN section in Settings, files kept in the existing `wireguard` folder | Smallest change, current configs carry over | **Chosen** |
| Store configs inside `settings.json` | Private keys in a file people share when reporting bugs | Rejected |
| A VPN page of its own | A fourth page for two rows of content | Rejected |

## Behaviour (Windows only)

**Modes.** `Lockdown` is the default. VPN mode is on when at least one config is attached.

| | Lockdown | Relaxed |
|---|---|---|
| Network with a working tunnel | tunnel | tunnel |
| Network without a config | blocked | direct |
| Network whose config or tunnel fails | blocked | blocked |
| Network with a config, plugged in after turning on | blocked | blocked |

- DNS lookups only ever use a tunnel, in both modes. If no tunnel works, lookups fail, so Relaxed networks can't open sites by name either.
- With no config attached, MultiPath behaves as it did before the VPN work.

**Settings › VPN** has the mode, then one row per network that is present or has a config:
- No config: "Add…" opens the Windows file picker (`.conf`). The file is checked and copied. Errors say what is wrong, never file contents.
- Config: shows its original file name, its state, and a remove button that asks once more in place.
- The same key on two networks is refused, naming the other network.
- Changing a config or the mode while MultiPath is on restarts it.

**States:** `none`, `ready` (off), `connecting`, `connected`, `failed` with a reason, `blocked` (Lockdown, no config), `direct` (Relaxed, no config).

**Main page:** a shield next to each network's name while on: green when connected, yellow when failed or blocked. Blocked and failed networks don't count as "combining". If VPN mode is on and no tunnel works, a notice says so.

## Constraints and non-goals

- Keys and file contents never reach the popup, a log, an error or `settings.json`.
- The popup gets no file-system or dialog permissions; Rust opens the picker.
- Files stay `<adapter name>.conf`. Renaming the adapter in Windows detaches the config.
- Not in this step: split tunnelling, a kill switch while MultiPath is off or restarting, reconnecting a tunnel after a network's address changes (turn off and on), Linux and macOS.
- `design.pen` isn't updated: Pencil isn't connected. The UI reuses the existing rows, tokens and buttons.
