# VPN config list with live assignment: design

**Why:** Configs are attached to networks by hand, and a network that connects later or changes address needs MultiPath turned off and on. The user wants to give MultiPath a list of configs, rank configs and networks, and have it keep them matched while running.

**Approved in chat on 2027-01-01.** Replaces attaching a config per network (`2026-12-31-vpn-in-the-app-design.md`). Modes, the DNS rule and everything else there stay.

## Behaviour (Windows only)

Two ordered lists: configs and networks. Only networks that are present and switched on take part.

| Event | What happens |
|---|---|
| Turning on, or the user reorders a list | Matched from the top: first network gets the first config, and so on. Networks whose config doesn't change aren't touched. |
| A network connects | Gets the first spare config. With no spare, takes the config of the lowest-priority network below it that has one. |
| A network disconnects or is switched off | Its config goes to the highest-priority network without one, or becomes a spare. Others aren't touched. |
| A config fails on a network (won't start, or no answer for 20 s) | The network moves to the next spare that hasn't failed on it in the last 5 minutes. With none, it keeps its config and stays blocked until the config works. |
| A network's address changes | Its tunnel restarts with the same config. |
| A config is added | Goes to the highest-priority network without one, or to a failing network, or becomes a spare. |
| A config is removed | Only its network is affected. |
| Mode changed | Applies at once, without a restart. |
| First config added or last one removed while on | MultiPath restarts, as VPN mode itself turns on or off. Removing the last one warns first. |

**Never outside the VPN:** while VPN mode is on, a network that connects sends nothing until MultiPath has decided. A network holding a config is blocked until its tunnel is up, in both modes. Only in Relaxed, and only without a config, does a network connect directly. Connections opened before a network's path changed are closed, including ones being opened at that moment.

A key never runs in two tunnels: old tunnels stop before new ones start.

**Settings › VPN:** mode, the config list (Add…, up, down, remove) saying which network uses each one, and the network list (up, down) with each network's state.

**Files** stay in `wireguard\`, one `.conf` per config, named after the picked file. The same key twice is refused; the same name with another key gets ` (2)`. Existing files appear in the list under their present names.

## Not in this step

Split tunnelling, pinning a config to a network, moving open connections between networks, a kill switch while MultiPath is off or restarting, Linux and macOS.
