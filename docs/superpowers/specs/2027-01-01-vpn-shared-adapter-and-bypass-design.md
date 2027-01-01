# One adapter for every VPN, and apps that skip the VPN: design

**Why:** Turning on with two VPNs took 33 s in the user's test of 2027-01-01. Windows started three Wintun adapters one after another (13 s, 10 s, 10 s; the driver start alone was 7-10 s each). The user also wants chosen apps to skip the VPN.

**Approved in chat on 2027-01-01:** one shared adapter, made ready when MultiPath opens; a "Skip the VPN" list matched by program file name. Windows only. Linux and macOS behave as before. Everything in `2027-01-01-vpn-pool-design.md` stays true.

## Approaches considered

| Approach | Why not, or why |
|---|---|
| **One shared adapter (chosen)** | A VPN costs an address and a socket, not a new device. Changes the core VPN code. |
| Keep one adapter per VPN, created early | Smaller, but opening MultiPath and every extra VPN still wait for Windows. |
| A second packet stack per VPN, no adapter | No adapter cost either, but every relay would need a second kind of socket. |

## Shared adapter

- The `MultiPath` adapter is created when MultiPath opens with administrator rights, and kept until it quits. While MultiPath is off it has no capture routes, no DNS servers and no IPv6 address, so Windows sends nothing through it. If it can't be created early, turning on tries again.
- Each running VPN gets an internal address from 10.77.1.1-254 on that adapter, marked so Windows never picks it for apps. Relay sockets bind to it exactly as they bind to a VPN adapter's address today.
- MultiPath sorts what it reads from the adapter: packets from an internal address go to that VPN, everything else to the packet stack. A packet from an internal address with no running VPN is dropped, never sent on.
- The internal address is swapped for the config's own address on the way out and back on the way in. Two configs may therefore have the same address, as some providers give every config.
- The adapter's packets can be 1500 bytes and a VPN's can't. TCP is told the smaller size during its handshake; larger UDP packets are split.
- An internal address isn't reused straight after a VPN stops, so an old connection can't slip into another VPN.
- Order when turning on: block networks and DNS, then routes, then VPNs.

**Expected result:** once the adapter is ready, turning on and swapping a VPN take about as long as a WireGuard handshake. To be measured, not promised.

## Apps that skip the VPN

- A list of program file names, such as `Discord.exe`, compared without regard to case. It only matters while the VPN is in use.
- Their IPv4 connections go straight out of the real networks, spread by the same balancer, in both modes, also on a network that is blocked or whose VPN is down.
- Anything unclear stays in the VPN: owner not found, several programs sharing the port, IPv6, ping, and port 53.
- Website name lookups stay in the VPN, because Windows makes them for all apps together.
- A network that carries skipping apps is also checked without the VPN, so they avoid one that is dead. These connections survive a VPN change and close when the real network goes.
- Changing the list affects new connections.
- `svchost.exe`, `System` and MultiPath itself can't be added: they'd take Windows' own traffic out of the VPN.

**Popup, Settings › VPN:** "Skip the VPN", each app with a remove button, and Add…, which lists programs using the network now and has "Choose a file…". Shown while the VPN switch is on. In Connections, these connections say "Skips VPN".

## Not in this step

Rules per network or website, including a program's child programs automatically, IPv6 inside VPNs, Linux and macOS.
