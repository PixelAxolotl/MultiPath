import type { LinkStatus, Status, VpnStatus } from "../api/types";

/** The list with one item swapped past its neighbour; at either end, unchanged. */
export function moved<T>(list: T[], index: number, by: -1 | 1): T[] {
  const next = [...list];
  const swap = index + by;
  if (swap < 0 || swap >= next.length) return next;
  [next[index], next[swap]] = [next[swap], next[index]];
  return next;
}

export function vpnSwitchText(enabled: boolean): string {
  return enabled
    ? "Send traffic through your WireGuard configs."
    : "Off. Networks connect directly and show your real address.";
}

/** What sits under a config's name: On/Spare, the last-config warning, or nothing while off. */
export function vpnConfigDetail(
  enabled: boolean,
  confirming: boolean,
  total: number,
  networkName: string | null,
): string | null {
  if (!enabled) return null;
  if (confirming && total === 1) {
    return "This is your last config. Traffic will connect without a VPN.";
  }
  return networkName ? `On ${networkName}` : "Spare";
}

export function vpnPriorityVisible(enabled: boolean, configCount: number, networkCount: number): boolean {
  return enabled && configCount > 0 && networkCount > 0;
}

/** The networks in the pool's order; ids with no known network are skipped. */
export function vpnNetworks(status: Status): LinkStatus[] {
  const byId = new Map(status.links.map((l) => [l.id, l]));
  return status.vpn.networks.flatMap((id) => {
    const link = byId.get(id);
    return link ? [link] : [];
  });
}

export function vpnLabel(vpn: VpnStatus): string {
  switch (vpn.state) {
    case "connecting":
      return "Connecting…";
    case "connected":
      return "Connected";
    case "failed":
      return "Not working";
    case "blocked":
      return "Blocked";
    case "direct":
      return "Not protected";
    default:
      return "";
  }
}

/** VPN mode is on only while MultiPath is on, with the pool active. */
export function vpnActive(status: Status): boolean {
  return status.on && status.vpn.active;
}

/** Why no traffic can go anywhere, when the pool is active but no tunnel works. */
export function vpnNotice(status: Status): string | null {
  if (!vpnActive(status)) return null;
  if (status.links.some((l) => l.vpn.state === "connecting" || l.vpn.state === "connected")) return null;
  return status.settings.vpnMode === "lockdown"
    ? "No VPN is working, so nothing can connect."
    : "No VPN is working, so sites can't be looked up.";
}

export function vpnBypassVisible(enabled: boolean): boolean {
  return enabled;
}

export function vpnBypassDescription(): string {
  return "These apps connect directly and show your real address, even in Lockdown.";
}

export function vpnBypassEmptyText(): string {
  return "No apps skip the VPN.";
}

export function vpnBypassPickerEmptyText(): string {
  return "No other apps are using the network.";
}

export function vpnBypassPickerHint(): string {
  return "An app that uses several programs needs each one added.";
}

export function vpnBypassListState(
  loading: boolean,
  appCount: number,
): "loading" | "empty" | "apps" {
  if (loading) return "loading";
  return appCount === 0 ? "empty" : "apps";
}

export function vpnBypassRestartText(added: boolean): string | null {
  return added ? "Restart the app if it's already open." : null;
}
