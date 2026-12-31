import type { LinkStatus, Status, VpnStatus } from "../api/types";

/** Networks the VPN section lists: plugged in, or carrying a config. */
export function vpnLinks(links: LinkStatus[]): LinkStatus[] {
  return links.filter((l) => l.present || l.vpn.file !== null);
}

export function vpnLabel(vpn: VpnStatus): string {
  switch (vpn.state) {
    case "ready":
      return "Ready";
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
      return "No config";
  }
}

/** VPN mode is on only while MultiPath is on, with at least one config attached. */
export function vpnActive(status: Status): boolean {
  return status.on && status.links.some((l) => l.vpn.file !== null);
}

/** Why no traffic can go anywhere, when a config is attached but no tunnel works. */
export function vpnNotice(status: Status): string | null {
  if (!status.on || !status.links.some((l) => l.vpn.file !== null)) return null;
  if (status.links.some((l) => l.vpn.state === "connecting" || l.vpn.state === "connected")) return null;
  return status.settings.vpnMode === "lockdown"
    ? "No VPN is working, so nothing can connect."
    : "No VPN is working, so sites can't be looked up.";
}
