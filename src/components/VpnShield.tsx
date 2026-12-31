import { ShieldAlert, ShieldCheck } from "lucide-react";
import type { VpnStatus } from "../api/types";
import { vpnLabel } from "../lib/vpn";

interface Props {
  vpn: VpnStatus;
}

/** A shield by a network's name: green when its tunnel works, yellow when it hasn't. */
export function VpnShield({ vpn }: Props) {
  if (vpn.state === "connected") {
    return (
      <span className="vpn-shield ok">
        <ShieldCheck size={14} aria-hidden />
        <span className="sr-only">{vpnLabel(vpn)}</span>
      </span>
    );
  }
  if (vpn.state === "failed" || vpn.state === "blocked") {
    return (
      <span className="vpn-shield bad">
        <ShieldAlert size={14} aria-hidden />
        <span className="sr-only">{vpnLabel(vpn)}</span>
      </span>
    );
  }
  return null;
}
