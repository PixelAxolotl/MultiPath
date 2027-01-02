import type { ReactNode } from "react";
import type { LinkStatus } from "../api/types";
import { networkMeta } from "../lib/format";
import { NetIcon } from "./NetIcon";
import { Rate } from "./Rate";
import { Toggle } from "./Toggle";

interface Props {
  link: LinkStatus;
  color: string;
  /** MultiPath is on, so show live traffic. */
  live: boolean;
  /** Shown after the name, such as a VPN shield. */
  shield?: ReactNode;
  onEnabled: (enabled: boolean) => void;
}

export function NetworkRow({ link, color, live, shield, onEnabled }: Props) {
  const active = live && link.present && link.enabled;
  const blocked = active && (link.vpn.state === "blocked" || link.vpn.state === "failed");
  const showTraffic = active && !blocked;
  let value: ReactNode;
  let detail: string;
  if (!link.present) {
    value = "—";
    detail = "Not available";
  } else if (blocked) {
    value = "—";
    detail = link.vpn.state === "failed" ? "VPN not working" : "Blocked";
  } else if (showTraffic) {
    value = <Rate value={link.rxRate} />;
    detail = `${link.share}% · ${link.connections} conn`;
  } else if (live) {
    value = "—";
    detail = "Not used";
  } else {
    value = link.latencyMs != null ? `${link.latencyMs} ms` : "—";
    detail = link.isDefault ? "Default route" : "Ready";
  }

  return (
    <div className={link.present ? "network-row" : "network-row dim"}>
      <div className="network-top">
        <NetIcon kind={link.kind} color={color} />
        <div className="network-info">
          <span className="network-name-row">
            <span className="network-name" title={link.description}>
              {link.name}
            </span>
            {shield}
          </span>
          <span className="muted">{networkMeta(link)}</span>
        </div>
        <div className="network-rate">
          <span className="value">{value}</span>
          <span className="muted">{detail}</span>
        </div>
        {/* A network that isn't there can't be used, whatever the setting says. */}
        <Toggle
          on={link.enabled && link.present}
          label={`Use ${link.name}`}
          disabled={!link.present}
          onChange={onEnabled}
        />
      </div>
      {showTraffic && (
        <div className="share-track">
          <div
            className="share-fill"
            style={{ width: `${link.share}%`, background: color }}
          />
        </div>
      )}
    </div>
  );
}
