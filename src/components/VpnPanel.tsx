import { useEffect, useRef, useState, type KeyboardEvent } from "react";
import { X } from "lucide-react";
import type { LinkStatus, VpnMode } from "../api/types";
import { vpnLabel, vpnLinks } from "../lib/vpn";
import { Section } from "./Section";

interface Props {
  links: LinkStatus[];
  /** Each network's colour, by id. */
  colors: Map<string, string>;
  mode: VpnMode;
  onModeChange: (mode: VpnMode) => Promise<unknown>;
  onAttach: (id: string) => Promise<unknown>;
  onDetach: (id: string) => Promise<unknown>;
}

const MODES: { value: VpnMode; label: string }[] = [
  { value: "lockdown", label: "Lockdown" },
  { value: "relaxed", label: "Relaxed" },
];

/** The VPN rows in Settings: the mode, then each network's config. */
export function VpnPanel({ links, colors, mode, onModeChange, onAttach, onDetach }: Props) {
  const [busy, setBusy] = useState(false);
  const radios = useRef<(HTMLButtonElement | null)[]>([]);

  const run = async (command: () => Promise<unknown>) => {
    setBusy(true);
    try {
      await command();
    } finally {
      setBusy(false);
    }
  };

  const choose = (index: number) => {
    if (busy) return;
    const wrapped = (index + MODES.length) % MODES.length;
    const next = MODES[wrapped];
    radios.current[wrapped]?.focus();
    if (next.value !== mode) void run(() => onModeChange(next.value));
  };

  const onModeKey = (e: KeyboardEvent) => {
    const current = MODES.findIndex((m) => m.value === mode);
    if (e.key === "ArrowRight" || e.key === "ArrowDown") {
      e.preventDefault();
      choose(current + 1);
    } else if (e.key === "ArrowLeft" || e.key === "ArrowUp") {
      e.preventDefault();
      choose(current - 1);
    }
  };

  return (
    <Section title="VPN">
      <div className="setting-row stacked" aria-busy={busy}>
        <div className="vpn-segmented" role="radiogroup" aria-label="VPN mode" onKeyDown={onModeKey}>
          {MODES.map((m, i) => (
            <button
              key={m.value}
              type="button"
              role="radio"
              aria-checked={mode === m.value}
              tabIndex={mode === m.value ? 0 : -1}
              // Not `disabled`, which would drop keyboard focus while the mode changes.
              aria-disabled={busy}
              ref={(el) => {
                radios.current[i] = el;
              }}
              onClick={() => choose(i)}
            >
              {m.label}
            </button>
          ))}
        </div>
        <span className="setting-desc">
          {mode === "lockdown"
            ? "Networks without a working VPN are blocked."
            : "Networks without a config connect normally and show your real address."}
        </span>
      </div>

      {vpnLinks(links).map((link) => (
        <VpnRow
          key={link.id}
          link={link}
          color={colors.get(link.id) ?? "var(--text-3)"}
          busy={busy}
          onAttach={(id) => run(() => onAttach(id))}
          onDetach={(id) => run(() => onDetach(id))}
        />
      ))}
    </Section>
  );
}

interface RowProps {
  link: LinkStatus;
  color: string;
  busy: boolean;
  onAttach: (id: string) => Promise<void>;
  onDetach: (id: string) => Promise<void>;
}

function VpnRow({ link, color, busy, onAttach, onDetach }: RowProps) {
  const [confirming, setConfirming] = useState(false);
  const action = useRef<HTMLButtonElement | null>(null);
  const backToAction = useRef(false);

  // Keep takes focus while confirming; answering puts it back on this row's button.
  useEffect(() => {
    if (!confirming && backToAction.current) {
      backToAction.current = false;
      action.current?.focus();
    }
  }, [confirming]);

  const close = () => {
    backToAction.current = true;
    setConfirming(false);
  };

  const onKey = (e: KeyboardEvent) => {
    if (e.key === "Escape" && confirming) {
      // Close the question, not the page.
      e.stopPropagation();
      close();
    }
  };

  const remove = async () => {
    await onDetach(link.id);
    backToAction.current = true;
    setConfirming(false);
  };

  const failed = link.vpn.state === "failed";

  return (
    <div className="setting-row" onKeyDown={onKey}>
      <div className="setting-text">
        <span className="setting-label vpn-name">
          <span className="dot" style={{ background: color }} />
          <span className="vpn-name-text" title={link.name}>
            {link.name}
          </span>
        </span>
        {failed && link.vpn.reason ? (
          <span className="setting-desc vpn-reason">{link.vpn.reason}</span>
        ) : link.vpn.file ? (
          <span className="setting-desc vpn-file" title={`${link.vpn.file} · ${vpnLabel(link.vpn)}`}>
            {link.vpn.file} · {vpnLabel(link.vpn)}
          </span>
        ) : (
          <span className="setting-desc">{vpnLabel(link.vpn)}</span>
        )}
      </div>

      {confirming ? (
        <div className="vpn-actions">
          <button type="button" className="primary-button small" disabled={busy} onClick={() => void remove()}>
            Remove
          </button>
          <button type="button" className="secondary-button" disabled={busy} autoFocus onClick={close}>
            Keep
          </button>
        </div>
      ) : link.vpn.file !== null || failed ? (
        <button
          type="button"
          className="icon-button"
          ref={action}
          disabled={busy}
          aria-label={`Remove VPN config from ${link.name}`}
          title={`Remove VPN config from ${link.name}`}
          onClick={() => setConfirming(true)}
        >
          <X size={16} />
        </button>
      ) : (
        <button
          type="button"
          className="secondary-button"
          ref={action}
          disabled={busy}
          aria-label={`Add VPN config to ${link.name}`}
          onClick={() => void onAttach(link.id)}
        >
          Add…
        </button>
      )}
    </div>
  );
}
