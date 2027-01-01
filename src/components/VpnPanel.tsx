import { useEffect, useRef, useState, type KeyboardEvent } from "react";
import { ChevronDown, ChevronUp, X } from "lucide-react";
import type { LinkStatus, Status, VpnConfig } from "../api/types";
import {
  moved,
  vpnBypassVisible,
  vpnConfigDetail,
  vpnLabel,
  vpnNetworks,
  vpnPriorityVisible,
  vpnSwitchText,
} from "../lib/vpn";
import { Section } from "./Section";
import { SkipVpnList } from "./SkipVpnList";
import { Toggle } from "./Toggle";

interface Props {
  status: Status;
  /** Each network's colour, by id. */
  colors: Map<string, string>;
  onVpnEnabledChange: (enabled: boolean) => Promise<unknown>;
  onModeChange: (mode: Status["settings"]["vpnMode"]) => Promise<unknown>;
  onAddConfigs: () => Promise<unknown>;
  onRemoveConfig: (name: string) => Promise<unknown>;
  onOrderConfigs: (names: string[]) => Promise<unknown>;
  onOrderNetworks: (ids: string[]) => Promise<unknown>;
  onHideNetwork: (id: string) => Promise<unknown>;
  onListApps: () => Promise<string[]>;
  onAddBypassApp: (name: string) => Promise<boolean>;
  onPickBypassApp: () => Promise<boolean>;
  onRemoveBypassApp: (name: string) => Promise<boolean>;
}

const MODES: { value: Status["settings"]["vpnMode"]; label: string }[] = [
  { value: "lockdown", label: "Lockdown" },
  { value: "relaxed", label: "Relaxed" },
];

/** Where focus belongs once the command that moved things finishes. */
type FocusWant =
  | { kind: "move"; list: "config" | "network"; key: string; dir: "up" | "down"; to: number }
  | { kind: "remove"; index: number; name: string }
  | { kind: "removeNetwork"; index: number; id: string };

/** The VPN section in Settings: the mode, the ranked configs, then the ranked networks. */
export function VpnPanel({
  status,
  colors,
  onVpnEnabledChange,
  onModeChange,
  onAddConfigs,
  onRemoveConfig,
  onOrderConfigs,
  onOrderNetworks,
  onHideNetwork,
  onListApps,
  onAddBypassApp,
  onPickBypassApp,
  onRemoveBypassApp,
}: Props) {
  const [busy, setBusy] = useState(false);
  const radios = useRef<(HTMLButtonElement | null)[]>([]);
  const buttons = useRef(new Map<string, HTMLButtonElement>());
  const wantFocus = useRef<FocusWant | null>(null);
  const wantTries = useRef(0);
  const addButton = useRef<HTMLButtonElement | null>(null);

  const pool = status.vpn;
  const vpnEnabled = status.settings.vpnEnabled;
  const mode = status.settings.vpnMode;
  const networks = vpnNetworks(status);

  const run = async <T,>(command: () => Promise<T>): Promise<T> => {
    setBusy(true);
    try {
      return await command();
    } finally {
      setBusy(false);
    }
  };

  const setWant = (want: FocusWant) => {
    wantFocus.current = want;
    wantTries.current = 0;
  };

  // A button disabled by the move it just made would drop focus to the page, so put it back.
  // The new order may land a render after busy clears, so retry until it shows (or give up).
  useEffect(() => {
    const want = wantFocus.current;
    if (!want || busy) return;
    wantTries.current += 1;
    let settled = false;
    if (want.kind === "remove") {
      settled = !pool.configs.some((c) => c.name === want.name);
      if (pool.configs.length === 0) addButton.current?.focus();
      else {
        const at = Math.min(want.index, pool.configs.length - 1);
        buttons.current.get(`config:${pool.configs[at].name}:remove`)?.focus();
      }
    } else if (want.kind === "removeNetwork") {
      settled = !networks.some((l) => l.id === want.id);
      if (networks.length === 0) addButton.current?.focus();
      else {
        const at = Math.min(want.index, networks.length - 1);
        const target = networks[at];
        const remove = buttons.current.get(`network:${target.id}:remove`);
        if (remove) remove.focus();
        else {
          const up = buttons.current.get(`network:${target.id}:up`);
          const down = buttons.current.get(`network:${target.id}:down`);
          if (up && !up.disabled) up.focus();
          else if (down && !down.disabled) down.focus();
        }
      }
    } else {
      const keys =
        want.list === "config" ? pool.configs.map((c) => c.name) : networks.map((l) => l.id);
      settled = keys.indexOf(want.key) === want.to || !keys.includes(want.key);
      const other = want.dir === "up" ? "down" : "up";
      const same = buttons.current.get(`${want.list}:${want.key}:${want.dir}`);
      const swapped = buttons.current.get(`${want.list}:${want.key}:${other}`);
      if (same && !same.disabled) same.focus();
      else if (swapped && !swapped.disabled) swapped.focus();
      else same?.focus();
    }
    if (settled || wantTries.current >= 2) wantFocus.current = null;
  }, [busy, status, pool.configs, networks]);

  const bindRef =
    (key: string) =>
    (el: HTMLButtonElement | null): void => {
      if (el) buttons.current.set(key, el);
      else buttons.current.delete(key);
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

  const add = () => {
    if (busy) return;
    void run(onAddConfigs);
  };

  const moveConfig = (index: number, by: -1 | 1) => {
    if (busy) return;
    setWant({
      kind: "move",
      list: "config",
      key: pool.configs[index].name,
      dir: by === -1 ? "up" : "down",
      to: index + by,
    });
    void run(() => onOrderConfigs(moved(pool.configs.map((c) => c.name), index, by)));
  };

  const moveNetwork = (index: number, by: -1 | 1) => {
    if (busy) return;
    setWant({
      kind: "move",
      list: "network",
      key: networks[index].id,
      dir: by === -1 ? "up" : "down",
      to: index + by,
    });
    void run(() => onOrderNetworks(moved(networks.map((l) => l.id), index, by)));
  };

  const removeConfig = (config: VpnConfig, index: number) => {
    setWant({ kind: "remove", index, name: config.name });
    return run(() => onRemoveConfig(config.name));
  };

  const hideNetwork = (link: LinkStatus, index: number) => {
    if (busy) return;
    setWant({ kind: "removeNetwork", index, id: link.id });
    void run(() => onHideNetwork(link.id));
  };

  return (
    <Section title="VPN">
      <div className="setting-row">
        <div className="setting-text">
          <span className="setting-label">Use VPN</span>
          <span className="setting-desc">{vpnSwitchText(vpnEnabled)}</span>
        </div>
        <Toggle
          on={vpnEnabled}
          label="Use VPN"
          ariaDisabled={busy}
          onChange={(on) => {
            if (busy) return;
            void run(() => onVpnEnabledChange(on));
          }}
        />
      </div>

      {vpnEnabled && (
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
      )}

      <div className="section-head vpn-subhead">
        <span className="section-title">Configs</span>
        <button
          type="button"
          className="secondary-button"
          ref={addButton}
          aria-disabled={busy}
          onClick={add}
        >
          Add…
        </button>
      </div>

      {pool.configs.length === 0 ? (
        <div className="setting-row">
          <div className="setting-text">
            <span className="setting-desc">Add WireGuard .conf files to use a VPN.</span>
          </div>
        </div>
      ) : (
        pool.configs.map((config, i) => (
          <ConfigRow
            key={config.name}
            config={config}
            vpnEnabled={vpnEnabled}
            networkName={networkNameFor(status.links, config.network)}
            index={i}
            total={pool.configs.length}
            busy={busy}
            bindRef={bindRef}
            onMove={(by) => moveConfig(i, by)}
            onRemove={() => removeConfig(config, i)}
          />
        ))
      )}

      {vpnPriorityVisible(vpnEnabled, pool.configs.length, networks.length) && (
        <>
          <div className="section-head vpn-subhead">
            <span className="section-title">Network priority</span>
          </div>
          {networks.map((link, i) => (
            <NetworkPriorityRow
              key={link.id}
              link={link}
              color={colors.get(link.id) ?? "var(--text-3)"}
              index={i}
              total={networks.length}
              busy={busy}
              bindRef={bindRef}
              onMove={(by) => moveNetwork(i, by)}
              onHide={() => hideNetwork(link, i)}
            />
          ))}
        </>
      )}

      {vpnBypassVisible(vpnEnabled) && (
        <SkipVpnList
          apps={pool.bypass}
          busy={busy}
          onList={onListApps}
          onAdd={(name) => run(() => onAddBypassApp(name))}
          onPick={() => run(() => onPickBypassApp())}
          onRemove={(name) => run(() => onRemoveBypassApp(name))}
        />
      )}
    </Section>
  );
}

/** The name of the network a config is on, if any. */
function networkNameFor(links: LinkStatus[], id: string | null): string | null {
  return links.find((l) => l.id === id)?.name ?? null;
}

interface ConfigRowProps {
  config: VpnConfig;
  vpnEnabled: boolean;
  networkName: string | null;
  index: number;
  total: number;
  busy: boolean;
  bindRef: (key: string) => (el: HTMLButtonElement | null) => void;
  onMove: (by: -1 | 1) => void;
  onRemove: () => Promise<unknown>;
}

function ConfigRow({
  config,
  vpnEnabled,
  networkName,
  index,
  total,
  busy,
  bindRef,
  onMove,
  onRemove,
}: ConfigRowProps) {
  const [confirming, setConfirming] = useState(false);
  const action = useRef<HTMLButtonElement | null>(null);
  const backToAction = useRef(false);

  // Keep takes focus while confirming; answering puts it back on this row's remove button.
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
    if (busy) return;
    await onRemove();
    backToAction.current = true;
    setConfirming(false);
  };

  const detail = vpnConfigDetail(vpnEnabled, confirming, total, networkName);

  return (
    <div className="setting-row" onKeyDown={onKey}>
      <span className="vpn-num">{index + 1}</span>
      <div className="setting-text">
        <span className="setting-label vpn-name-text" title={config.name}>
          {config.name}
        </span>
        {detail &&
          (confirming && total === 1 ? (
            <span className="setting-desc vpn-reason">{detail}</span>
          ) : (
            <span className="setting-desc vpn-file" title={detail}>
              {detail}
            </span>
          ))}
      </div>

      {confirming ? (
        <div className="vpn-actions">
          <button
            type="button"
            className="primary-button small"
            aria-disabled={busy}
            onClick={() => void remove()}
          >
            Remove
          </button>
          <button
            type="button"
            className="secondary-button"
            aria-disabled={busy}
            autoFocus
            onClick={() => {
              if (!busy) close();
            }}
          >
            Keep
          </button>
        </div>
      ) : (
        <div className="vpn-buttons">
          <MoveButton
            label={`Move ${config.name} up`}
            disabled={index === 0}
            busy={busy}
            refCb={bindRef(`config:${config.name}:up`)}
            onClick={() => onMove(-1)}
          >
            <ChevronUp size={16} />
          </MoveButton>
          <MoveButton
            label={`Move ${config.name} down`}
            disabled={index === total - 1}
            busy={busy}
            refCb={bindRef(`config:${config.name}:down`)}
            onClick={() => onMove(1)}
          >
            <ChevronDown size={16} />
          </MoveButton>
          <button
            type="button"
            className="icon-button"
            aria-label={`Remove ${config.name}`}
            title={`Remove ${config.name}`}
            aria-disabled={busy}
            ref={(el) => {
              action.current = el;
              bindRef(`config:${config.name}:remove`)(el);
            }}
            onClick={() => {
              if (!busy) setConfirming(true);
            }}
          >
            <X size={16} />
          </button>
        </div>
      )}
    </div>
  );
}

interface NetworkRowProps {
  link: LinkStatus;
  color: string;
  index: number;
  total: number;
  busy: boolean;
  bindRef: (key: string) => (el: HTMLButtonElement | null) => void;
  onMove: (by: -1 | 1) => void;
  onHide: () => void;
}

function NetworkPriorityRow({ link, color, index, total, busy, bindRef, onMove, onHide }: NetworkRowProps) {
  const label = vpnLabel(link.vpn);
  const detail = [label, link.vpn.config].filter(Boolean).join(" · ");

  return (
    <div className="setting-row">
      <span className="vpn-num">{index + 1}</span>
      <div className="setting-text">
        <span className="setting-label vpn-name">
          <span className="dot" style={{ background: color }} />
          <span className="vpn-name-text" title={link.name}>
            {link.name}
          </span>
        </span>
        {!link.present ? (
          <span className="setting-desc">Not connected</span>
        ) : !link.enabled ? (
          <span className="setting-desc">Off</span>
        ) : link.vpn.state === "failed" && link.vpn.reason ? (
          <span className="setting-desc vpn-reason">{link.vpn.reason}</span>
        ) : detail ? (
          <span className="setting-desc vpn-file" title={detail}>
            {detail}
          </span>
        ) : null}
      </div>
      <div className="vpn-buttons">
        <MoveButton
          label={`Move ${link.name} up`}
          disabled={index === 0}
          busy={busy}
          refCb={bindRef(`network:${link.id}:up`)}
          onClick={() => onMove(-1)}
        >
          <ChevronUp size={16} />
        </MoveButton>
        <MoveButton
          label={`Move ${link.name} down`}
          disabled={index === total - 1}
          busy={busy}
          refCb={bindRef(`network:${link.id}:down`)}
          onClick={() => onMove(1)}
        >
          <ChevronDown size={16} />
        </MoveButton>
        {/* Plugging it back in brings it back, last, so removing needs no confirmation. */}
        {!link.present && (
          <button
            type="button"
            className="icon-button"
            aria-label={`Remove ${link.name}`}
            title={`Remove ${link.name}`}
            aria-disabled={busy}
            ref={bindRef(`network:${link.id}:remove`)}
            onClick={() => {
              if (!busy) onHide();
            }}
          >
            <X size={16} />
          </button>
        )}
      </div>
    </div>
  );
}

interface MoveButtonProps {
  label: string;
  disabled: boolean;
  busy: boolean;
  refCb: (el: HTMLButtonElement | null) => void;
  onClick: () => void;
  children: React.ReactNode;
}

/** An up/down button: really disabled at the ends, only aria-disabled while a command runs. */
function MoveButton({ label, disabled, busy, refCb, onClick, children }: MoveButtonProps) {
  return (
    <button
      type="button"
      className="icon-button"
      aria-label={label}
      title={label}
      disabled={disabled}
      aria-disabled={busy}
      ref={refCb}
      onClick={() => {
        if (!busy) onClick();
      }}
    >
      {children}
    </button>
  );
}
