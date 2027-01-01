import { useEffect, useRef, useState } from "react";
import { X } from "lucide-react";
import {
  vpnBypassDescription,
  vpnBypassEmptyText,
  vpnBypassListState,
  vpnBypassPickerEmptyText,
  vpnBypassPickerHint,
  vpnBypassRestartText,
} from "../lib/vpn";

interface Props {
  apps: string[];
  busy: boolean;
  onList: () => Promise<string[]>;
  onAdd: (name: string) => Promise<boolean>;
  onPick: () => Promise<boolean>;
  onRemove: (name: string) => Promise<unknown>;
}

export function SkipVpnList({ apps, busy, onList, onAdd, onPick, onRemove }: Props) {
  const [open, setOpen] = useState(false);
  const [loading, setLoading] = useState(false);
  const [running, setRunning] = useState<string[] | null>(null);
  const [added, setAdded] = useState(false);
  const addButton = useRef<HTMLButtonElement | null>(null);
  const removeButtons = useRef(new Map<string, HTMLButtonElement>());
  const wantRemove = useRef<{ index: number; name: string } | null>(null);
  const removeTries = useRef(0);
  const loadSeq = useRef(0);

  const close = (focusAdd: boolean) => {
    loadSeq.current += 1;
    setOpen(false);
    setLoading(false);
    setRunning(null);
    if (focusAdd) addButton.current?.focus();
  };

  useEffect(() => {
    const want = wantRemove.current;
    if (!want || busy) return;
    if (apps.includes(want.name)) {
      removeTries.current += 1;
      if (removeTries.current >= 2) wantRemove.current = null;
      return;
    }
    wantRemove.current = null;
    if (apps.length === 0) addButton.current?.focus();
    else removeButtons.current.get(apps[Math.min(want.index, apps.length - 1)])?.focus();
  }, [apps, busy]);

  // Capture Escape before it reaches App's page-back listener.
  useEffect(() => {
    if (!open) return;
    const onKey = (e: globalThis.KeyboardEvent) => {
      if (e.key !== "Escape") return;
      e.stopPropagation();
      close(true);
    };
    document.addEventListener("keydown", onKey, true);
    return () => document.removeEventListener("keydown", onKey, true);
  }, [open]);

  const openList = async () => {
    if (busy || loading) return;
    setAdded(false);
    setOpen(true);
    setLoading(true);
    setRunning(null);
    const seq = ++loadSeq.current;
    try {
      const list = await onList();
      if (loadSeq.current !== seq) return;
      setRunning(list);
      setLoading(false);
    } catch {
      if (loadSeq.current !== seq) return;
      close(true);
    }
  };

  const addApp = async (name: string) => {
    if (busy) return;
    setAdded(false);
    if (!(await onAdd(name))) return;
    close(true);
    setAdded(true);
  };

  const chooseFile = async () => {
    if (busy) return;
    setAdded(false);
    if (!(await onPick())) return;
    close(true);
    setAdded(true);
  };

  const remove = async (name: string, index: number) => {
    if (busy) return;
    setAdded(false);
    wantRemove.current = { index, name };
    removeTries.current = 0;
    await onRemove(name);
  };

  const bindRemove = (name: string) => (el: HTMLButtonElement | null): void => {
    if (el) removeButtons.current.set(name, el);
    else removeButtons.current.delete(name);
  };

  const listState = vpnBypassListState(loading, running?.length ?? 0);
  const restart = vpnBypassRestartText(added && !open);

  return (
    <div className="vpn-bypass" aria-busy={busy}>
      <div className="section-head vpn-subhead">
        <span className="section-title">Skip the VPN</span>
        <button
          type="button"
          className="secondary-button"
          ref={addButton}
          aria-disabled={busy || loading}
          onClick={() => {
            if (busy || loading) return;
            if (open) close(true);
            else void openList();
          }}
        >
          Add…
        </button>
      </div>
      <div className="setting-row">
        <div className="setting-text">
          <span className="setting-desc">{vpnBypassDescription()}</span>
        </div>
      </div>
      {open && (
        <div className="setting-row stacked vpn-bypass-picker">
          <div className="vpn-bypass-list">
            {listState === "loading" ? (
              <span className="setting-desc">Loading…</span>
            ) : listState === "empty" ? (
              <span className="setting-desc">{vpnBypassPickerEmptyText()}</span>
            ) : (
              (running ?? []).map((name) => (
                <button
                  key={name}
                  type="button"
                  className="vpn-bypass-app"
                  title={name}
                  aria-disabled={busy}
                  onClick={() => {
                    if (!busy) void addApp(name);
                  }}
                >
                  {name}
                </button>
              ))
            )}
          </div>
          <button
            type="button"
            className="secondary-button"
            aria-disabled={busy}
            onClick={() => {
              if (!busy) void chooseFile();
            }}
          >
            Choose a file…
          </button>
          <span className="setting-desc">{vpnBypassPickerHint()}</span>
        </div>
      )}
      {apps.length === 0 ? (
        <div className="setting-row">
          <div className="setting-text">
            <span className="setting-desc">{vpnBypassEmptyText()}</span>
          </div>
        </div>
      ) : (
        apps.map((name, i) => (
          <div key={name} className="setting-row">
            <div className="setting-text">
              <span className="setting-label vpn-name-text" title={name}>
                {name}
              </span>
            </div>
            <button
              type="button"
              className="icon-button"
              aria-label={`Remove ${name}`}
              title={`Remove ${name}`}
              aria-disabled={busy}
              ref={bindRemove(name)}
              onClick={() => {
                if (!busy) void remove(name, i);
              }}
            >
              <X size={16} />
            </button>
          </div>
        ))
      )}
      {restart && (
        <div className="setting-row">
          <div className="setting-text">
            <span className="setting-desc">{restart}</span>
          </div>
        </div>
      )}
    </div>
  );
}
