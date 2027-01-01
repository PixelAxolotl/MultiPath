import { invoke } from "@tauri-apps/api/core";
import type { Connection, OptionChange, Status } from "./types";

export const getStatus = () => invoke<Status>("get_status");

/**
 * Turning on without admin rights restarts MultiPath through the UAC (or pkexec) prompt; on macOS
 * it asks for the administrator password instead.
 */
export const setEnabled = (enabled: boolean) => invoke<Status>("set_enabled", { enabled });

export const setLinkEnabled = (id: string, enabled: boolean) =>
  invoke<Status>("set_link_enabled", { id, enabled });

export const setLinkWeight = (id: string, weight: number) =>
  invoke<Status>("set_link_weight", { id, weight });

export const setOption = (change: OptionChange) => invoke<Status>("set_option", { change });

export const addVpnConfigs = () => invoke<Status>("add_vpn_configs");

export const removeVpnConfig = (name: string) => invoke<Status>("remove_vpn_config", { name });

export const orderVpnConfigs = (names: string[]) => invoke<Status>("order_vpn_configs", { names });

export const orderVpnNetworks = (ids: string[]) => invoke<Status>("order_vpn_networks", { ids });

export const hideVpnNetwork = (id: string) => invoke<Status>("hide_vpn_network", { id });

export const listNetworkApps = () => invoke<string[]>("list_network_apps");

export const addBypassApp = (name: string) => invoke<Status>("add_bypass_app", { name });

export const pickBypassApp = () => invoke<Status>("pick_bypass_app");

export const removeBypassApp = (name: string) => invoke<Status>("remove_bypass_app", { name });

export const listConnections = () => invoke<Connection[]>("list_connections");

/** Stops the engine before an update installs where the installer won't let MultiPath exit normally. */
export const prepareUpdateInstall = () => invoke<void>("prepare_update_install");

/** Commands reject with the message string the Rust side returned. */
/** Rust errors start in lower case; the popup shows them as sentences. */
export function errorText(err: unknown): string {
  const text = typeof err === "string" ? err : err instanceof Error ? err.message : String(err);
  return text.charAt(0).toUpperCase() + text.slice(1);
}
