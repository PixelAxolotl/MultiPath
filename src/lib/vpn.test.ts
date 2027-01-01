import { describe, expect, it } from "vitest";
import type { LinkStatus, Status, VpnState, VpnStatus } from "../api/types";
import {
  moved,
  vpnActive,
  vpnBypassDescription,
  vpnBypassEmptyText,
  vpnBypassListState,
  vpnBypassPickerEmptyText,
  vpnBypassPickerHint,
  vpnBypassRestartText,
  vpnBypassVisible,
  vpnConfigDetail,
  vpnLabel,
  vpnNetworks,
  vpnNotice,
  vpnPriorityVisible,
  vpnSwitchText,
} from "./vpn";

const vpn = (state: VpnState, config: string | null = "home", reason: string | null = null): VpnStatus => ({
  state,
  config,
  reason,
});

const link = (id: string, over: Partial<LinkStatus> = {}): LinkStatus => ({
  id,
  name: `Net ${id}`,
  description: "",
  kind: "wifi",
  address: "192.168.1.40",
  gateway: "192.168.1.1",
  speedBps: null,
  latencyMs: 18,
  health: "up",
  present: true,
  isDefault: false,
  enabled: true,
  weight: 5,
  rxRate: 0,
  txRate: 0,
  share: 0,
  connections: 0,
  vpn: vpn("none", null),
  ...over,
});

// Active by default, so the notice has something to warn about.
const status = (links: LinkStatus[], over: Partial<Status> = {}): Status => ({
  platform: "windows",
  version: "1.2.0",
  on: true,
  busy: false,
  elevated: true,
  canElevate: true,
  error: null,
  ipv6: false,
  rxRate: 0,
  txRate: 0,
  connections: 0,
  todayBytes: 0,
  links,
  settings: {
    adaptive: true,
    sticky: false,
    captureIpv6: false,
    dns: [],
    startOnLogin: false,
    checkUpdates: false,
    hideUnavailable: false,
    vpnMode: "lockdown",
    vpnEnabled: true,
  },
  vpn: {
    active: true,
    configs: [{ name: "home", network: links[0]?.id ?? null }],
    networks: links.map((l) => l.id),
    bypass: [],
  },
  ...over,
});

describe("moved", () => {
  it("swaps an item with its neighbour", () => {
    expect(moved(["a", "b", "c"], 1, -1)).toEqual(["b", "a", "c"]);
    expect(moved(["a", "b", "c"], 1, 1)).toEqual(["a", "c", "b"]);
  });

  it("keeps the order at both ends", () => {
    expect(moved(["a", "b", "c"], 0, -1)).toEqual(["a", "b", "c"]);
    expect(moved(["a", "b", "c"], 2, 1)).toEqual(["a", "b", "c"]);
  });

  it("leaves the list it was given alone", () => {
    const list = ["a", "b"];
    moved(list, 0, 1);
    expect(list).toEqual(["a", "b"]);
  });
});

describe("vpnSwitchText", () => {
  it("explains the switch in both positions", () => {
    expect(vpnSwitchText(true)).toBe("Send traffic through your WireGuard configs.");
    expect(vpnSwitchText(false)).toBe("Off. Networks connect directly and show your real address.");
  });
});

describe("vpnConfigDetail", () => {
  it("shows On or Spare only while the switch is on", () => {
    expect(vpnConfigDetail(true, false, 2, "Wi-Fi")).toBe("On Wi-Fi");
    expect(vpnConfigDetail(true, false, 2, null)).toBe("Spare");
    expect(vpnConfigDetail(false, false, 2, "Wi-Fi")).toBeNull();
    expect(vpnConfigDetail(false, false, 2, null)).toBeNull();
  });

  it("warns about the last config only while on", () => {
    expect(vpnConfigDetail(true, true, 1, null)).toBe(
      "This is your last config. Traffic will connect without a VPN.",
    );
    expect(vpnConfigDetail(false, true, 1, null)).toBeNull();
    expect(vpnConfigDetail(true, true, 2, "Wi-Fi")).toBe("On Wi-Fi");
  });
});

describe("vpnPriorityVisible", () => {
  it("hides network priority while off, with no configs, or with no networks to show", () => {
    expect(vpnPriorityVisible(true, 1, 1)).toBe(true);
    expect(vpnPriorityVisible(true, 1, 0)).toBe(false);
    expect(vpnPriorityVisible(true, 0, 1)).toBe(false);
    expect(vpnPriorityVisible(false, 2, 1)).toBe(false);
  });
});

describe("vpnLabel", () => {
  it("words every state but none, which is blank", () => {
    expect(vpnLabel(vpn("connecting"))).toBe("Connecting…");
    expect(vpnLabel(vpn("connected"))).toBe("Connected");
    expect(vpnLabel(vpn("failed"))).toBe("Not working");
    expect(vpnLabel(vpn("blocked"))).toBe("Blocked");
    expect(vpnLabel(vpn("direct"))).toBe("Not protected");
    expect(vpnLabel(vpn("none", null))).toBe("");
  });
});

describe("vpnNetworks", () => {
  it("orders links by the pool list, skipping ids it doesn't know", () => {
    const links = [link("a"), link("b"), link("c", { present: false })];
    const s = status(links, {
      vpn: { active: true, configs: [], networks: ["b", "ghost", "a", "c"], bypass: [] },
    });
    expect(vpnNetworks(s).map((l) => l.id)).toEqual(["b", "a", "c"]);
  });
});

describe("vpnActive", () => {
  it("is the pool's active flag, only while on", () => {
    expect(vpnActive(status([link("a")]))).toBe(true);
    expect(vpnActive(status([link("a")], { on: false }))).toBe(false);
    expect(
      vpnActive(status([link("a")], { vpn: { active: false, configs: [], networks: ["a"], bypass: [] } })),
    ).toBe(false);
  });
});

describe("vpnNotice", () => {
  const failed = link("a", { vpn: vpn("failed", "home", "No answer") });
  const relaxed = (links: LinkStatus[]) =>
    status(links, { settings: { ...status(links).settings, vpnMode: "relaxed" } });

  it("warns, in each mode's words, when nothing is working", () => {
    expect(vpnNotice(status([failed]))).toBe("No VPN is working, so nothing can connect.");
    expect(vpnNotice(relaxed([failed]))).toBe("No VPN is working, so sites can't be looked up.");
  });

  it("stays quiet otherwise", () => {
    expect(vpnNotice(status([failed], { on: false }))).toBeNull();
    expect(
      vpnNotice(status([failed], { vpn: { active: false, configs: [], networks: ["a"], bypass: [] } })),
    ).toBeNull();
    expect(vpnNotice(status([link("a", { vpn: vpn("connected") })]))).toBeNull();
    expect(vpnNotice(status([link("a", { vpn: vpn("connecting") })]))).toBeNull();
  });
});

describe("skip the VPN helpers", () => {
  it("shows the list only while the VPN switch is on", () => {
    expect(vpnBypassVisible(true)).toBe(true);
    expect(vpnBypassVisible(false)).toBe(false);
  });

  it("uses the copy from the design", () => {
    expect(vpnBypassDescription()).toBe(
      "These apps connect directly and show your real address, even in Lockdown.",
    );
    expect(vpnBypassEmptyText()).toBe("No apps skip the VPN.");
    expect(vpnBypassPickerEmptyText()).toBe("No other apps are using the network.");
    expect(vpnBypassPickerHint()).toBe("An app that uses several programs needs each one added.");
    expect(vpnBypassRestartText(true)).toBe("Restart the app if it's already open.");
    expect(vpnBypassRestartText(false)).toBeNull();
  });

  it("shows loading, empty, or the app list in order", () => {
    expect(vpnBypassListState(true, 0)).toBe("loading");
    expect(vpnBypassListState(true, 5)).toBe("loading");
    expect(vpnBypassListState(false, 0)).toBe("empty");
    expect(vpnBypassListState(false, 2)).toBe("apps");
  });
});
