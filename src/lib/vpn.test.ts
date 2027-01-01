import { describe, expect, it } from "vitest";
import type { LinkStatus, Status, VpnState, VpnStatus } from "../api/types";
import { moved, vpnActive, vpnLabel, vpnNetworks, vpnNotice } from "./vpn";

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
  },
  vpn: { active: true, configs: [{ name: "home", network: links[0]?.id ?? null }], networks: links.map((l) => l.id) },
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
      vpn: { active: true, configs: [], networks: ["b", "ghost", "a", "c"] },
    });
    expect(vpnNetworks(s).map((l) => l.id)).toEqual(["b", "a", "c"]);
  });
});

describe("vpnActive", () => {
  it("is the pool's active flag, only while on", () => {
    expect(vpnActive(status([link("a")]))).toBe(true);
    expect(vpnActive(status([link("a")], { on: false }))).toBe(false);
    expect(
      vpnActive(status([link("a")], { vpn: { active: false, configs: [], networks: ["a"] } })),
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
      vpnNotice(status([failed], { vpn: { active: false, configs: [], networks: ["a"] } })),
    ).toBeNull();
    expect(vpnNotice(status([link("a", { vpn: vpn("connected") })]))).toBeNull();
    expect(vpnNotice(status([link("a", { vpn: vpn("connecting") })]))).toBeNull();
  });
});
