import { describe, expect, it } from "vitest";
import type { LinkStatus, Status, VpnState, VpnStatus } from "../api/types";
import { vpnActive, vpnLabel, vpnLinks, vpnNotice } from "./vpn";

const vpn = (state: VpnState, file: string | null = "home.conf", reason: string | null = null): VpnStatus => ({
  state,
  file,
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
  ...over,
});

describe("vpnLabel", () => {
  it("words every state", () => {
    expect(vpnLabel(vpn("ready"))).toBe("Ready");
    expect(vpnLabel(vpn("connecting"))).toBe("Connecting…");
    expect(vpnLabel(vpn("connected"))).toBe("Connected");
    expect(vpnLabel(vpn("failed"))).toBe("Not working");
    expect(vpnLabel(vpn("blocked"))).toBe("Blocked");
    expect(vpnLabel(vpn("direct"))).toBe("Not protected");
    expect(vpnLabel(vpn("none", null))).toBe("No config");
  });
});

describe("vpnLinks", () => {
  it("keeps present networks and ones with a config, whichever is absent", () => {
    const links = [
      link("a"),
      link("b", { present: false, vpn: vpn("ready") }),
      link("c", { present: false, vpn: vpn("none", null) }),
    ];
    expect(vpnLinks(links).map((l) => l.id)).toEqual(["a", "b"]);
  });
});

describe("vpnActive", () => {
  it("is true only while on, with a config attached", () => {
    const withFile = [link("a", { vpn: vpn("connected") })];
    const without = [link("a")];
    expect(vpnActive(status(withFile))).toBe(true);
    expect(vpnActive(status(withFile, { on: false }))).toBe(false);
    expect(vpnActive(status(without))).toBe(false);
  });
});

describe("vpnNotice", () => {
  const failed = link("a", { vpn: vpn("failed", "home.conf", "No answer") });
  const relaxed = (links: LinkStatus[]) =>
    status(links, { settings: { ...status(links).settings, vpnMode: "relaxed" } });

  it("warns, in each mode's words, when nothing is working", () => {
    expect(vpnNotice(status([failed]))).toBe("No VPN is working, so nothing can connect.");
    expect(vpnNotice(relaxed([failed]))).toBe("No VPN is working, so sites can't be looked up.");
  });

  it("stays quiet otherwise", () => {
    expect(vpnNotice(status([failed], { on: false }))).toBeNull();
    expect(vpnNotice(status([link("a")]))).toBeNull();
    expect(vpnNotice(status([link("a", { vpn: vpn("connected") })]))).toBeNull();
    expect(vpnNotice(status([link("a", { vpn: vpn("connecting") })]))).toBeNull();
  });
});
