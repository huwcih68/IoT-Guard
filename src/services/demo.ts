import {
  empty,
  type Snapshot,
  type Device,
  type Alert,
  type Observation,
  type Request,
} from "@/types";
import { total } from "@/lib/utils";
const names = [
  "Garage camera",
  "Office desktop",
  "Living room TV",
  "Doorbell camera",
  "Hallway speaker",
  "Kitchen light",
  "Desk plug",
  "Workshop sensor",
  "Patio camera",
  "Lab laptop",
  "Bedroom TV",
  "Entry sensor",
  "Study lamp",
  "Kitchen display",
  "Office camera",
  "Dining speaker",
  "Reading light",
  "Mobile phone",
  "Garden valve",
  "Media player",
  "Air monitor",
  "Front gate",
  "Thermostat",
  "Unknown device",
];
const issues = [
  [
    "IOT-002",
    "Abnormal upload",
    "High",
    "Upload exceeded the previous 60 s median by 6.4×.",
    "Check camera cloud sync and inspect the destination.",
  ],
  [
    "IOT-017",
    "Excessive DNS failures",
    "High",
    "8 of 10 recent queries returned NXDOMAIN.",
    "Check the resolver configuration and query history.",
  ],
  [
    "IOT-004",
    "New destination",
    "Low",
    "First connection to this destination in the session.",
    "Verify whether the endpoint belongs to the vendor.",
  ],
  [
    "IOT-001",
    "Unknown device",
    "Low",
    "No trusted identity matched this address.",
    "Confirm ownership before adding a trusted tag.",
  ],
  [
    "IOT-014",
    "Sudden connection spike",
    "Medium",
    "Connection count exceeded the established median.",
    "Review the services in use and recent changes.",
  ],
  [
    "IOT-013",
    "Unexpected protocol",
    "Medium",
    "A protocol outside this profile was observed.",
    "Check firmware and enabled services.",
  ],
];
export function demo(): Snapshot {
  const start = Date.UTC(2026, 3, 10, 2),
    end = start + 3600000;
  const devices: Device[] = names.map((name, i) => ({
    id: "d" + i,
    name,
    ip: "192.168.10." + (21 + i),
    ips: ["192.168.10." + (21 + i)],
    hostname: name.toLowerCase().replaceAll(" ", "-") + ".local",
    mac: "02:25:96:ff:11:" + (i + 10).toString(16).padStart(2, "0"),
    first: end,
    last: start,
    sent: 0,
    received: 0,
    risk: [82, 65, 21, 31, 52, 33][i] ?? (i * 13) % 22,
    completeness: 0.65,
    baseline:
      i < 2 ? "Anomaly Detected" : i === 23 ? "Learning" : "Baseline Ready",
    trusted: i !== 23,
    tags: [i % 2 ? "Office" : "Home"],
  }));
  const events: Observation[] = [];
  for (let j = 0; j < 3600; j++) {
    const i = (j * 13 + Math.floor(j / 24) * 7) % 24,
      d = devices[i],
      ts = start + j * 1000;
    const peak =
      Math.sin(j / 157) ** 8 * 3 +
      Math.cos(j / 63) ** 4 * 1.6 +
      Math.sin(j / 737) ** 4;
    const dns = j % 7 === 0,
      proto = dns
        ? "dns"
        : [
            "tcp",
            "tcp",
            "udp",
            "tcp",
            "tls",
            "udp",
            "tcp",
            "tls",
            "icmp",
            "tcp",
            "udp",
          ][j % 11];
    const out = Math.round(
        (i < 3 ? 2.4 : 0.6) *
          ((Math.sin(j / 47) + 1.2) * 4200 + 7500 * (1 + peak)) *
          (((j * 19) % 43) + 2),
      ),
      inc = Math.round(
        (1.4 + Math.cos(j / 94) ** 6) * out + 134000 * Math.sin(j / 120) ** 2,
      );
    const dst = "203.0.113." + (1 + (j % 11));
    events.push({
      ts,
      src: d.ip,
      dst,
      sport: 30000 + j,
      dport: dns ? 53 : proto === "icmp" ? null : 443,
      proto,
      kind: dns ? "dns" : "conn",
      bytes: dns ? 64 : out,
      reply_bytes: dns ? 119 : inc,
      packets: dns ? 1 : Math.ceil(out / 1450),
      reply_packets: dns ? 1 : Math.ceil(inc / 1450),
      duration: (j % 32) / 10,
      state: "SF",
      mac: d.mac,
      dst_mac: null,
      domain: dns
        ? [
            "time.example",
            "cloud.example",
            "update.example",
            "camera.example",
            "hub.example",
          ][j % 5]
        : null,
      qtype: dns ? "A" : null,
      rcode: dns ? (i === 1 ? "NXDOMAIN" : "NOERROR") : null,
      answers: dns && i !== 1 ? ["192.0.2.1"] : [],
      hash: null,
      hostname: d.hostname,
    });
    d.first = Math.min(d.first, ts);
    d.last = ts;
    d.sent = (d.sent ?? 0) + events[j].bytes;
    d.received = (d.received ?? 0) + (events[j].reply_bytes ?? 0);
  }
  const alerts: Alert[] = issues.map(
    ([rule, name, severity, evidence, action], k) => {
      const d = devices[[0, 1, 2, 23, 4, 5][k]],
        e = events
          .filter((e) => e.src === d.ip && (k !== 1 || e.kind === "dns"))
          .at(-1 - k * 3)!;
      return {
        id: "a" + k,
        ts: e.ts,
        device: d.id,
        ip: d.ip,
        rule,
        name,
        severity,
        confidence: 0.85,
        evidence,
        action,
        risk: d.risk ?? 0,
        count: k + 1,
        status: k === 5 ? "Investigating" : "New",
        note: "",
        event_index: events.indexOf(e),
      };
    },
  );
  const windows = devices.flatMap((d) =>
    Array.from({ length: 60 }, (_, i) => {
      const begin = start + i * 60000,
        rows = events.slice(i * 60, i * 60 + 60).filter((e) => e.src === d.ip);
      return {
        device: d.id,
        start: begin,
        seconds: 60,
        sent: rows.reduce((sum, r) => sum + r.bytes, 0),
        received: rows.reduce((sum, r) => sum + (r.reply_bytes ?? 0), 0),
        dns_query_count: rows.filter((r) => r.domain).length,
        unique_destination_ips: new Set(rows.map((r) => r.dst)).size,
      };
    }),
  );
  return {
    ...empty,
    active: "demo",
    sessions: [
      {
        id: "demo",
        name: "Connected home lab",
        source: "Demo",
        start,
        end,
        devices: devices.length,
        packets: events.reduce(
          (s, e) => s + (e.packets ?? 0) + (e.reply_packets ?? 0),
          0,
        ),
        bytes: events.reduce((s, e) => s + total(e), 0),
        alerts: alerts.length,
        size: 0,
      },
    ],
    devices,
    events,
    alerts,
    windows,
  };
}
export function updateDemo(s: Snapshot, r: Request): Snapshot {
  if (r.op === "alert")
    return {
      ...s,
      alerts: s.alerts.map((a) =>
        r.ids?.includes(a.id)
          ? { ...a, status: r.status ?? a.status, note: r.note ?? a.note }
          : a,
      ),
    };
  if (r.op === "device")
    return {
      ...s,
      devices: s.devices.map((d) =>
        d.id === r.device
          ? {
              ...d,
              name: r.name ?? d.name,
              tags: r.tags ?? d.tags,
              trusted: r.trusted ?? d.trusted,
            }
          : d,
      ),
    };
  if (r.op === "rename")
    return {
      ...s,
      sessions: s.sessions.map((v) => ({ ...v, name: r.name ?? v.name })),
    };
  if (r.op === "delete") return { ...empty };
  if (r.op === "settings") return { ...s, settings: r.settings ?? {} };
  if (r.op === "indicator" && r.indicator)
    return { ...s, indicators: [...s.indicators, r.indicator] };
  if (r.op === "remove_indicator")
    return {
      ...s,
      indicators: s.indicators.filter((v) => v.value !== r.value),
    };
  throw new Error("Exit demo mode and run the desktop app to use this action.");
}
