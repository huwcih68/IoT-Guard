import { useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { Play, Pause } from "lucide-react";
import { useWorkspace } from "@/services/workspace";
import { useT } from "@/stores/ui";
import { Button } from "@/components/ui/button";
import {
  Badge,
  Facts,
  Heading,
  Modal,
  Panel,
  Risk,
} from "@/components/ui/shared";
import { Grid, type Col } from "@/components/tables/Grid";
import { Trend } from "@/components/charts/Chart";
import { Flows } from "@/features/flows/Flows";
import { Ranking } from "@/components/shared/Ranking";
import { bandwidth, groupDNS, trafficDirection } from "@/lib/analytics";
import { bytes, clock, date, ranked, total } from "@/lib/utils";
import type { Observation } from "@/types";
export function EventDetails({
  event: e,
  close,
}: {
  event: Observation;
  close: () => void;
}) {
  const { data } = useWorkspace(),
    index = data.events.indexOf(e),
    t = useT();
  return (
    <Modal
      drawer
      title={t("Observation details", "Chi tiết quan sát")}
      close={close}
    >
      <Facts
        data={{
          Time: date(e.ts),
          Source: e.src,
          "Source port": e.sport,
          Destination: e.dst,
          "Destination port": e.dport,
          Protocol: e.proto,
          Type: e.kind,
          "Source MAC": e.mac,
          "Destination MAC": e.dst_mac,
          Hostname: e.hostname,
          Bytes: e.bytes_missing ? null : e.bytes,
          "Reply bytes": e.reply_bytes,
          Packets: e.packets,
          "Reply packets": e.reply_packets,
          "Duration (s)": e.duration,
          State: e.state,
          Domain: e.domain,
          TypeName: e.qtype,
          Response: e.rcode,
          Answers: e.answers.join(", ") || null,
          Hash: e.hash,
        }}
      />
      {data.alerts
        .filter((a) => a.event_index === index)
        .map((a) => (
          <Link
            key={a.id}
            className="row-link"
            to={"/alerts?alert=" + encodeURIComponent(a.id)}
          >
            {a.rule} {a.name}
          </Link>
        ))}
    </Modal>
  );
}
export function EventTable({ events }: { events: Observation[] }) {
  const { data } = useWorkspace(),
    t = useT(),
    [event, select] = useState<Observation | null>(null),
    [direction, filter] = useState(""),
    [proto, setProto] = useState("");
  const owner = useMemo(
    () =>
      new Map(
        data.devices.flatMap((d) =>
          [...d.ips, d.ip].map((ip) => [ip, d] as const),
        ),
      ),
    [data.devices],
  );
  const local = new Set(owner.keys());
  const associated = new Map(
    data.alerts.map((a) => [data.events[a.event_index ?? -1], a]),
  );
  const cols: Col<Observation>[] = [
    [
      t("Time", "Thời gian"),
      (e) => date(e.ts),
      (e) => (
        <span className="mono" title={date(e.ts)}>
          {clock(e.ts)}
        </span>
      ),
    ],
    [t("Source", "Nguồn"), (e) => e.src, (e) => <code>{e.src}</code>],
    ["Src port", (e) => e.sport],
    [t("Destination", "Đích"), (e) => e.dst, (e) => <code>{e.dst}</code>],
    ["Dst port", (e) => e.dport],
    [
      t("Protocol", "Giao thức"),
      (e) => e.proto,
      (e) => <Badge tone="info">{e.proto.toUpperCase()}</Badge>,
    ],
    [
      t("Sent", "Gửi"),
      (e) => (e.bytes_missing ? null : e.bytes),
      (e) => bytes(e.bytes_missing ? null : e.bytes),
    ],
    [t("Received", "Nhận"), (e) => e.reply_bytes, (e) => bytes(e.reply_bytes)],
    [t("Direction", "Hướng"), (e) => trafficDirection(e, local)],
    [
      t("Device", "Thiết bị"),
      (e) => owner.get(e.src)?.name ?? owner.get(e.dst)?.name,
    ],
    [
      t("Device risk", "Rủi ro thiết bị"),
      (e) => owner.get(e.src)?.risk,
      (e) => <Risk value={owner.get(e.src)?.risk ?? null} />,
    ],
    [t("Alert", "Cảnh báo"), (e) => associated.get(e)?.rule],
    ["Type", (e) => e.kind],
  ];
  const matching = useMemo(() => {
    const ips = new Set(owner.keys());
    return events.filter(
      (e) =>
        (!direction || direction === trafficDirection(e, ips)) &&
        (!proto || e.proto === proto),
    );
  }, [direction, proto, events, owner]);
  return (
    <>
      <Grid
        virtual
        data={matching}
        cols={cols}
        open={select}
        tools={
          <>
            <select
              aria-label="Direction"
              value={direction}
              onChange={(e) => filter(e.target.value)}
            >
              <option value="">{t("All directions", "Tất cả hướng")}</option>
              {["Inbound", "Outbound", "Local", "Unassigned"].map((d) => (
                <option key={d}>{d}</option>
              ))}
            </select>
            <select
              aria-label="Protocol"
              value={proto}
              onChange={(e) => setProto(e.target.value)}
            >
              <option value="">{t("All protocols", "Mọi giao thức")}</option>
              {[...new Set(events.map((e) => e.proto))].map((p) => (
                <option key={p}>{p}</option>
              ))}
            </select>
          </>
        }
      />
      {event && <EventDetails event={event} close={() => select(null)} />}
    </>
  );
}
export function Traffic({ flows = false }: { flows?: boolean }) {
  const { data, session } = useWorkspace(),
    t = useT(),
    [paused, freeze] = useState<Observation[] | null>(null);
  const [params, set] = useSearchParams();
  const chosen = params.get("event"),
    selected = chosen == null ? null : data.events[Number(chosen)];
  const events = paused ?? data.events;
  const series = bandwidth(events, data.devices, session!.start, session!.end);
  return (
    <div className="stack">
      <Heading
        title={
          flows
            ? t("Network flows", "Luồng mạng")
            : t("Traffic events", "Sự kiện lưu lượng")
        }
      >
        <Badge>{session?.source}</Badge>
        {!flows && (
          <Button onClick={() => freeze(paused ? null : events)}>
            {paused ? <Play /> : <Pause />}
            {paused
              ? t("Resume view", "Xem tiếp")
              : t("Pause view", "Tạm dừng xem")}
          </Button>
        )}
      </Heading>
      {flows &&
        events.some((e) => !e.bytes_missing || e.reply_bytes != null) && (
          <div className="duo">
            <Panel title={t("Traffic volume", "Dung lượng lưu lượng")}>
              <Trend
                labels={series.labels}
                series={[[t("Bytes", "Byte"), series.volume]]}
                height={180}
              />
            </Panel>
            <Panel title={t("Top connections", "Kết nối nổi bật")}>
              <Ranking
                rows={ranked(events, (e) => e.src + " → " + e.dst, total)}
                format={bytes}
              />
            </Panel>
          </div>
        )}
      {flows ? <Flows events={events} /> : <EventTable events={events} />}
      {selected && <EventDetails event={selected} close={() => set({})} />}
    </div>
  );
}
export function DNS({ events }: { events?: Observation[] }) {
  const { data } = useWorkspace(),
    t = useT();
  const rows = useMemo(
    () => groupDNS(events ?? data.events),
    [events, data.events],
  );
  const [selected, set] = useState<(typeof rows)[number] | null>(null);
  const minutes = events
    ? []
    : data.windows.filter((w) => w.seconds === 60 && w.dns_signals?.length);
  const lookup = new Map(data.devices.map((d) => [d.id, d.name]));
  const match = (domain: string) =>
    data.indicators.find(
      (i) =>
        i.value.toLowerCase() === domain.toLowerCase() &&
        (!i.expires || i.expires > Date.now()),
    );
  return (
    <div className="stack">
      {!events && <Heading title={t("DNS analytics", "Phân tích DNS")} />}
      <Grid
        data={rows}
        open={set}
        cols={[
          [t("Domain", "Tên miền"), (r) => r.domain],
          ["Type", (r) => r.type],
          ["Client", (r) => r.client],
          [
            "Response",
            (r) => r.rcode,
            (r) => (
              <Badge tone={r.rcode.includes("NXDOMAIN") ? "medium" : ""}>
                {r.rcode}
              </Badge>
            ),
          ],
          ["Queries", (r) => r.count],
          ["Responses", (r) => r.responses],
          ["Answers", (r) => r.answers || "—"],
          ["First seen", (r) => r.first, (r) => date(r.first)],
          ["Last seen", (r) => r.last, (r) => date(r.last)],
          ["IOC source", (r) => match(r.domain)?.source],
        ]}
      />
      {minutes.length > 0 && (
        <>
          <h2>{t("DNS behavior by minute", "Hành vi DNS theo phút")}</h2>
          <p>
            {t(
              "A new domain alone does not establish malicious activity.",
              "Tên miền mới chưa đủ để kết luận có hoạt động độc hại.",
            )}
          </p>
          <Grid
            data={minutes}
            cols={[
              [
                t("Device", "Thiết bị"),
                (w) => lookup.get(w.device) ?? w.device,
              ],
              ["Start", (w) => w.start, (w) => date(w.start)],
              [
                "Signals",
                (w) => w.dns_signals?.join(" · "),
                (w) => (
                  <span title={w.dns_signals?.join(" / ")}>
                    {w.dns_signals?.join(" / ")}
                  </span>
                ),
              ],
              ["Examples", (w) => w.dns_pattern_examples?.join(", ")],
            ]}
          />
        </>
      )}
      {selected && (
        <Modal drawer title={selected.domain} close={() => set(null)}>
          <Facts
            data={{
              Client: selected.client,
              Answers: selected.answers || null,
              Response: selected.rcode,
              Count: selected.count,
              "First seen": date(selected.first),
              "Last seen": date(selected.last),
              "IOC source": match(selected.domain)?.source,
            }}
          />
        </Modal>
      )}
    </div>
  );
}
