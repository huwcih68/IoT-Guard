import { useState } from "react";
import { useWorkspace } from "@/services/workspace";
import { useT } from "@/stores/ui";
import { Heading, Panel, Badge, Modal, Facts } from "@/components/ui/shared";
import { Grid } from "@/components/tables/Grid";
import { Trend } from "@/components/charts/Chart";
import { bytes, clock, date, pct } from "@/lib/utils";
import type { Device, FeatureWindow } from "@/types";
export function Profile({ device: d }: { device: Device }) {
  const t = useT(),
    p = d.profile;
  return (
    <Panel
      title={t("Behavior baseline", "Hành vi cơ sở")}
      aside={<Badge>{d.baseline}</Badge>}
    >
      <Facts
        data={{
          Samples: p?.samples,
          "Typical upload": bytes(p?.avg_sent),
          "Typical download": bytes(p?.avg_received),
          "Packets / s": p?.avg_packet_rate,
          Connections: p?.avg_connections,
          "Common domains": p?.domains?.join(", ") || null,
          "Common destinations": p?.destinations?.join(", ") || null,
          Ports: p?.ports?.join(", ") || null,
          "Hours (UTC)": p?.hours?.join(", ") || null,
          Protocols: p?.protocols?.join(", ") || null,
        }}
      />
    </Panel>
  );
}
export function Behavior({ device }: { device?: Device }) {
  const { data } = useWorkspace(),
    t = useT(),
    [id, set] = useState(device?.id ?? data.devices[0]?.id),
    [period, change] = useState(60),
    [selected, open] = useState<FeatureWindow | null>(null);
  const current = data.devices.find((d) => d.id === id);
  const rows = data.windows
    .filter((w) => w.device === id && w.seconds === period)
    .sort((a, b) => a.start - b.start);
  const downsample = rows.filter(
    (_, i) => i % Math.ceil(rows.length / 128) === 0,
  );
  return (
    <div className="stack">
      {!device && (
        <Heading title={t("Behavior analytics", "Phân tích hành vi")}>
          <select
            aria-label="Device"
            value={id}
            onChange={(e) => set(e.target.value)}
          >
            {data.devices.map((d) => (
              <option key={d.id} value={d.id}>
                {d.name}
              </option>
            ))}
          </select>
        </Heading>
      )}
      <Panel
        title={t("Feature windows", "Cửa sổ đặc trưng")}
        aside={
          <select
            aria-label="Window"
            value={period}
            onChange={(e) => change(Number(e.target.value))}
          >
            {[10, 60, 300, 3600, 86400].map((n) => (
              <option key={n} value={n}>
                {n} s
              </option>
            ))}
          </select>
        }
      >
        {downsample.some((w) => w.sent != null || w.received != null) ? (
          <Trend
            labels={downsample.map((w) => clock(w.start))}
            series={[
              [t("Sent", "Gửi"), downsample.map((w) => w.sent ?? NaN)],
              [t("Received", "Nhận"), downsample.map((w) => w.received ?? NaN)],
            ]}
            height={180}
          />
        ) : (
          <p className="pad">
            {t(
              "No byte counts for this window.",
              "Không có số byte cho cửa sổ này.",
            )}
          </p>
        )}
      </Panel>
      {current && <Profile device={current} />}
      <Grid
        data={rows}
        open={open}
        cols={[
          [t("Start", "Bắt đầu"), (w) => w.start, (w) => date(w.start)],
          ["Sent", (w) => w.sent, (w) => bytes(w.sent)],
          ["Received", (w) => w.received, (w) => bytes(w.received)],
          ["DNS", (w) => w.dns_query_count as number],
          [
            "DNS failures",
            (w) => w.dns_failure_ratio as number,
            (w) => pct(w.dns_failure_ratio as number),
          ],
          ["Destinations", (w) => w.unique_destination_ips as number],
        ]}
      />
      {selected && (
        <Modal drawer title={date(selected.start)} close={() => open(null)}>
          <Facts
            data={Object.fromEntries(
              Object.entries(selected).map(([k, v]) => [
                k,
                v == null
                  ? "—"
                  : typeof v === "object"
                    ? JSON.stringify(v)
                    : String(v),
              ]),
            )}
          />
        </Modal>
      )}
    </div>
  );
}
