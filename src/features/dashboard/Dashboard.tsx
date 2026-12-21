import { Ranking } from "@/components/shared/Ranking";
import { useState } from "react";
import { Link } from "react-router-dom";
import {
  ArrowDownLeft,
  ArrowUpRight,
  ArrowRight,
  ChartNoAxesCombined,
  ShieldAlert,
  MonitorSmartphone,
  ArrowLeftRight,
  Clock3,
  FileDown,
} from "lucide-react";
import { useWorkspace } from "@/services/workspace";
import { useT } from "@/stores/ui";
import {
  active,
  bytes,
  clock,
  count,
  date,
  duration,
  level,
  pct,
  ranked,
} from "@/lib/utils";
import {
  bandwidth,
  mbps,
  sumBytes,
  rateScale,
  dnsResponse,
} from "@/lib/analytics";
import { Heading, Badge, Blank, Panel, Facts } from "@/components/ui/shared";
import { Button } from "@/components/ui/button";
import { ImportButton } from "@/components/shared/Empty";
import { Chart, Trend, Spark } from "@/components/charts/Chart";
import type { Observation } from "@/types";
const ranges: Record<string, number> = {
  "5m": 5,
  "15m": 15,
  "1h": 60,
  "6h": 360,
  "24h": 1440,
  "7d": 10080,
  "30d": 43200,
};
function More({ to }: { to: string }) {
  const t = useT();
  return (
    <Button variant="link" size="sm" asChild>
      <Link to={to}>
        {t("View all", "Xem tất cả")}
        <ArrowRight />
      </Link>
    </Button>
  );
}
function Protocols({ events }: { events: Observation[] }) {
  const t = useT(),
    groups = ranked(events, (e) => e.proto.toUpperCase() || "—"),
    slices = groups.slice(0, 5);
  if (groups.length > 5)
    slices.push([
      t("Other", "Khác"),
      groups.slice(5).reduce((s, entry) => s + entry[1], 0),
    ]);
  return (
    <Panel title={t("Protocol distribution", "Phân bố giao thức")}>
      <div className="donut">
        <div className="pie">
          <Chart
            label="Protocols"
            height={184}
            options={() => ({
              tooltip: { trigger: "item" },
              series: [
                {
                  type: "pie",
                  label: { show: false },
                  radius: ["71%", "91%"],
                  padAngle: 2,
                  itemStyle: { borderRadius: 3 },
                  data: slices.map(([name, value]) => ({ name, value })),
                },
              ],
            })}
          />
          <div>
            <strong>{count(events.length)}</strong>
            <small>{t("Events", "Sự kiện")}</small>
          </div>
        </div>
        <ul>
          {slices.map(([name, n], i) => (
            <li key={name}>
              <i
                className="key"
                style={{
                  background:
                    "var(--" +
                    ["line", "second", "ai", "amber", "rose", "muted"][i] +
                    ")",
                }}
              />
              {name}
              <b>{pct(n / events.length)}</b>
            </li>
          ))}
        </ul>
      </div>
    </Panel>
  );
}
function Heatmap({ events }: { events: Observation[] }) {
  const t = useT(),
    values = Array.from({ length: 168 }, (_, i) => [
      i % 24,
      Math.floor(i / 24),
      0,
    ]);
  events.forEach((e) => {
    const ts = new Date(e.ts);
    values[ts.getDay() * 24 + ts.getHours()][2]++;
  });
  return (
    <Panel title={t("Activity by local hour", "Hoạt động theo giờ địa phương")}>
      <Chart
        label="Activity"
        height={202}
        options={(c) => ({
          grid: { left: 50, right: 24, top: 8, bottom: 30 },
          tooltip: {
            trigger: "item",
            formatter: ({ value: [h, day, num] }: { value: number[] }) =>
              day + " / " + h + ":00  " + count(num),
          },
          xAxis: {
            type: "category",
            data: Array.from({ length: 24 }, (_, i) => i + "h"),
            axisLine: { show: false },
            axisTick: { show: false },
          },
          yAxis: {
            type: "category",
            inverse: true,
            data: ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"],
            axisLine: { show: false },
            axisTick: { show: false },
          },
          visualMap: {
            min: 0,
            max: Math.max(1, ...values.map((v) => v[2])),
            show: false,
            inRange: { color: [c("raised"), c("line")] },
          },
          series: [
            {
              type: "heatmap",
              data: values,
              itemStyle: {
                borderWidth: 3,
                borderColor: c("surface"),
                borderRadius: 4,
              },
            },
          ],
        })}
      />
    </Panel>
  );
}
const localValue = (ts: number) =>
  new Date(ts - new Date(ts).getTimezoneOffset() * 60000)
    .toISOString()
    .slice(0, 19);
export function Dashboard() {
  const { session: s, data, demoMode } = useWorkspace(),
    t = useT();
  const [range, setRange] = useState("full"),
    [customStart, from] = useState(localValue(s!.start)),
    [customEnd, to] = useState(localValue(s!.end + 999));
  const end = range === "custom" ? Date.parse(customEnd) : s!.end,
    start =
      range === "custom"
        ? Date.parse(customStart)
        : Math.max(s!.start, end - (ranges[range] ?? Infinity) * 60000);
  const events = data.events.filter((e) => e.ts >= start && e.ts <= end);
  const alerts = data.alerts
    .filter((a) => a.ts >= start && a.ts <= end)
    .sort((a, b) => b.ts - a.ts);
  const devices = data.devices.filter((d) => d.first <= end && d.last >= start);
  const risk = devices.filter((d) => (d.risk ?? -1) >= 50),
    issues = alerts.filter(active);
  const trend = bandwidth(
    events,
    devices,
    Number.isFinite(start) ? start : 0,
    Number.isFinite(end) ? end : 0,
  );
  const scale = rateScale(Math.max(...trend.down, ...trend.up)),
    scaled = (v: number) => +(v * scale.factor).toFixed(3);
  const peers = ranked(
      events.filter((e) => !e.bytes_missing),
      (e) => e.src,
      (e) => e.bytes,
    ),
    names = new Map(devices.map((d) => [d.ip, d.name]));
  const alertCounts = trend.labels.map(() => 0);
  alerts.forEach(
    (a) =>
      alertCounts[
        Math.min(
          alertCounts.length - 1,
          Math.floor(
            ((a.ts - start) / Math.max(1000, end - start)) * alertCounts.length,
          ),
        )
      ]++,
  );
  const live =
    (s?.source === "Live" && data.sensor.running && !data.sensor.paused) ||
    (s?.source === "Remote" && data.sensor.remote === "Connected");
  const hasBytes = events.some(
    (e) => !e.bytes_missing || e.reply_bytes != null,
  );
  const metrics = [
    {
      icon: MonitorSmartphone,
      title: t("Observed devices", "Thiết bị quan sát"),
      value: devices.length,
      detail:
        devices.filter((d) => !d.trusted).length +
        t(" untrusted", " chưa tin cậy"),
      color: "line",
      link: "/devices",
    },
    {
      icon: ShieldAlert,
      title: t("Active alerts", "Cảnh báo mở"),
      value: issues.length,
      detail:
        issues.filter((a) => ["High", "Critical"].includes(a.severity)).length +
        t(" high or critical", " nghiêm trọng"),
      color: "rose",
      link: "/alerts",
      points: alertCounts,
    },
    {
      icon: ArrowLeftRight,
      title: t("Total traffic", "Tổng lưu lượng"),
      value: bytes(hasBytes ? sumBytes(events) : null),
      detail: count(events.length) + t(" events", " sự kiện"),
      color: "second",
      link: "/traffic",
      points: trend.volume,
    },
    {
      icon: ChartNoAxesCombined,
      title: t("High-risk devices", "Thiết bị rủi ro cao"),
      value: risk.length,
      detail: t("Risk score ≥ 50", "Điểm rủi ro ≥ 50"),
      color: "amber",
      link: "/behavior",
    },
  ];
  return (
    <div className="stack">
      <Heading title={t("Network overview", "Tổng quan mạng")}>
        <label className="period">
          <Clock3 />
          <select
            aria-label="Time range"
            value={range}
            onChange={(e) => setRange(e.target.value)}
          >
            <option value="full">{t("Full session", "Cả phiên")}</option>
            {Object.keys(ranges).map((v) => (
              <option key={v} value={v}>
                {t("Last ", "Gần nhất ")}
                {v}
              </option>
            ))}
            <option value="custom">{t("Custom range", "Tùy chỉnh")}</option>
          </select>
        </label>
        <Button asChild>
          <Link to="/reports">
            <FileDown />
            {t("Export report", "Xuất báo cáo")}
          </Link>
        </Button>
        {!demoMode && <ImportButton />}
      </Heading>
      {range === "custom" && (
        <div className="flex gap-2">
          <input
            type="datetime-local"
            step="1"
            value={customStart}
            onChange={(e) => from(e.target.value)}
          />
          <input
            type="datetime-local"
            step="1"
            value={customEnd}
            onChange={(e) => to(e.target.value)}
          />
        </div>
      )}
      {!events.length ? (
        <Blank>
          {t(
            "No observations in this range",
            "Không có quan sát trong khoảng này",
          )}
        </Blank>
      ) : (
        <>
          <section className="metrics panel">
            {metrics.map(
              ({ icon: Icon, title, value, detail, color, link, points }) => (
                <Link key={title} to={link}>
                  <div>
                    <Icon style={{ color: "var(--" + color + ")" }} />
                    {title}
                  </div>
                  <strong>{value}</strong>
                  <small>{detail}</small>
                  {points && <Spark points={points} color={color} />}
                </Link>
              ),
            )}
          </section>
          <div className="duo">
            <Panel
              title={t("Network bandwidth", "Băng thông mạng")}
              aside={<Badge>{duration(end - start)}</Badge>}
            >
              {hasBytes ? (
                <>
                  <div className="bandwidth-key">
                    <span>
                      <ArrowDownLeft />
                      {t("Download", "Tải xuống")} <b>{mbps(trend.down)}</b>
                    </span>
                    <span>
                      <ArrowUpRight />
                      {t("Upload", "Tải lên")} <b>{mbps(trend.up)}</b>
                    </span>
                  </div>
                  <Trend
                    labels={trend.labels}
                    series={[
                      [t("Download", "Tải xuống"), trend.down.map(scaled)],
                      [t("Upload", "Tải lên"), trend.up.map(scaled)],
                    ]}
                    unit={" " + scale.unit}
                    height={212}
                  />
                </>
              ) : (
                <Blank>
                  {t(
                    "Byte counts were not observed.",
                    "Chưa quan sát được số byte.",
                  )}
                </Blank>
              )}
            </Panel>
            <Protocols events={events} />
          </div>
          <div className="duo">
            <Panel
              title={t("Recent alerts", "Cảnh báo gần đây")}
              aside={<More to="/alerts" />}
            >
              {!alerts.length ? (
                <Blank>{t("No alerts recorded", "Chưa có cảnh báo")}</Blank>
              ) : (
                <div className="table-scroll">
                  <table>
                    <thead>
                      <tr>
                        {[
                          t("Severity", "Mức độ"),
                          t("Detection", "Phát hiện"),
                          t("Device", "Thiết bị"),
                          t("Time", "Thời gian"),
                        ].map((col) => (
                          <th key={col}>{col}</th>
                        ))}
                      </tr>
                    </thead>
                    <tbody>
                      {alerts.slice(0, 5).map((a) => (
                        <tr key={a.id}>
                          <td>
                            <Badge tone={a.severity}>{a.severity}</Badge>
                          </td>
                          <td>
                            <Link
                              className="row-link"
                              to={"/alerts?alert=" + encodeURIComponent(a.id)}
                            >
                              {a.name}
                            </Link>
                          </td>
                          <td>{names.get(a.ip) ?? a.ip}</td>
                          <td className="mono">{clock(a.ts)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </Panel>
            <Panel
              title={t("Top traffic sources", "Nguồn lưu lượng lớn")}
              aside={<More to="/devices" />}
            >
              <Ranking
                rows={peers.map(([ip, n]) => [names.get(ip) ?? ip, n])}
                format={bytes}
              />
            </Panel>
          </div>
          <div className="duo">
            <Heatmap events={events} />
            <Panel title={t("Session health", "Trạng thái phiên")}>
              <Facts
                data={{
                  Session: s?.name,
                  Start: date(start),
                  Sensor: data.sensor.state,
                  AI: data.models.length ? (
                    <Link className="row-link" to="/ai">
                      {data.offline?.active ??
                        t("Offline only", "Chỉ ngoại tuyến")}
                    </Link>
                  ) : (
                    t("Untrained", "Chưa huấn luyện")
                  ),
                  Online: live
                    ? devices.filter((d) => Date.now() - d.last < 60000).length
                    : t("Historical data", "Dữ liệu lịch sử"),
                  Offline: live
                    ? devices.filter((d) => Date.now() - d.last >= 60000).length
                    : "—",
                }}
              />
            </Panel>
          </div>
          <div className="equal">
            <Panel title={t("Top domains", "Tên miền phổ biến")}>
              <Ranking
                rows={ranked(events, (e) => (dnsResponse(e) ? null : e.domain))}
              />
            </Panel>
            <Panel title={t("Top destinations", "Đích phổ biến")}>
              <Ranking rows={ranked(events, (e) => e.dst)} />
            </Panel>
            <Panel title={t("Risk distribution", "Phân bố rủi ro")}>
              <Ranking rows={ranked(devices, (d) => level(d.risk))} />
            </Panel>
          </div>
          <Panel title={t("Alert timeline", "Dòng thời gian cảnh báo")}>
            <Trend
              labels={trend.labels}
              series={[[t("Alerts", "Cảnh báo"), alertCounts]]}
              height={140}
            />
          </Panel>
        </>
      )}
    </div>
  );
}
