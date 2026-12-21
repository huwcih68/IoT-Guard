import { useState } from "react";
import { Play, Pause, Square, RefreshCw, Radio, Server } from "lucide-react";
import { useWorkspace } from "@/services/workspace";
import { useT } from "@/stores/ui";
import { Button } from "@/components/ui/button";
import { Heading, Badge, Panel, Facts } from "@/components/ui/shared";
import { duration } from "@/lib/utils";
export function Sensors() {
  const {
      data: { sensor: s },
      session,
      run,
      busy,
      requiresDesktop,
    } = useWorkspace(),
    t = useT();
  const [selected, set] = useState(""),
    [allowed, agree] = useState(false);
  const blocked = !!requiresDesktop || busy;
  return (
    <div className="stack">
      <Heading title={t("Sensors", "Cảm biến")}>
        <Button
          disabled={blocked || s.running}
          title={requiresDesktop}
          onClick={() => run({ op: "interfaces" })}
        >
          <RefreshCw />
          {t("Detect interfaces", "Tìm giao diện mạng")}
        </Button>
      </Heading>
      {(requiresDesktop || s.error) && (
        <p role="status">{requiresDesktop || s.error}</p>
      )}
      <div className="equal">
        <Panel
          title={
            <>
              <Radio />
              {t("Local capture", "Ghi lưu lượng cục bộ")}
            </>
          }
          aside={
            <Badge tone={s.running ? "normal" : ""}>
              {s.paused ? "Paused" : s.state}
            </Badge>
          }
        >
          <div className="pad stack">
            <label>
              {t("Network interface", "Giao diện mạng")}
              <select
                disabled={blocked || s.running || !s.interfaces.length}
                value={s.running ? (s.interface ?? "") : selected}
                onChange={(e) => {
                  set(e.target.value);
                  agree(false);
                }}
              >
                <option value="">
                  {s.interfaces.length
                    ? t("Choose an interface", "Chọn giao diện mạng")
                    : t("Detect interfaces first", "Tìm giao diện mạng trước")}
                </option>
                {s.interfaces.map((v) => (
                  <option key={v}>{v}</option>
                ))}
              </select>
            </label>
            {!s.running && (
              <label className="check">
                <input
                  type="checkbox"
                  checked={allowed}
                  disabled={blocked}
                  onChange={(e) => agree(e.target.checked)}
                />
                {t(
                  "I am authorized to monitor this network.",
                  "Tôi có quyền giám sát mạng này.",
                )}
              </label>
            )}
            <div className="flex gap-2">
              {s.running ? (
                <>
                  <Button
                    disabled={blocked}
                    onClick={() => run({ op: s.paused ? "resume" : "pause" })}
                  >
                    {s.paused ? (
                      <>
                        <Play />
                        {t("Resume", "Tiếp tục")}
                      </>
                    ) : (
                      <>
                        <Pause />
                        {t("Pause", "Tạm dừng")}
                      </>
                    )}
                  </Button>
                  <Button
                    variant="destructive"
                    disabled={blocked}
                    onClick={() => run({ op: "stop" })}
                  >
                    <Square />
                    {t("Stop", "Dừng")}
                  </Button>
                </>
              ) : (
                <Button
                  variant="default"
                  disabled={
                    blocked || !allowed || !s.interfaces.includes(selected)
                  }
                  onClick={() => run({ op: "start", interface: selected })}
                >
                  <Play />
                  {t("Start monitoring", "Bắt đầu giám sát")}
                </Button>
              )}
            </div>
          </div>
          <Facts
            data={{
              Interface: s.interface,
              Duration:
                session?.source === "Live"
                  ? duration(session.end - session.start)
                  : null,
              "Packet loss": null,
            }}
          />
        </Panel>
        <Panel
          title={
            <>
              <Server />
              {t("Remote Linux sensor", "Cảm biến Linux từ xa")}
            </>
          }
          aside={<Badge>{s.remote}</Badge>}
        >
          <div className="stack pad">
            <p>
              {t(
                "Use the Linux sensor setup guide to configure a trusted telemetry source. The desktop does not change adapter modes or network routes.",
                "Xem hướng dẫn thiết lập Linux để cấu hình nguồn dữ liệu tin cậy. Ứng dụng không đổi chế độ card hay định tuyến mạng.",
              )}
            </p>
            <code>docs/REMOTE_SENSOR.md</code>
          </div>
        </Panel>
      </div>
    </div>
  );
}
