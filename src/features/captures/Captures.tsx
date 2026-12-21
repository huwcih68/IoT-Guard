import { useState, useEffect } from "react";
import { useNavigate } from "react-router-dom";
import { Trash2, Play, Pause, RefreshCw, FolderOpen } from "lucide-react";
import { useWorkspace } from "@/services/workspace";
import { useT } from "@/stores/ui";
import { bytes, date, duration, count } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { Heading, Badge, Facts, Modal } from "@/components/ui/shared";
import { Grid } from "@/components/tables/Grid";
import { ImportButton } from "@/components/shared/Empty";
import type { Session } from "@/types";
function Replay() {
  const { data } = useWorkspace(),
    [at, tick] = useState(0),
    [playing, play] = useState(false),
    t = useT();
  const n = data.events.length;
  useEffect(() => {
    if (playing && at < n - 1) {
      const timer = setTimeout(() => tick((i) => i + 1), 350);
      return () => clearTimeout(timer);
    }
  }, [at, n, playing]);
  const e = data.events[at];
  return e ? (
    <div className="stack">
      <h3>{t("Offline replay", "Phát lại ngoại tuyến")}</h3>
      <div className="flex items-center gap-3">
        <Button
          size="icon"
          aria-label="Toggle replay"
          onClick={() => {
            if (at >= n - 1) {
              tick(0);
              play(true);
            } else play(!playing);
          }}
        >
          {playing && at < n - 1 ? <Pause /> : <Play />}
        </Button>
        <input
          aria-label="Replay position"
          className="grow"
          type="range"
          min={0}
          max={n - 1}
          value={at}
          onChange={(e) => tick(+e.target.value)}
        />
        {at + 1} / {n}
      </div>
      <Facts
        data={{
          Timestamp: date(e.ts),
          Source: e.src,
          Destination: e.dst,
          Protocol: e.proto,
          Bytes: e.bytes_missing ? null : e.bytes,
          Domain: e.domain,
        }}
      />
    </div>
  ) : null;
}
export function Captures() {
  const { data, run, busy, requiresDesktop } = useWorkspace(),
    t = useT(),
    navigate = useNavigate();
  const [selected, select] = useState<Session | null>(null),
    [name, set] = useState(""),
    [deleting, remove] = useState<string[]>([]);
  const live = data.sensor.running;
  return (
    <div className="stack">
      <Heading title={t("Capture history", "Lịch sử phiên")}>
        <ImportButton />
      </Heading>
      {requiresDesktop && <p>{requiresDesktop}</p>}
      <Grid
        data={data.sessions}
        rowId={(s) => s.id}
        open={(s) => {
          select(s);
          set(s.name);
        }}
        batch={(rows) => (
          <Button
            variant="destructive"
            disabled={live || busy}
            onClick={() => remove(rows.map((s) => s.id))}
          >
            <Trash2 />
            {t("Delete", "Xóa")}
          </Button>
        )}
        cols={[
          [
            t("Session", "Phiên"),
            (s) => s.name,
            (s) => (
              <div className="device-name">
                {s.name}
                {s.id === data.active && (
                  <Badge tone="info">{t("Open", "Đang mở")}</Badge>
                )}
              </div>
            ),
          ],
          ["Source", (s) => s.source],
          ["Start", (s) => s.start, (s) => date(s.start)],
          ["End", (s) => s.end, (s) => date(s.end)],
          [
            "Duration",
            (s) => s.end - s.start,
            (s) => duration(s.end - s.start),
          ],
          ["Devices", (s) => s.devices],
          [
            "Packets",
            (s) => s.packets,
            (s) => (s.packets == null ? "—" : count(s.packets)),
          ],
          ["Traffic", (s) => s.bytes, (s) => bytes(s.bytes)],
          ["Alerts", (s) => s.alerts],
          ["File size", (s) => s.size, (s) => bytes(s.size)],
        ]}
      />
      {selected && (
        <Modal drawer title={selected.name} close={() => select(null)}>
          <label>
            {t("Session name", "Tên phiên")}
            <input
              maxLength={80}
              value={name}
              onChange={(e) => set(e.target.value)}
            />
          </label>
          <div className="flex flex-wrap gap-2">
            <Button
              variant="default"
              disabled={busy || live}
              onClick={async () => {
                if (
                  data.active === selected.id ||
                  (await run({ op: "snapshot", id: selected.id }))
                )
                  navigate("/");
              }}
            >
              <FolderOpen />
              {t("Open", "Mở")}
            </Button>
            <Button
              disabled={busy || !name.trim() || name === selected.name}
              onClick={async () => {
                if (
                  await run({
                    op: "rename",
                    id: selected.id,
                    name: name.trim(),
                  })
                )
                  select(null);
              }}
            >
              {t("Rename", "Đổi tên")}
            </Button>
            <Button
              title={requiresDesktop}
              disabled={busy || !!requiresDesktop || live}
              onClick={async () => {
                if (await run({ op: "reanalyze", id: selected.id }))
                  select(null);
              }}
            >
              <RefreshCw />
              {t("Reanalyze", "Phân tích lại")}
            </Button>
            <Button
              disabled={busy || live}
              onClick={() => remove([selected.id])}
            >
              <Trash2 />
              {t("Delete", "Xóa")}
            </Button>
          </div>
          {selected.id === data.active ? (
            <Replay />
          ) : (
            <p>
              {t(
                "Open this session before replaying its events.",
                "Mở phiên trước khi phát lại sự kiện.",
              )}
            </p>
          )}
        </Modal>
      )}
      {deleting.length > 0 && (
        <Modal
          title={t("Delete selected sessions?", "Xóa phiên đã chọn?")}
          close={() => remove([])}
        >
          <p>
            {deleting.length}{" "}
            {t(
              "sessions and associated records will be deleted. Original files remain unchanged.",
              "phiên và các bản ghi liên quan sẽ bị xóa. Tệp gốc được giữ nguyên.",
            )}
          </p>
          <Button
            variant="destructive"
            disabled={busy}
            onClick={async () => {
              if (await run({ op: "delete", ids: deleting })) {
                remove([]);
                select(null);
              }
            }}
          >
            {t("Confirm deletion", "Xác nhận xóa")}
          </Button>
        </Modal>
      )}
    </div>
  );
}
