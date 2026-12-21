import { useMemo, useState } from 'react'
import { useWorkspace } from '@/services/workspace'
import { useT } from '@/stores/ui'
import { Grid } from '@/components/tables/Grid'
import { Modal, Facts, Risk } from '@/components/ui/shared'
import { bytes, date } from '@/lib/utils'
import { conversations, type Conversation } from '@/lib/flows'
import { trafficDirection } from '@/lib/analytics'
import type { Observation } from '@/types'
export function Flows({ events }: { events: Observation[] }) {
  const t = useT(),
    { data } = useWorkspace()
  const [direction, set] = useState(''),
    [selected, open] = useState<Conversation | null>(null)
  const devices = useMemo(
    () => new Map(data.devices.flatMap((d) => [d.ip, ...d.ips].map((ip) => [ip, d] as const))),
    [data.devices],
  )
  const addresses = useMemo(() => new Set(devices.keys()), [devices])
  const all = useMemo(() => conversations(events), [events])
  const rows = useMemo(
    () => all.filter((r) => !direction || trafficDirection(r, addresses) === direction),
    [all, direction, addresses],
  )
  const device = (r: Observation) => devices.get(r.src) ?? devices.get(r.dst)
  return (
    <>
      <p>
        {t(
          'Packet conversations use a 60-second idle timeout. Zeek connection records remain separate.',
          'Luồng gói tin kết thúc sau 60 giây không hoạt động. Bản ghi kết nối Zeek được giữ riêng.',
        )}
      </p>
      <Grid
        data={rows}
        open={open}
        tools={
          <select aria-label="Direction" value={direction} onChange={(e) => set(e.target.value)}>
            <option value="">{t('All directions', 'Tất cả hướng')}</option>
            {['Inbound', 'Outbound', 'Local', 'Unassigned'].map((i) => (
              <option key={i}>{i}</option>
            ))}
          </select>
        }
        cols={[
          [t('Source', 'Nguồn'), (r) => r.src],
          ['Src port', (r) => r.sport],
          [t('Destination', 'Đích'), (r) => r.dst],
          ['Dst port', (r) => r.dport],
          ['Protocol', (r) => r.proto],
          ['Duration (s)', (r) => r.duration],
          ['Sent', (r) => (r.bytes_missing ? null : r.bytes), (r) => bytes(r.bytes_missing ? null : r.bytes)],
          ['Received', (r) => r.reply_bytes, (r) => bytes(r.reply_bytes)],
          ['Packets', (r) => (r.packets == null ? null : r.packets + (r.reply_packets ?? 0))],
          ['State', (r) => r.state],
          ['Direction', (r) => trafficDirection(r, addresses)],
          ['Owner', (r) => device(r)?.name],
          ['Device risk', (r) => device(r)?.risk, (r) => <Risk value={device(r)?.risk ?? null} />],
        ]}
      />
      {selected && (
        <Modal drawer title={t('Connection details', 'Chi tiết kết nối')} close={() => open(null)}>
          <Facts
            data={{
              Source: selected.src,
              'Source port': selected.sport,
              Destination: selected.dst,
              'Destination port': selected.dport,
              Protocol: selected.proto,
              Owner: device(selected)?.name,
              Start: date(selected.ts),
              End: date(selected.last),
              'Duration (s)': selected.duration,
              Sent: bytes(selected.bytes_missing ? null : selected.bytes),
              Received: bytes(selected.reply_bytes),
              'Packets sent': selected.packets,
              'Packets received': selected.reply_packets,
              State: selected.state,
              Events: selected.eventCount,
              Direction: trafficDirection(selected, addresses),
            }}
          />
        </Modal>
      )}
    </>
  )
}
