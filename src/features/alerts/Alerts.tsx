import { useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { CheckCheck, ArrowUpRight } from 'lucide-react'
import { useWorkspace } from '@/services/workspace'
import { useT } from '@/stores/ui'
import { date, pct, active } from '@/lib/utils'
import { Button } from '@/components/ui/button'
import { Heading, Badge, Risk, Modal, Facts, Panel } from '@/components/ui/shared'
import { Grid } from '@/components/tables/Grid'
import type { Alert } from '@/types'
const statuses = ['New', 'Investigating', 'Acknowledged', 'Resolved', 'False Positive']
function Evidence({ alert: a, close }: { alert: Alert; close: () => void }) {
  const { run, data, busy } = useWorkspace(),
    t = useT()
  const [status, set] = useState(a.status),
    [note, edit] = useState(a.note)
  const device = data.devices.find((d) => d.id === a.device)
  return (
    <Modal drawer title={a.name} close={close}>
      <div className="flex items-center gap-2">
        <Badge tone={a.severity}>{a.severity}</Badge>
        <code>{a.rule}</code>
        <small>{date(a.ts)}</small>
      </div>
      <Panel title={t('Evidence', 'Bằng chứng')}>
        <p className="evidence">{a.evidence}</p>
      </Panel>
      <div>
        <h3>{t('Recommended action', 'Đề xuất xử lý')}</h3>
        <p>{a.action}</p>
      </div>
      <Facts
        data={{
          ID: a.id,
          Source: 'Rule',
          IP: a.ip,
          Confidence: pct(a.confidence),
          Risk: <Risk value={a.risk} />,
          'First observed': date(a.ts),
          'Last observed': date(a.last ?? a.ts),
          Occurrences: a.count,
          Group: a.group,
        }}
      />
      <div className="flex flex-wrap gap-2">
        {device && (
          <Button asChild>
            <Link to={'/devices?device=' + encodeURIComponent(device.id)}>
              {device.name}
              <ArrowUpRight />
            </Link>
          </Button>
        )}
        {a.event_index != null && data.events[a.event_index] && (
          <Button asChild>
            <Link to={'/flows?event=' + a.event_index}>
              {t('Related flow', 'Luồng liên quan')}
              <ArrowUpRight />
            </Link>
          </Button>
        )}
      </div>
      <label>
        {t('Status', 'Trạng thái')}
        <select value={status} onChange={(e) => set(e.target.value)}>
          {statuses.map((s) => (
            <option key={s}>{s}</option>
          ))}
        </select>
      </label>
      <label>
        {t('Investigation note', 'Ghi chú điều tra')}
        <textarea rows={4} value={note} maxLength={1000} onChange={(e) => edit(e.target.value)} />
      </label>
      <Button
        variant="default"
        disabled={busy}
        onClick={async () => {
          if (
            await run({ op: 'alert', ids: [a.id], status, note }, t('Alert updated', 'Đã cập nhật cảnh báo'))
          )
            close()
        }}
      >
        {t('Save changes', 'Lưu thay đổi')}
      </Button>
    </Modal>
  )
}
export function Alerts() {
  const { data, run, busy } = useWorkspace(),
    t = useT(),
    [params, set] = useSearchParams()
  const alert = data.alerts.find((a) => a.id === params.get('alert'))
  const [severity, filter] = useState(''),
    [status, change] = useState('')
  const rows = data.alerts
    .filter((a) => (!severity || a.severity === severity) && (!status || a.status === status))
    .sort((a, b) => b.ts - a.ts)
  return (
    <div className="stack">
      <Heading title={t('Alert center', 'Trung tâm cảnh báo')}>
        <Badge tone="high">
          {data.alerts.filter(active).length} {t('active', 'đang mở')}
        </Badge>
      </Heading>
      <Grid
        data={rows}
        rowId={(a) => a.id}
        open={(a) => set({ alert: a.id })}
        batch={(selected, clear) => (
          <Button
            disabled={busy}
            onClick={async () => {
              if (await run({ op: 'alert', ids: selected.map((a) => a.id), status: 'Resolved' })) clear()
            }}
          >
            <CheckCheck />
            {t('Mark resolved', 'Đã xử lý')}
          </Button>
        )}
        tools={
          <>
            <select aria-label="Severity" value={severity} onChange={(e) => filter(e.target.value)}>
              <option value="">{t('All severities', 'Mọi mức độ')}</option>
              {[...new Set(data.alerts.map((a) => a.severity))].map((s) => (
                <option key={s}>{s}</option>
              ))}
            </select>
            <select aria-label="Status" value={status} onChange={(e) => change(e.target.value)}>
              <option value="">{t('All statuses', 'Mọi trạng thái')}</option>
              {statuses.map((s) => (
                <option key={s}>{s}</option>
              ))}
            </select>
          </>
        }
        cols={[
          [t('Severity', 'Mức độ'), (a) => a.severity, (a) => <Badge tone={a.severity}>{a.severity}</Badge>],
          [t('Detection', 'Phát hiện'), (a) => a.name],
          ['Rule', (a) => a.rule],
          ['IP', (a) => a.ip],
          ['Risk', (a) => a.risk, (a) => <Risk value={a.risk} />],
          ['Status', (a) => a.status],
          ['Time', (a) => a.ts, (a) => date(a.ts)],
          ['Occurrences', (a) => a.count],
          ['Confidence', (a) => a.confidence, (a) => pct(a.confidence)],
          ['Note', (a) => a.note],
        ]}
      />
      {alert && <Evidence alert={alert} key={alert.id} close={() => set({})} />}
    </div>
  )
}
