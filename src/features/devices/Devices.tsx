import { useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { MonitorSmartphone, BadgeCheck, Tags } from 'lucide-react'
import { useForm } from 'react-hook-form'
import { zodResolver } from '@hookform/resolvers/zod'
import { z } from 'zod'
import { useWorkspace } from '@/services/workspace'
import { useT } from '@/stores/ui'
import { Button } from '@/components/ui/button'
import { Badge, Facts, Heading, Modal, Panel, Risk, Tabs, Blank } from '@/components/ui/shared'
import { Grid } from '@/components/tables/Grid'
import { bytes, date, pct, level } from '@/lib/utils'
import { Flows } from '@/features/flows/Flows'
import { DNS, EventTable } from '@/features/traffic/Traffic'
import { Behavior } from '@/features/behavior/Behavior'
import { Chart } from '@/components/charts/Chart'
import type { Device } from '@/types'
const schema = z.object({
  name: z.string().trim().min(1).max(80),
  trusted: z.boolean(),
  tags: z.string().max(240),
})
function DeviceEditor({ device: d }: { device: Device }) {
  const { run, busy } = useWorkspace(),
    t = useT()
  const {
    register,
    handleSubmit,
    formState: { errors },
  } = useForm({
    resolver: zodResolver(schema),
    defaultValues: { name: d.name, trusted: d.trusted, tags: d.tags.join(', ') },
  })
  return (
    <form
      className="stack"
      onSubmit={handleSubmit(async (values) => {
        await run(
          {
            op: 'device',
            device: d.id,
            name: values.name,
            trusted: values.trusted,
            tags: [
              ...new Set(
                values.tags
                  .split(',')
                  .map((s) => s.trim())
                  .filter(Boolean),
              ),
            ],
          },
          t('Device saved', 'Đã lưu thiết bị'),
        )
      })}
    >
      <label>
        {t('Device name', 'Tên thiết bị')}
        <input {...register('name')} />
      </label>
      <label>
        {t('Tags separated by commas', 'Nhãn cách nhau bằng dấu phẩy')}
        <input {...register('tags')} />
      </label>
      {(errors.name || errors.tags) && (
        <p role="alert">
          {t(
            'Use a name of 1–80 characters and at most 240 characters of tags.',
            'Tên cần 1–80 ký tự, nhãn tối đa 240 ký tự.',
          )}
        </p>
      )}
      <label className="check">
        <input type="checkbox" {...register('trusted')} />
        {t('Trusted device', 'Thiết bị tin cậy')}
      </label>
      <Button variant="default" disabled={busy}>
        {t('Save device', 'Lưu thiết bị')}
      </Button>
    </form>
  )
}
function DeviceDetails({ device: d, close }: { device: Device; close: () => void }) {
  const { data } = useWorkspace(),
    [tab, setTab] = useState('Overview'),
    t = useT()
  const ips = new Set([...d.ips, d.ip]),
    events = data.events.filter((e) => ips.has(e.src) || ips.has(e.dst))
  const alerts = data.alerts.filter((a) => a.device === d.id),
    risk = d.risk_detail
  const bins = Array<number>(24).fill(0)
  events.forEach((e) => bins[new Date(e.ts).getHours()]++)
  return (
    <Modal title={d.name} drawer close={close}>
      <div className="flex items-center gap-3">
        <code>{d.ip}</code>
        <Risk value={d.risk} />
        {d.trusted && <Badge tone="normal">{t('Trusted', 'Tin cậy')}</Badge>}
      </div>
      <Tabs
        items={[
          'Overview',
          'Traffic',
          'Connections',
          'DNS',
          'Behavior',
          'AI Analysis',
          'Alerts',
          'Evidence',
          'Timeline',
        ]}
        selected={tab}
        set={setTab}
      />
      {tab === 'Overview' && (
        <>
          <DeviceEditor device={d} />
          <Facts
            data={{
              MAC: d.mac,
              Hostname: d.hostname,
              'IP history': d.ips.join(', '),
              'First seen': date(d.first),
              'Last seen': date(d.last),
              'Identity confidence': pct(d.identity_confidence),
              Sent: bytes(d.sent),
              Received: bytes(d.received),
              'Data completeness': pct(d.completeness),
            }}
          />
          {d.randomized && <Badge tone="medium">Locally administered MAC, possible randomization</Badge>}
          <Panel title={t('Activity by hour', 'Hoạt động theo giờ')}>
            <Chart
              label="Hourly events"
              height={180}
              options={() => ({
                grid: { left: 46, top: 10, right: 20, bottom: 28 },
                xAxis: { type: 'category', data: bins.map((_, i) => i + 'h') },
                yAxis: { type: 'value', splitLine: { show: false } },
                series: [{ type: 'bar', data: bins }],
              })}
            />
          </Panel>
        </>
      )}
      {tab === 'Traffic' && <EventTable events={events} />}
      {tab === 'Connections' && <Flows events={events} />}
      {tab === 'DNS' && <DNS events={events} />}
      {tab === 'Behavior' && <Behavior device={d} />}
      {tab === 'AI Analysis' && (
        <>
          <Facts
            data={{
              'Rule score': risk?.rule,
              'Anomaly score': risk?.anomaly,
              'Threat intelligence': risk?.intelligence,
              'Contributions (rule / anomaly / IOC)': risk?.contributions
                ?.map((v) => v?.toFixed(2) ?? '—')
                .join(' / '),
              'Data completeness': pct(d.completeness),
              'Device risk': d.risk,
            }}
          />
          <p>
            {t(
              'A dash means the signal was unavailable. Anomaly scores do not measure attack probability.',
              'Dấu gạch biểu thị thiếu tín hiệu. Điểm bất thường không phải xác suất bị tấn công.',
            )}
          </p>
        </>
      )}
      {(tab === 'Alerts' || tab === 'Evidence') &&
        (alerts.length ? (
          alerts.map((a) => (
            <Link className="entry" key={a.id} to={'/alerts?alert=' + encodeURIComponent(a.id)}>
              <strong>
                {a.rule} {a.name}
              </strong>
              <p>{tab === 'Evidence' ? a.evidence : a.status}</p>
            </Link>
          ))
        ) : (
          <Blank />
        ))}
      {tab === 'Timeline' && (
        <Grid
          data={events}
          cols={[
            [t('Time', 'Thời gian'), (e) => e.ts, (e) => date(e.ts)],
            ['Type', (e) => e.kind],
            ['Source', (e) => e.src],
            ['Destination', (e) => e.dst],
            ['Domain', (e) => e.domain],
          ]}
        />
      )}
    </Modal>
  )
}
export function Devices() {
  const { data, session } = useWorkspace(),
    t = useT(),
    [params, set] = useSearchParams(),
    [filter, change] = useState(''),
    [tag, setTag] = useState('')
  const selected = data.devices.find((d) => d.id === params.get('device'))
  const labels = [...new Set(data.devices.flatMap((d) => d.tags))]
  const rows = data.devices.filter(
    (d) =>
      (!filter || filter === (d.trusted ? 'Trusted' : 'Untrusted') || filter === level(d.risk)) &&
      (!tag || d.tags.includes(tag)),
  )
  const live =
    (session?.source === 'Live' && data.sensor.running && !data.sensor.paused) ||
    (session?.source === 'Remote' && data.sensor.remote === 'Connected')
  return (
    <div className="stack">
      <Heading title={t('Device inventory', 'Danh sách thiết bị')}>
        <Badge>{data.devices.length}</Badge>
      </Heading>
      <Grid
        data={rows}
        rowId={(d) => d.id}
        open={(d) => set({ device: d.id })}
        batch={() => null}
        tools={
          <>
            <select aria-label="Filter devices" value={filter} onChange={(e) => change(e.target.value)}>
              <option value="">{t('All devices', 'Mọi thiết bị')}</option>
              {['Trusted', 'Untrusted', 'Unknown', 'Normal', 'Suspicious', 'High', 'Critical'].map((s) => (
                <option key={s}>{s}</option>
              ))}
            </select>
            {!!labels.length && (
              <label className="period">
                <Tags />
                <select aria-label="Tag" value={tag} onChange={(e) => setTag(e.target.value)}>
                  <option value="">{t('All tags', 'Mọi nhãn')}</option>
                  {labels.map((l) => (
                    <option key={l}>{l}</option>
                  ))}
                </select>
              </label>
            )}
          </>
        }
        cols={[
          [
            t('Device', 'Thiết bị'),
            (d) => d.name,
            (d) => (
              <div className="device-name">
                <MonitorSmartphone />
                {d.name}
                {d.trusted && <BadgeCheck className="success" />}
              </div>
            ),
          ],
          ['IP', (d) => d.ip, (d) => <code>{d.ip}</code>],
          [t('Risk', 'Rủi ro'), (d) => d.risk, (d) => <Risk value={d.risk} />],
          [
            t('Status', 'Trạng thái'),
            (d) => (live ? (Date.now() - d.last < 60000 ? 'Online' : 'Offline') : 'Observed'),
          ],
          ['Upload', (d) => d.sent, (d) => bytes(d.sent)],
          ['Download', (d) => d.received, (d) => bytes(d.received)],
          ['MAC', (d) => d.mac],
          ['Hostname', (d) => d.hostname],
          ['Tags', (d) => d.tags.join(', ')],
          ['First seen', (d) => d.first, (d) => date(d.first)],
          ['Last seen', (d) => d.last, (d) => date(d.last)],
        ]}
      />
      {selected && <DeviceDetails key={selected.id} device={selected} close={() => set({})} />}
    </div>
  )
}
