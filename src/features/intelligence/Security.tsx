import { useState } from 'react'
import { Plus, Trash2, FileUp } from 'lucide-react'
import { useForm } from 'react-hook-form'
import { zodResolver } from '@hookform/resolvers/zod'
import { z } from 'zod'
import { useWorkspace } from '@/services/workspace'
import { useT } from '@/stores/ui'
import { date, pct } from '@/lib/utils'
import { Button } from '@/components/ui/button'
import { Heading, Badge, Facts, Modal, Blank } from '@/components/ui/shared'
import { Grid } from '@/components/tables/Grid'
import type { Indicator, Rule } from '@/types'
const schema = z.object({
  value: z.union([
    z.ipv4(),
    z.ipv6(),
    z.hostname().refine((v) => v.includes('.')),
    z.string().regex(/^(?:[a-f\d]{32}|[a-f\d]{40}|[a-f\d]{64})$/i),
  ]),
  source: z.string().trim().min(1).max(100),
  confidence: z.number().min(0).max(1),
  expires: z.string().refine((v) => !v || Date.parse(v) > Date.now()),
})
export function Intelligence() {
  const { data, run, busy, requiresDesktop } = useWorkspace(),
    t = useT()
  const [add, set] = useState(false),
    [remove, select] = useState<Indicator | null>(null)
  const {
    register,
    handleSubmit,
    reset,
    formState: { errors },
  } = useForm({
    resolver: zodResolver(schema),
    defaultValues: { value: '', source: '', expires: '', confidence: 0.8 },
  })
  return (
    <div className="stack">
      <Heading title={t('Threat intelligence', 'Chỉ báo đe dọa')}>
        <Button
          disabled={busy || !!requiresDesktop}
          title={requiresDesktop}
          onClick={() => run({ op: 'import_indicators' }, t('Indicators imported', 'Đã nhập chỉ báo'))}
        >
          <FileUp />
          {t('Import IOC CSV', 'Nhập CSV chỉ báo')}
        </Button>
        <Button
          disabled={!!requiresDesktop}
          title={requiresDesktop}
          variant="default"
          onClick={() => set(true)}
        >
          <Plus />
          {t('Add indicator', 'Thêm chỉ báo')}
        </Button>
      </Heading>
      <p>
        {requiresDesktop ||
          t(
            'Indicators are matched locally. Reanalyze a capture to apply changes.',
            'Đối chiếu chỉ báo trên máy. Phân tích lại phiên để áp dụng thay đổi.',
          )}
      </p>
      <small>
        CSV · <code>value,source,confidence,expires</code> ·{' '}
        {t(
          'Confidence ranges from 0 to 1. Use Unix milliseconds for expiry or leave it blank.',
          'Độ tin cậy từ 0 đến 1. Thời điểm hết hạn tính theo mili giây Unix hoặc để trống.',
        )}
      </small>
      <Grid
        data={data.indicators}
        open={select}
        cols={[
          [t('Indicator', 'Chỉ báo'), (i) => i.value],
          ['Source', (i) => i.source],
          ['Confidence', (i) => i.confidence, (i) => pct(i.confidence)],
          ['Expires', (i) => i.expires, (i) => (i.expires ? date(i.expires) : '—')],
          ['Updated', (i) => i.updated, (i) => (i.updated ? date(i.updated) : '—')],
        ]}
      />
      {add && (
        <Modal title={t('Add indicator', 'Thêm chỉ báo')} close={() => set(false)}>
          <form
            className="stack"
            onSubmit={handleSubmit(async (i) => {
              if (
                await run({
                  op: 'indicator',
                  indicator: { ...i, expires: i.expires ? Date.parse(i.expires) : null },
                })
              ) {
                reset()
                set(false)
              }
            })}
          >
            <label>
              IP, domain, MD5, SHA-1, SHA-256
              <input {...register('value')} />
            </label>
            <label>
              Source
              <input {...register('source')} />
            </label>
            <label>
              Confidence (0–1)
              <input
                type="number"
                min={0}
                max={1}
                step={0.01}
                {...register('confidence', { valueAsNumber: true })}
              />
            </label>
            <label>
              Expires
              <input type="datetime-local" {...register('expires')} />
            </label>
            {Object.keys(errors).map((k) => (
              <p key={k} role="alert">
                {k} / {t('Invalid value', 'Giá trị không hợp lệ')}
              </p>
            ))}
            <Button disabled={busy} variant="default">
              {t('Save indicator', 'Lưu chỉ báo')}
            </Button>
          </form>
        </Modal>
      )}
      {remove && (
        <Modal title={remove.value} close={() => select(null)}>
          <p>{t('Remove this local indicator?', 'Xóa chỉ báo cục bộ này?')}</p>
          <Button
            variant="destructive"
            disabled={busy}
            onClick={async () => {
              if (await run({ op: 'remove_indicator', value: remove.value })) select(null)
            }}
          >
            <Trash2 />
            {t('Remove', 'Xóa')}
          </Button>
        </Modal>
      )}
    </div>
  )
}
export function Rules() {
  const { data, run, busy, requiresDesktop } = useWorkspace(),
    t = useT(),
    [r, set] = useState<Rule | null>(null)
  const [threshold, change] = useState<number | ''>(''),
    [enabled, toggle] = useState(true)
  const fraction = r != null && ['IOT-010', 'IOT-017'].includes(r.id)
  const max = fraction ? 1 : 1e12
  const invalid = threshold === '' || !Number.isFinite(threshold) || threshold <= 0 || threshold > max
  const settings = data.settings,
    disabled = new Set(settings.disabled ?? [])
  return (
    <div className="stack">
      <Heading title={t('Detection rules', 'Luật phát hiện')}>
        <Badge>{data.rules.length}</Badge>
      </Heading>
      <p>
        {requiresDesktop ||
          t(
            'Changes apply to new analyses. Reanalyze existing captures to refresh their alerts.',
            'Các thay đổi áp dụng cho lần phân tích mới. Phân tích lại phiên cũ để cập nhật cảnh báo.',
          )}
      </p>
      {data.rules.length ? (
        <Grid
          data={data.rules}
          open={(rule) => {
            set(rule)
            change(settings.thresholds?.[rule.id] ?? rule.threshold)
            toggle(!disabled.has(rule.id))
          }}
          cols={[
            [t('Rule', 'Luật'), (r) => r.id],
            ['Name', (r) => r.name],
            ['Severity', (r) => r.severity, (r) => <Badge tone={r.severity}>{r.severity}</Badge>],
            ['Enabled', (r) => (disabled.has(r.id) ? 'Off' : 'On')],
            ['Threshold', (r) => settings.thresholds?.[r.id] ?? r.threshold],
            ['Cooldown (s)', (r) => r.cooldown],
            ['Confidence', (r) => r.confidence, (r) => pct(r.confidence)],
          ]}
        />
      ) : (
        <Blank>{requiresDesktop}</Blank>
      )}
      {r && (
        <Modal drawer title={r.id + '  ' + r.name} close={() => set(null)}>
          <p>{r.description}</p>
          <Facts
            data={{
              Severity: r.severity,
              Confidence: pct(r.confidence),
              'Required fields': r.required.join(', '),
              'Cooldown (s)': r.cooldown,
              Action: r.action,
            }}
          />
          <label className="check">
            <input type="checkbox" checked={enabled} onChange={(e) => toggle(e.target.checked)} />
            {t('Enabled', 'Kích hoạt')}
          </label>
          <label>
            {t('Threshold', 'Ngưỡng')}
            <input
              type="number"
              min={0}
              max={max}
              step="any"
              value={threshold}
              onChange={(e) => change(e.target.value ? e.target.valueAsNumber : '')}
            />
          </label>
          <p role={invalid ? 'alert' : undefined}>
            {fraction
              ? t('Enter a ratio greater than zero and at most 1.', 'Nhập tỷ lệ lớn hơn 0 và tối đa 1.')
              : t('Use a positive threshold up to 10¹².', 'Nhập ngưỡng dương tối đa 10¹².')}
          </p>
          <Button
            variant="default"
            disabled={busy || invalid}
            onClick={async () => {
              if (invalid) return
              if (enabled) disabled.delete(r.id)
              else disabled.add(r.id)
              if (
                await run({
                  op: 'settings',
                  settings: {
                    ...settings,
                    disabled: [...disabled],
                    thresholds: { ...settings.thresholds, [r.id]: Number(threshold) },
                  },
                })
              )
                set(null)
            }}
          >
            {t('Save rule', 'Lưu quy tắc')}
          </Button>
        </Modal>
      )}
    </div>
  )
}
