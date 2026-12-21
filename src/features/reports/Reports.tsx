import { useState } from 'react'
import { FileDown } from 'lucide-react'
import { useT } from '@/stores/ui'
import { useWorkspace } from '@/services/workspace'
import { Button } from '@/components/ui/button'
import { Heading, Panel, Tabs } from '@/components/ui/shared'
import { bytes, date, ranked, toCSV } from '@/lib/utils'
import { Ranking } from '@/components/shared/Ranking'
export function Reports() {
  const { session, data, save, busy, notify, demoMode } = useWorkspace(),
    t = useT()
  const [type, set] = useState(0),
    [format, select] = useState('PDF'),
    [working, wait] = useState(false)
  const types = [
    t('Network overview', 'Tổng quan mạng'),
    t('Device security', 'Bảo mật thiết bị'),
    t('Incident investigation', 'Điều tra sự cố'),
    t('AI evaluation', 'Đánh giá AI'),
    t('Traffic analysis', 'Phân tích lưu lượng'),
    t('Executive summary', 'Tóm tắt điều hành'),
  ]
  const title = (demoMode ? 'DEMO • ' : '') + types[type],
    summary = {
      session: session?.name,
      source: session?.source,
      start: session ? date(session.start) : null,
      end: session ? date(session.end) : null,
      devices: data.devices.length,
      traffic: bytes(session?.bytes),
      alerts: data.alerts.length,
    }
  const rows: object[] = [
    [summary, ...data.alerts],
    data.devices,
    data.alerts,
    data.models,
    data.events,
    [summary, ...data.alerts.filter((a) => a.risk == null || a.risk >= 50)],
  ][type]
  const bars =
    type === 3 ? ranked(data.models, (m) => m.dataset) : ranked(data.events, (e) => e.proto.toUpperCase())
  const lines = [
    session?.name + ' / ' + session?.source,
    date(session!.start) + ' – ' + date(session!.end),
    summary.devices +
      t(' devices, ', ' thiết bị, ') +
      summary.traffic +
      ', ' +
      summary.alerts +
      t(' alerts', ' cảnh báo'),
    t(
      'This analysis uses passive metadata and local rules. Only observed traffic is covered.',
      'Phương pháp phân tích siêu dữ liệu thụ động và luật cục bộ. Chỉ xét lưu lượng quan sát được.',
    ),
    t(
      'Confirm ownership and verify evidence before taking action. Missing fields remain unknown.',
      'Xác nhận chủ sở hữu và kiểm tra bằng chứng trước khi xử lý. Trường thiếu chưa xác định.',
    ),
    type === 3
      ? t('Models by dataset', 'Mô hình theo bộ dữ liệu')
      : t('Events by protocol', 'Sự kiện theo giao thức'),
  ]
  async function exportFile() {
    wait(true)
    try {
      if (format === 'CSV') await save('csv', toCSV(rows))
      else if (format === 'JSON')
        await save(
          'json',
          JSON.stringify({ title, scope: summary, notes: lines, distribution: bars, rows }, null, 2),
        )
      else {
        const { renderPDF } = await import('./pdf')
        await save('pdf', await renderPDF(title, lines, rows, bars))
      }
    } catch (e) {
      notify(String(e))
    } finally {
      wait(false)
    }
  }
  return (
    <div className="stack">
      <Heading title={t('Reports', 'Báo cáo')} />
      <div className="duo">
        <Panel title={t('Report preview', 'Xem trước báo cáo')}>
          <div className="pad stack">
            <h2>{title}</h2>
            {lines.map((line, i) => (
              <p key={i}>{line}</p>
            ))}
          </div>
          <Ranking rows={bars} />
        </Panel>
        <Panel title={t('Export report', 'Xuất báo cáo')}>
          <div className="pad stack">
            <label>
              {t('Report type', 'Loại báo cáo')}
              <select value={type} onChange={(e) => set(+e.target.value)}>
                {types.map((v, i) => (
                  <option key={i} value={i}>
                    {v}
                  </option>
                ))}
              </select>
            </label>
            <Tabs items={['PDF', 'CSV', 'JSON']} selected={format} set={select} />
            <p>
              {rows.length} {t('records', 'bản ghi')}
            </p>
            {format === 'PDF' && rows.length > 500 && (
              <p>
                {t('Use CSV or JSON for more than 500 records.', 'Dùng CSV hoặc JSON cho hơn 500 bản ghi.')}
              </p>
            )}
            <Button
              variant="default"
              disabled={busy || working || !rows.length || (format === 'PDF' && rows.length > 500)}
              onClick={exportFile}
            >
              <FileDown />
              {working ? t('Preparing…', 'Đang tạo…') : t('Export ', 'Xuất ') + format}
            </Button>
          </div>
        </Panel>
      </div>
    </div>
  )
}
