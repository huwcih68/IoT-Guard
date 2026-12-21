import { useState } from 'react'
import { Link } from 'react-router-dom'
import { ArrowUpRight, RotateCcw } from 'lucide-react'
import { useUI, defaults, useT } from '@/stores/ui'
import { useWorkspace } from '@/services/workspace'
import { Button } from '@/components/ui/button'
import { Heading, Panel, Modal, Facts } from '@/components/ui/shared'
import { Mark } from '@/components/layout/Shell'
export function Settings() {
  const ui = useUI(),
    t = useT(),
    { data, run, busy, requiresDesktop } = useWorkspace()
  const [reset, set] = useState(false),
    [weights, change] = useState(data.settings.weights ?? [0.45, 0.35, 0.2])
  const boolean = (key: 'light' | 'reduce' | 'compact' | 'notifications' | 'vi', label: string) => (
    <label className="check">
      <input type="checkbox" checked={ui[key]} onChange={(e) => ui.change({ [key]: e.target.checked })} />
      {label}
    </label>
  )
  const slider = (key: 'radius' | 'width' | 'size', label: string, min: number, max: number) => (
    <label>
      {label} ({ui[key]} px)
      <input
        type="range"
        min={min}
        max={max}
        value={ui[key]}
        onChange={(e) => ui.change({ [key]: +e.target.value })}
      />
    </label>
  )
  return (
    <div className="stack">
      <Heading title={t('Settings', 'Cài đặt')}>
        <Button onClick={() => set(true)}>
          <RotateCcw />
          {t('Reset appearance', 'Đặt lại giao diện')}
        </Button>
      </Heading>
      <div className="equal">
        <Panel title={t('Appearance & language', 'Giao diện & ngôn ngữ')}>
          <div className="pad stack">
            {boolean('vi', 'Tiếng Việt')}
            {boolean('light', t('Light theme', 'Giao diện sáng'))}
            {boolean('compact', t('Compact tables', 'Bảng thu gọn'))}
            {boolean('reduce', t('Reduce motion', 'Giảm chuyển động'))}
            {boolean('notifications', t('Alert notification dot', 'Chấm thông báo cảnh báo'))}
            <label>
              {t('Accent', 'Màu nhấn')}
              <select value={ui.accent} onChange={(e) => ui.change({ accent: e.target.value })}>
                {['blue', 'indigo', 'teal'].map((v) => (
                  <option key={v}>{v}</option>
                ))}
              </select>
            </label>
            <label>
              {t('Chart palette', 'Bảng màu biểu đồ')}
              <select value={ui.palette} onChange={(e) => ui.change({ palette: e.target.value })}>
                {['ocean', 'violet', 'warm'].map((v) => (
                  <option key={v}>{v}</option>
                ))}
              </select>
            </label>
            {slider('radius', t('Corner radius', 'Bo góc'), 2, 16)}
            {slider('width', t('Sidebar width', 'Độ rộng thanh bên'), 206, 300)}
            {slider('size', t('Text size', 'Cỡ chữ'), 13, 17)}
          </div>
        </Panel>
        <div className="stack">
          <Panel title={t('Risk scoring', 'Chấm điểm rủi ro')}>
            <div className="pad stack">
              <p>
                {t(
                  'Available signals are normalized to their combined weight. Reanalyze a session to update its scores.',
                  'Trọng số được chuẩn hóa theo các nguồn có sẵn. Phân tích lại phiên để cập nhật điểm.',
                )}
              </p>
              {weights.map((v, i) => (
                <label key={i}>
                  {['Rule', 'Anomaly', 'Threat intelligence'][i]} ({v})
                  <input
                    type="range"
                    min="0"
                    max="1"
                    step="0.01"
                    disabled={!!requiresDesktop}
                    value={v}
                    onChange={(e) => change(weights.map((w, j) => (i === j ? +e.target.value : w)))}
                  />
                </label>
              ))}
              <Button
                variant="default"
                disabled={!!requiresDesktop || busy || !weights.some(Boolean)}
                title={requiresDesktop}
                onClick={() =>
                  run(
                    { op: 'settings', settings: { ...data.settings, weights } },
                    t('Weights saved', 'Đã lưu trọng số'),
                  )
                }
              >
                {t('Save weights', 'Lưu trọng số')}
              </Button>
              {requiresDesktop && <p>{requiresDesktop}</p>}
            </div>
          </Panel>
          <Panel title={t('Workspace', 'Không gian làm việc')}>
            <div className="pad stack">
              {[
                ['/sensors', t('Interfaces & sensors', 'Giao diện mạng & cảm biến')],
                ['/captures', t('Storage & deletion', 'Lưu trữ & xóa')],
                ['/rules', t('Detection rules', 'Luật phát hiện')],
                ['/ai', t('AI models', 'Mô hình AI')],
                ['/about', t('About & privacy', 'Giới thiệu & quyền riêng tư')],
              ].map(([path, label]) => (
                <Link className="row-link" key={path} to={path}>
                  {label}
                  <ArrowUpRight size={14} />
                </Link>
              ))}
            </div>
          </Panel>
        </div>
      </div>
      {reset && (
        <Modal
          title={t('Reset interface preferences?', 'Đặt lại tùy chọn giao diện?')}
          close={() => set(false)}
        >
          <Button
            variant="default"
            onClick={() => {
              ui.change(defaults)
              set(false)
            }}
          >
            {t('Reset', 'Đặt lại')}
          </Button>
        </Modal>
      )}
    </div>
  )
}
export function About() {
  const t = useT()
  return (
    <div className="stack">
      <Heading title="IoTGuard" />
      <Panel
        title={
          <>
            <Mark />
            {t('Local network analysis', 'Phân tích mạng cục bộ')}
          </>
        }
      >
        <Facts
          data={{
            Version: '0.1.0 · Development',
            Runtime: 'Tauri v2 / Rust / SQLite',
            Interface: 'React / TypeScript / ECharts',
          }}
        />
        <div className="pad stack">
          <p>
            {t(
              'Use only on networks you have permission to monitor. Imported files stay on this computer. Demo data is temporary and isolated from saved sessions.',
              'Chỉ sử dụng trên mạng được phép giám sát. Tệp nhập được giữ trên máy. Dữ liệu mẫu tách biệt với các phiên đã lưu.',
            )}
          </p>
          <h3>{t('Import guide', 'Hướng dẫn nhập')}</h3>
          <p>
            {t(
              'Run the desktop app and choose Import capture. Select PCAP, PCAPNG, Zeek JSON logs or a CSV with the exact header below. Use Unix milliseconds for ts.',
              'Chạy ứng dụng desktop và chọn Nhập bản ghi. Chọn PCAP, PCAPNG, log Zeek JSON hoặc CSV theo tiêu đề dưới đây. Trường ts tính theo mili giây Unix.',
            )}
          </p>
          <code>ts,src,dst,sport,dport,proto,bytes,mac,dst_mac,domain,qtype,rcode</code>
          <p>
            {t(
              'Up to 32 files, 128 MiB combined and 25,000 IP events. Exports are for analysis and do not use the import schema.',
              'Tối đa 32 tệp, tổng 128 MiB và 25.000 sự kiện IP. Tệp xuất dành cho phân tích, không dùng lược đồ nhập.',
            )}
          </p>
          <h3>{t('Keyboard', 'Bàn phím')}</h3>
          <p>
            Ctrl K / {t('Search workspace', 'Tìm kiếm')} / Esc / {t('Close dialog', 'Đóng hộp thoại')}
          </p>
        </div>
      </Panel>
    </div>
  )
}
