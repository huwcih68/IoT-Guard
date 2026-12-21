import {
  FileUp,
  Radio,
  FlaskConical,
  Cctv,
  Lightbulb,
  Router,
  Monitor,
  ShieldCheck,
  FileText,
  ArrowUpRight,
} from 'lucide-react'
import { Link } from 'react-router-dom'
import { useWorkspace } from '@/services/workspace'
import { useT } from '@/stores/ui'
import { Button } from '@/components/ui/button'
import { Heading } from '@/components/ui/shared'
export function ImportButton() {
  const { requiresDesktop, busy, run, data } = useWorkspace(),
    t = useT()
  return (
    <Button
      variant="default"
      title={
        data.sensor.running
          ? t('Stop live monitoring before importing', 'Dừng giám sát trực tiếp trước khi nhập')
          : requiresDesktop
      }
      disabled={data.sensor.running || !!requiresDesktop || busy}
      onClick={() => run({ op: 'import' })}
    >
      <FileUp />
      {t('Import capture', 'Nhập bản ghi')}
    </Button>
  )
}
function NetworkIllustration() {
  return (
    <div className="network-art" aria-hidden>
      <svg viewBox="0 0 420 184" fill="none">
        <g stroke="var(--art-line)" strokeWidth="1.4" strokeDasharray="4 5">
          <path d="M60 46h54q10 0 10 10v26q0 10 10 10h152q10 0 10-10V56q0-10 10-10h54" />
          <path d="M60 140h54q10 0 10-10v-28q0-10 10-10h152q10 0 10 10v28q0 10 10 10h54" />
        </g>
        <g stroke="var(--art-line)">
          <circle cx="210" cy="92" r="69" opacity=".35" />
          <circle cx="210" cy="92" r="58" opacity=".65" />
        </g>
        <g fill="var(--line)">
          {[
            [124, 73],
            [124, 110],
            [296, 73],
            [296, 110],
          ].map(([cx, cy]) => (
            <circle key={cx + '-' + cy} cx={cx} cy={cy} r="2.5" />
          ))}
        </g>
        <circle cx="210" cy="92" r="46" fill="var(--tint)" stroke="var(--art-line)" />
        {[
          [60, 46, Cctv],
          [360, 46, Router],
          [60, 140, Lightbulb],
          [360, 140, Monitor],
        ].map(([x, y, Icon], i) => {
          const Glyph = Icon as typeof Cctv
          return (
            <g key={i} transform={'translate(' + x + ' ' + y + ')'}>
              <rect
                x="-21"
                y="-21"
                width="42"
                height="42"
                rx="11"
                stroke="var(--outline)"
                fill="var(--raised)"
              />
              <Glyph x={-11} y={-11} width={22} height={22} color="var(--muted)" />
            </g>
          )
        })}
        <ShieldCheck x={182} y={64} width={56} height={56} strokeWidth={1.55} color="var(--line)" />
      </svg>
    </div>
  )
}
export function Empty({ title }: { title: string }) {
  const { toggleDemo, demoMode, busy, requiresDesktop, data } = useWorkspace(),
    t = useT()
  return (
    <div className="stack">
      <Heading title={title} />
      <section className="panel onboarding">
        <NetworkIllustration />
        <h2>{t('Start a network analysis', 'Bắt đầu phân tích mạng')}</h2>
        <p>
          {t(
            'Import a capture or connect a sensor to see devices, traffic and security alerts.',
            'Nhập bản ghi hoặc kết nối cảm biến để xem thiết bị, lưu lượng và cảnh báo bảo mật.',
          )}
        </p>
        <div className="flex gap-2 flex-wrap justify-center">
          <ImportButton />
          <Button asChild>
            <Link to="/sensors">
              <Radio />
              {t('Connect sensor', 'Kết nối cảm biến')}
            </Link>
          </Button>
        </div>
        <small>
          {requiresDesktop ||
            t('PCAP, PCAPNG, Zeek JSON and IoTGuard CSV', 'PCAP, PCAPNG, Zeek JSON và IoTGuard CSV')}
        </small>
      </section>
      <div className="starter-links">
        <button disabled={busy || data.sensor.running} onClick={toggleDemo}>
          <FlaskConical />
          <span>
            {demoMode ? t('Exit demo', 'Thoát demo') : t('Explore demo data', 'Khám phá dữ liệu mẫu')}
            <small>
              {t('Investigate a sample session in isolation.', 'Phân tích một phiên mẫu tách biệt.')}
            </small>
          </span>
          <ArrowUpRight />
        </button>
        <Link to="/about">
          <FileText />
          <span>
            {t('Import guide', 'Hướng dẫn nhập')}
            <small>
              {t(
                'Check file formats and capture requirements.',
                'Kiểm tra định dạng tệp và yêu cầu ghi dữ liệu.',
              )}
            </small>
          </span>
          <ArrowUpRight />
        </Link>
      </div>
    </div>
  )
}
