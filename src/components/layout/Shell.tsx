import { useEffect, useState, type ReactNode } from 'react'
import { Link, NavLink, useLocation, useNavigate } from 'react-router-dom'
import {
  Bell,
  ChevronRight,
  Database,
  PanelLeft,
  Search,
  Sun,
  Moon,
  Radio,
  ArrowRight,
  ShieldAlert,
  MonitorSmartphone,
  FlaskConical,
} from 'lucide-react'
import { useT, useUI } from '@/stores/ui'
import { useWorkspace } from '@/services/workspace'
import { active } from '@/lib/utils'
import { Button } from '@/components/ui/button'
import { Modal, Badge } from '@/components/ui/shared'
import { sections } from './navigation'
export function Mark() {
  return (
    <svg width="30" height="34" viewBox="0 0 30 34" fill="none" aria-hidden className="mark">
      <path d="M15 1 28 6v9c0 8-5 14-13 18C7 29 2 23 2 15V6L15 1Z" fill="currentColor" />
      <path d="M15 5 24 8v7c0 6-3 10-9 14V5Z" fill="var(--brand-shade)" />
      <path
        d="M8 16h4l2-6 3 11 2-5h4"
        stroke="var(--white)"
        strokeWidth="2.3"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  )
}
function Palette({ close }: { close: () => void }) {
  const [q, set] = useState(''),
    navigate = useNavigate(),
    { data } = useWorkspace(),
    t = useT()
  const pages = sections.flatMap((s) =>
    s.items.map(([path, en, vi, icon]) => ({ path, title: t(en, vi), extra: t(s.en, s.vi), icon })),
  )
  const devices = data.devices.map((d) => ({
    path: '/devices?device=' + encodeURIComponent(d.id),
    title: d.name,
    extra: d.ip,
    icon: MonitorSmartphone,
  }))
  const alerts = data.alerts.map((a) => ({
    path: '/alerts?alert=' + encodeURIComponent(a.id),
    title: a.name,
    extra: a.rule + ' ' + a.ip,
    icon: ShieldAlert,
  }))
  const results = [...pages, ...devices, ...alerts]
    .filter((v) => (v.title + ' ' + v.extra).toLowerCase().includes(q.toLowerCase()))
    .slice(0, 40)
  function go(path: string) {
    navigate(path)
    close()
  }
  return (
    <Modal title={t('Search workspace', 'Tìm kiếm')} close={close}>
      <label className="search-input">
        <Search />
        <input
          autoFocus
          type="search"
          placeholder={t('Pages, devices, alerts or IP addresses…', 'Trang, thiết bị, cảnh báo hoặc IP…')}
          value={q}
          onChange={(e) => set(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter' && results[0]) go(results[0].path)
          }}
        />
      </label>
      <div className="palette">
        {results.map(({ path, title, extra, icon: Icon }) => (
          <button key={path} onClick={() => go(path)}>
            <Icon />
            {title}
            <small>{extra}</small>
            <ArrowRight />
          </button>
        ))}
        {!results.length && t('No results', 'Không có kết quả')}
      </div>
    </Modal>
  )
}
export function Shell({ children }: { children: ReactNode }) {
  const ui = useUI(),
    t = useT(),
    { pathname } = useLocation()
  const { data, demoMode, toggleDemo, session, busy } = useWorkspace(),
    [search, setSearch] = useState(false)
  const group = sections.find((s) => s.items.some((i) => i[0] === pathname)) ?? sections[0],
    page = group.items.find((i) => i[0] === pathname) ?? group.items[0]
  const unresolved = data.alerts.filter(active).length
  useEffect(() => {
    const listener = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault()
        setSearch((s) => !s)
      }
    }
    window.addEventListener('keydown', listener)
    return () => window.removeEventListener('keydown', listener)
  }, [])
  useEffect(() => {
    document.querySelector('main')?.scrollTo(0, 0)
  }, [pathname])
  const status = data.sensor.running
    ? data.sensor.paused
      ? t('Paused', 'Tạm dừng')
      : data.sensor.state === 'Connected'
        ? t('Live', 'Trực tiếp')
        : data.sensor.state
    : data.sensor.remote === 'Connected'
      ? t('Remote', 'Từ xa')
      : t('Offline', 'Ngoại tuyến')
  return (
    <div className={'shell ' + (ui.collapsed ? 'collapsed' : '')}>
      <aside>
        <Link to="/" className="brand">
          <Mark />
          <strong>IoTGuard</strong>
        </Link>
        <nav>
          {sections.map((section) => (
            <div className="nav-section" key={section.en}>
              <div className="section-title">{t(section.en, section.vi)}</div>
              {section.items.map(([path, en, vi, Icon]) => (
                <NavLink key={path} to={path} end title={t(en, vi)}>
                  <Icon />
                  <span>{t(en, vi)}</span>
                  {path === '/alerts' && !!unresolved && <b>{unresolved}</b>}
                </NavLink>
              ))}
            </div>
          ))}
        </nav>
        <button
          className="workspace-switch"
          disabled={busy || data.sensor.running}
          title={demoMode ? t('Exit demo', 'Thoát demo') : t('Open demo', 'Mở demo')}
          onClick={toggleDemo}
        >
          {demoMode ? <FlaskConical /> : <Database />}
          <span>
            {demoMode ? t('Exit demo', 'Thoát demo') : t('Explore demo', 'Xem demo')}
            <small>
              {demoMode ? t('Temporary session', 'Phiên tạm thời') : t('Sample session', 'Dữ liệu mẫu riêng')}
            </small>
          </span>
          <ChevronRight />
        </button>
      </aside>
      <div className="workspace">
        <header className="topbar">
          <Button
            variant="ghost"
            size="icon"
            aria-label={t('Toggle sidebar', 'Thu gọn thanh bên')}
            onClick={() => ui.change({ collapsed: !ui.collapsed })}
          >
            <PanelLeft />
          </Button>
          <div className="crumb">
            <span>{t(group.en, group.vi)}</span>
            <ChevronRight />
            <strong>{t(page[1], page[2])}</strong>
          </div>
          {demoMode ? (
            <Badge tone="medium">DEMO</Badge>
          ) : (
            session && <Badge tone="info">{session.source}</Badge>
          )}
          <span className="grow" />
          <button
            className="search-trigger"
            aria-label={t('Search workspace', 'Tìm kiếm')}
            onClick={() => setSearch(true)}
          >
            <Search />
            <span>
              {t('Search workspace', 'Tìm kiếm')}
              <kbd>Ctrl K</kbd>
            </span>
          </button>
          <Link to="/sensors" className="status" title={data.sensor.state}>
            <Radio className={data.sensor.running ? 'success' : ''} />
            <span>{status}</span>
          </Link>
          <Button asChild variant="ghost" size="icon">
            <Link to="/alerts" aria-label={t('Notifications', 'Thông báo')}>
              <Bell />
              {ui.notifications && unresolved > 0 && <i className="notify-dot" />}
            </Link>
          </Button>
          <Button
            size="icon"
            variant="ghost"
            aria-label={t('Toggle theme', 'Đổi giao diện')}
            onClick={() => ui.change({ light: !ui.light })}
          >
            {ui.light ? <Moon /> : <Sun />}
          </Button>
        </header>
        <main>
          <div className="content">{children}</div>
        </main>
      </div>
      {search && <Palette close={() => setSearch(false)} />}
    </div>
  )
}
