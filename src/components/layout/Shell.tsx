import { memo, useEffect, useLayoutEffect, useRef, useState, type ReactNode } from 'react'
import { Link, NavLink, useLocation, useNavigate } from 'react-router-dom'
import {
  Bell,
  ChevronRight,
  Database,
  ChevronLeft,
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
import '@/styles/sidebar.css'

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

const Navigation = memo(function Navigation({ unresolved }: { unresolved: number }) {
  const t = useT()
  const { pathname } = useLocation()
  const list = useRef<HTMLElement>(null)
  const indicator = useRef<HTMLDivElement>(null)

  useLayoutEffect(() => {
    const nav = list.current!
    const current = nav.querySelector<HTMLElement>('[aria-current="page"]')
    if (!current) return
    const marker = indicator.current!
    const rows = marker.parentElement!
    const align = () => {
      const y = current.getBoundingClientRect().top - rows.getBoundingClientRect().top
      marker.style.transform = `translateY(${y}px)`
      current.scrollIntoView({ block: 'nearest', inline: 'nearest' })
    }
    align()
    // Font size and viewport height can change the row spacing independently.
    let viewportHeight = nav.clientHeight
    let listHeight = rows.clientHeight
    const observer = new ResizeObserver(() => {
      if (viewportHeight === nav.clientHeight && listHeight === rows.clientHeight) return
      viewportHeight = nav.clientHeight
      listHeight = rows.clientHeight
      align()
    })
    observer.observe(rows)
    observer.observe(nav)
    return () => observer.disconnect()
  }, [pathname])

  return (
    <nav id="sidebar-nav" aria-label={t('Main navigation', 'Điều hướng chính')} ref={list}>
      <div className="nav-list">
        <div className="nav-indicator" ref={indicator} aria-hidden />
        {sections.map((section) => (
          <div className="nav-section" key={section.en} role="group" aria-label={t(section.en, section.vi)}>
            <div className="section-title" aria-hidden>
              <span className="sidebar-label">{t(section.en, section.vi)}</span>
            </div>
            {section.items.map(([path, en, vi, Icon]) => {
              const label = t(en, vi)
              const count = path === '/alerts' ? unresolved : 0
              return (
                <NavLink key={path} to={path} end aria-label={count ? `${label} (${count})` : label}>
                  <Icon aria-hidden />
                  <span className="sidebar-label">{label}</span>
                  {count > 0 && <b>{count}</b>}
                </NavLink>
              )
            })}
          </div>
        ))}
      </div>
    </nav>
  )
})

export function Shell({ children }: { children: ReactNode }) {
  const ui = useUI(),
    t = useT(),
    { pathname } = useLocation()
  const { data, demoMode, toggleDemo, session, busy } = useWorkspace(),
    [search, setSearch] = useState(false)
  const group = sections.find((s) => s.items.some((i) => i[0] === pathname)) ?? sections[0],
    page = group.items.find((i) => i[0] === pathname) ?? group.items[0]
  const unresolved = data.alerts.filter(active).length
  const [narrow, setNarrow] = useState(() => matchMedia('(max-width: 960px)').matches)
  const [drawerOpen, setDrawerOpen] = useState(false)
  const collapsed = narrow ? !drawerOpen : ui.collapsed
  const toggleLabel = collapsed
    ? t('Expand sidebar', 'Mở rộng thanh bên')
    : t('Collapse sidebar', 'Thu gọn thanh bên')
  useEffect(() => {
    const media = matchMedia('(max-width: 960px)')
    const sync = () => {
      setNarrow(media.matches)
      setDrawerOpen(false)
    }
    media.addEventListener('change', sync)
    return () => media.removeEventListener('change', sync)
  }, [])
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
    <div className={'shell ' + (collapsed ? 'collapsed' : '')}>
      <aside
        className="sidebar"
        onClick={(event) => {
          if (drawerOpen && (event.target as Element).closest('a, .workspace-switch')) setDrawerOpen(false)
        }}
        onKeyDown={(event) => {
          if (event.key === 'Escape' && drawerOpen) setDrawerOpen(false)
        }}
        onBlur={(event) => {
          if (drawerOpen && !event.currentTarget.contains(event.relatedTarget)) setDrawerOpen(false)
        }}
      >
        <div className="sidebar-head">
          <Link to="/" className="brand">
            <Mark />
            <strong className="sidebar-label">IoTGuard</strong>
          </Link>
          <button
            type="button"
            className="sidebar-toggle"
            aria-label={t('Toggle sidebar', toggleLabel)}
            title={toggleLabel}
            aria-expanded={!collapsed}
            aria-controls="sidebar-nav"
            onClick={() => (narrow ? setDrawerOpen(!drawerOpen) : ui.change({ collapsed: !collapsed }))}
          >
            <ChevronLeft aria-hidden />
          </button>
        </div>
        <Navigation unresolved={unresolved} />
        <button
          className="workspace-switch"
          aria-pressed={demoMode}
          disabled={busy || data.sensor.running}
          title={demoMode ? t('Exit demo', 'Thoát demo') : t('Open demo', 'Mở demo')}
          onClick={toggleDemo}
        >
          {demoMode ? <FlaskConical aria-hidden /> : <Database aria-hidden />}
          <span className="sidebar-label">
            {demoMode ? t('Exit demo', 'Thoát demo') : t('Explore demo', 'Xem demo')}
            <small>
              {demoMode ? t('Temporary session', 'Phiên tạm thời') : t('Sample session', 'Dữ liệu mẫu riêng')}
            </small>
          </span>
          <ChevronRight aria-hidden />
        </button>
      </aside>
      <div className="workspace">
        <header className="topbar">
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
