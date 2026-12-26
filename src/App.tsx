import { lazy, Suspense, useLayoutEffect, type ReactNode } from 'react'
import { Routes, Route, Navigate, useLocation } from 'react-router-dom'
import { MotionConfig, motion } from 'motion/react'
import { useAppearance, useT } from '@/stores/ui'
import { useWorkspace } from '@/services/workspace'
import { Shell } from '@/components/layout/Shell'
import { sections } from '@/components/layout/navigation'
import { Empty } from '@/components/shared/Empty'
import { Button } from '@/components/ui/button'
const Dashboard = lazy(() => import('@/features/dashboard/Dashboard').then((m) => ({ default: m.Dashboard })))
const Devices = lazy(() => import('@/features/devices/Devices').then((m) => ({ default: m.Devices })))
const Traffic = lazy(() => import('@/features/traffic/Traffic').then((m) => ({ default: m.Traffic })))
const DNS = lazy(() => import('@/features/traffic/Traffic').then((m) => ({ default: m.DNS })))
const Behavior = lazy(() => import('@/features/behavior/Behavior').then((m) => ({ default: m.Behavior })))
const NetworkMap = lazy(() => import('@/features/topology/Map').then((m) => ({ default: m.NetworkMap })))
const Alerts = lazy(() => import('@/features/alerts/Alerts').then((m) => ({ default: m.Alerts })))
const Intelligence = lazy(() =>
  import('@/features/intelligence/Security').then((m) => ({ default: m.Intelligence })),
)
const Rules = lazy(() => import('@/features/intelligence/Security').then((m) => ({ default: m.Rules })))
const AI = lazy(() => import('@/features/ai/AI').then((m) => ({ default: m.AI })))
const Captures = lazy(() => import('@/features/captures/Captures').then((m) => ({ default: m.Captures })))
const Reports = lazy(() => import('@/features/reports/Reports').then((m) => ({ default: m.Reports })))
const Sensors = lazy(() => import('@/features/sensors/Sensors').then((m) => ({ default: m.Sensors })))
const Settings = lazy(() => import('@/features/settings/Settings').then((m) => ({ default: m.Settings })))
const About = lazy(() => import('@/features/settings/Settings').then((m) => ({ default: m.About })))
const pages: Record<string, ReactNode> = {
  '/': <Dashboard />,
  '/map': <NetworkMap />,
  '/devices': <Devices />,
  '/traffic': <Traffic />,
  '/flows': <Traffic flows />,
  '/dns': <DNS />,
  '/behavior': <Behavior />,
  '/alerts': <Alerts />,
  '/intelligence': <Intelligence />,
  '/rules': <Rules />,
  '/ai': <AI />,
  '/captures': <Captures />,
  '/reports': <Reports />,
  '/sensors': <Sensors />,
  '/settings': <Settings />,
  '/about': <About />,
}
const standalone = new Set(['/intelligence', '/rules', '/ai', '/captures', '/sensors', '/settings', '/about'])
function Loading() {
  return (
    <div className="skeleton" aria-label="Loading">
      <div />
      <div />
      <div />
    </div>
  )
}
export function App() {
  const prefs = useAppearance(),
    t = useT(),
    { pathname } = useLocation()
  const { loading, error, retry, session, busy, data } = useWorkspace()
  useLayoutEffect(() => {
    const el = document.documentElement
    el.lang = prefs.vi ? 'vi' : 'en'
    Object.assign(el.dataset, {
      theme: prefs.light ? 'light' : 'dark',
      accent: prefs.accent,
      palette: prefs.palette,
      density: prefs.compact ? 'compact' : 'regular',
      motion: prefs.reduce ? 'reduce' : 'normal',
    })
    el.style.setProperty('--radius', prefs.radius + 'px')
    el.style.setProperty('--sidebar', prefs.width + 'px')
    el.style.fontSize = prefs.size + 'px'
  }, [prefs])
  return (
    <MotionConfig reducedMotion={prefs.reduce ? 'always' : 'user'}>
      <Shell>
        {busy && (
          <div className="busy" role="status">
            {t('Working…', 'Đang xử lý…')}
          </div>
        )}
        {!!(data.alerts_omitted || data.windows_omitted) && (
          <p role="status" className="warning">
            {t(
              'Display limit reached. Omitted alerts / windows',
              'Đã giới hạn hiển thị. Cảnh báo / cửa sổ bị ẩn',
            )}{' '}
            {data.alerts_omitted ?? 0} / {data.windows_omitted ?? 0}
          </p>
        )}
        {loading ? (
          <Loading />
        ) : error ? (
          <div className="stack" role="alert">
            <h1>{t('Unable to open workspace', 'Không thể mở dữ liệu')}</h1>
            <p>{error}</p>
            <Button onClick={() => retry()}>{t('Retry', 'Thử lại')}</Button>
          </div>
        ) : (
          <motion.div
            key={pathname + '-' + session?.id}
            initial={prefs.reduce ? false : { opacity: 0.65, y: 3 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.16 }}
          >
            <Suspense fallback={<Loading />}>
              <Routes>
                {sections.flatMap((s) =>
                  s.items.map(([path, en, vi]) => (
                    <Route
                      key={path}
                      path={path}
                      element={
                        standalone.has(path) || session ? (
                          pages[path]
                        ) : (
                          <Empty title={path === '/' ? t('Network overview', 'Tổng quan mạng') : t(en, vi)} />
                        )
                      }
                    />
                  )),
                )}
                <Route path="*" element={<Navigate to="/" replace />} />
              </Routes>
            </Suspense>
          </motion.div>
        )}
      </Shell>
    </MotionConfig>
  )
}
