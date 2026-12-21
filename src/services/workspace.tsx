import { snapshotInterval } from './polling'
import { invoke, isTauri } from '@tauri-apps/api/core'
import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { empty, type Request, type Snapshot } from '@/types'
import { demo, updateDemo } from './demo'
import { useT } from '@/stores/ui'
export const desktop = isTauri()
const read = (request: Request) =>
  invoke<Snapshot>('workspace', { request }).catch((e: unknown) => {
    throw new Error(String(e))
  })
function useSession() {
  const t = useT(),
    client = useQueryClient()
  const [sample, setSample] = useState<Snapshot | null>(null)
  const [toast, notify] = useState(''),
    [busy, setBusy] = useState(false)
  const query = useQuery({
    queryKey: ['workspace'],
    queryFn: () =>
      desktop
        ? read({ op: 'snapshot', id: client.getQueryData<Snapshot>(['workspace'])?.active ?? undefined })
        : Promise.resolve(empty),
    enabled: !sample && !busy,
    staleTime: Infinity,
    retry: false,
    refetchOnWindowFocus: false,
    refetchInterval: (q) => (desktop ? snapshotInterval(q.state.data?.sensor) : false),
    refetchIntervalInBackground: true,
  })
  const data = sample ?? query.data ?? empty
  useEffect(() => {
    if (toast) {
      const timer = setTimeout(() => notify(''), 5500)
      return () => clearTimeout(timer)
    }
  }, [toast])
  const run = useCallback(
    async (request: Request, msg?: string) => {
      if (busy) return false
      setBusy(true)
      try {
        await client.cancelQueries({ queryKey: ['workspace'] })
        if (sample) setSample(updateDemo(sample, request))
        else if (desktop) {
          const next = await read({ id: data.active ?? undefined, ...request })
          client.setQueryData(['workspace'], next)
        } else throw new Error('This action requires the IoTGuard desktop app.')
        if (msg) notify(msg)
        return true
      } catch (e) {
        notify(String(e))
        return false
      } finally {
        setBusy(false)
      }
    },
    [busy, client, data.active, sample],
  )
  async function save(format: 'csv' | 'json' | 'pdf', content: string) {
    if (desktop && !sample) return run({ op: 'export', format, content })
    const blob = new Blob(
      [format === 'pdf' ? Uint8Array.from(atob(content), (c) => c.charCodeAt(0)) : content],
      { type: format === 'csv' ? 'text/csv;charset=utf-8' : 'application/' + format },
    )
    const a = document.createElement('a')
    a.href = URL.createObjectURL(blob)
    a.download = 'IoTGuard-' + (sample ? 'DEMO-' : '') + Date.now() + '.' + format
    a.click()
    setTimeout(() => URL.revokeObjectURL(a.href), 3000)
    return true
  }
  const demoMode = !!sample
  const requiresDesktop = demoMode
    ? t('Exit demo mode to use desktop tools', 'Thoát chế độ demo để dùng công cụ desktop')
    : desktop
      ? ''
      : t('Run pnpm tauri dev to use desktop tools', 'Chạy pnpm tauri dev để sử dụng công cụ desktop')
  return {
    data,
    busy,
    run,
    save,
    toast,
    notify,
    loading: !sample && query.isPending,
    error: !sample && query.error?.message,
    retry: query.refetch,
    demoMode,
    requiresDesktop,
    toggleDemo: () => {
      if (sample && desktop) {
        // Mark the disabled query stale before re-enabling it. The query function
        // reuses the cached desktop session ID and never forwards the demo ID.
        void client.invalidateQueries({ queryKey: ['workspace'], refetchType: 'none' })
      }
      setSample(sample ? null : demo())
    },
    session: data.sessions.find((s) => s.id === data.active),
  }
}
const Workspace = createContext<ReturnType<typeof useSession> | null>(null)
export const useWorkspace = () => useContext(Workspace)!
export function WorkspaceProvider({ children }: { children: ReactNode }) {
  const session = useSession()
  return (
    <Workspace.Provider value={session}>
      {children}
      {session.toast && (
        <button role="status" className="toast" onClick={() => session.notify('')}>
          {session.toast}
        </button>
      )}
    </Workspace.Provider>
  )
}
