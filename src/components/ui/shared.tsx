import type { ReactNode } from 'react'
import * as Dialog from '@radix-ui/react-dialog'
import { X, Inbox } from 'lucide-react'
import { Button } from './button'
import { level } from '@/lib/utils'
import { useLabel } from '@/i18n/labels'
import { useT } from '@/stores/ui'
export function Panel({
  title,
  aside,
  children,
  className = '',
}: {
  title: ReactNode
  aside?: ReactNode
  children: ReactNode
  className?: string
}) {
  return (
    <section className={'panel ' + className}>
      <header className="panel-heading">
        <h2>{title}</h2>
        {aside}
      </header>
      {children}
    </section>
  )
}
export function Heading({ title, children }: { title: ReactNode; children?: ReactNode }) {
  return (
    <header className="heading">
      <h1>{title}</h1>
      <div className="flex flex-wrap gap-2 items-center">{children}</div>
    </header>
  )
}
export function Badge({ children, tone = '' }: { children: ReactNode; tone?: string }) {
  return (
    <span className="badge" data-tone={tone.toLowerCase()}>
      {children}
    </span>
  )
}
export function Risk({ value }: { value: number | null }) {
  return (
    <Badge tone={level(value)}>
      {value ?? '—'} {level(value)}
    </Badge>
  )
}
export function Blank({ children }: { children?: ReactNode }) {
  const t = useT()
  return (
    <div className="blank">
      <Inbox size={24} strokeWidth={1.5} />
      {children ?? t('No matching observations', 'Không có quan sát phù hợp')}
    </div>
  )
}
export function Facts({ data }: { data: Record<string, ReactNode> }) {
  const label = useLabel()
  return (
    <dl className="facts">
      {Object.entries(data).map(([k, v]) => (
        <div key={k}>
          <dt>{label(k)}</dt>
          <dd>{v ?? '—'}</dd>
        </div>
      ))}
    </dl>
  )
}
export function Modal({
  title,
  children,
  close,
  drawer = false,
}: {
  title: string
  children: ReactNode
  close: () => void
  drawer?: boolean
}) {
  const t = useT()
  return (
    <Dialog.Root
      open
      onOpenChange={(open) => {
        if (!open) close()
      }}
    >
      <Dialog.Portal>
        <Dialog.Overlay className="veil" />
        <Dialog.Content className={'modal ' + (drawer ? 'drawer' : '')} aria-describedby={undefined}>
          <header className="panel-heading sticky top-0">
            <Dialog.Title>{title}</Dialog.Title>
            <Dialog.Close asChild>
              <Button variant="ghost" size="icon" aria-label={t('Close', 'Đóng')}>
                <X />
              </Button>
            </Dialog.Close>
          </header>
          <div className="modal-body stack">{children}</div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  )
}
export function Tabs({
  items,
  selected,
  set,
}: {
  items: string[]
  selected: string
  set: (s: string) => void
}) {
  const label = useLabel()
  return (
    <div className="tabs">
      {items.map((v) => (
        <button key={v} aria-pressed={selected === v} onClick={() => set(v)}>
          {label(v)}
        </button>
      ))}
    </div>
  )
}
