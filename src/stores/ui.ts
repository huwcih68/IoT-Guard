import { create } from 'zustand'
import { persist } from 'zustand/middleware'
import { useShallow } from 'zustand/react/shallow'

export const defaults = {
  light: false,
  vi: false,
  compact: false,
  collapsed: false,
  reduce: false,
  accent: 'blue',
  palette: 'ocean',
  radius: 10,
  width: 224,
  size: 14,
  notifications: true,
}
type Preferences = typeof defaults
export const useUI = create<Preferences & { change: (p: Partial<Preferences>) => void }>()(
  persist((set) => ({ ...defaults, change: (p) => set(p) }), { name: 'iotguard-ui-v1' }),
)

// Folding the sidebar should not rebuild the page or reset ECharts options.
export const useAppearance = () =>
  useUI(
    useShallow(({ light, vi, compact, reduce, accent, palette, radius, width, size }) => ({
      light,
      vi,
      compact,
      reduce,
      accent,
      palette,
      radius,
      width,
      size,
    })),
  )

export const useT = () => {
  const vi = useUI((s) => s.vi)
  return (en: string, vn: string) => (vi ? vn : en)
}
