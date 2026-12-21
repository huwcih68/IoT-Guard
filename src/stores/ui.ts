import { create } from 'zustand'
import { persist } from 'zustand/middleware'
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
export const useT = () => {
  const vi = useUI((s) => s.vi)
  return (en: string, vn: string) => (vi ? vn : en)
}
