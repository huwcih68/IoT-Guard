import { clsx, type ClassValue } from 'clsx'
import { twMerge } from 'tailwind-merge'
import type { Observation } from '@/types'
export function cn(...values: ClassValue[]) {
  return twMerge(clsx(values))
}
export const count = (n: number) => n.toLocaleString('en-US', { maximumFractionDigits: 2 })
export const pct = (n: number | undefined | null) => (n == null ? '—' : count(n * 100) + '%')
export function bytes(n: number | null | undefined) {
  if (n == null) return '—'
  const i = Math.min(4, Math.floor(Math.log(Math.max(n, 1)) / Math.log(1024)))
  return count(n / 1024 ** i) + ' ' + ['B', 'KB', 'MB', 'GB', 'TB'][i]
}
export const total = (e: Observation) => e.bytes + (e.reply_bytes ?? 0)
export const clock = (ts: number) => new Date(ts).toLocaleTimeString('en-GB', { hour12: false })
export const date = (ts: number) =>
  new Date(ts).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'medium', hour12: false })
export const duration = (ms: number) =>
  [Math.floor(ms / 3600000), Math.floor(ms / 60000) % 60, Math.floor(ms / 1000) % 60]
    .map((v) => String(v).padStart(2, '0'))
    .join(':')
export const level = (risk: number | null) =>
  risk == null ? 'Unknown' : risk < 25 ? 'Normal' : risk < 50 ? 'Suspicious' : risk < 75 ? 'High' : 'Critical'
export const active = (a: { status: string }) => !['Resolved', 'False Positive'].includes(a.status)
export function ranked<T>(rows: T[], key: (row: T) => string | null, value: (row: T) => number = () => 1) {
  const counts = new Map<string, number>()
  for (const row of rows) {
    const label = key(row)
    if (label) counts.set(label, (counts.get(label) ?? 0) + value(row))
  }
  return [...counts].sort((a, b) => b[1] - a[1])
}
export function toCSV(records: object[]) {
  if (!records.length) return ''
  const fields = Array.from(new Set(records.flatMap((o) => Object.keys(o))))
  function cell(value: unknown) {
    const s = Array.isArray(value)
      ? value.join(' | ')
      : typeof value === 'object' && value
        ? JSON.stringify(value)
        : String(value ?? '')
    return '"' + (/^[\s\uFEFF]*[=+@-]|^[\t\r\n]/.test(s) ? "'" : '') + s.replaceAll('"', '""') + '"'
  }
  return (
    '\ufeff' +
    fields.map(cell).join(',') +
    '\r\n' +
    records.map((r) => fields.map((field) => cell(Reflect.get(r, field))).join(',')).join('\r\n')
  )
}
