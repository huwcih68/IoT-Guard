import type { Observation, Device } from '@/types'
import { clock, count, total } from './utils'
export function bandwidth(events: Observation[], devices: Device[], start: number, end: number, bins = 70) {
  const local = new Set(devices.flatMap((d) => [d.ip, ...d.ips]))
  const n = Math.max(1, Math.min(bins, Math.ceil((end - start) / 1000))),
    step = Math.max(1000, (end - start) / n)
  const up = Array<number>(n).fill(0),
    down = [...up],
    packets = [...up],
    entries = [...up]
  const labels = up.map((_, i) => clock(start + i * step))
  for (const e of events) {
    const k = Math.max(0, Math.min(n - 1, Math.floor((e.ts - start) / step)))
    if (local.has(e.src)) {
      up[k] += e.bytes
      down[k] += e.reply_bytes ?? 0
    } else if (local.has(e.dst)) {
      down[k] += e.bytes
      up[k] += e.reply_bytes ?? 0
    }
    packets[k] += (e.packets ?? 0) + (e.reply_packets ?? 0)
    entries[k]++
  }
  const rate = (v: number) => (v * 8) / step / 1000
  return {
    labels,
    up: up.map(rate),
    down: down.map(rate),
    packets,
    entries,
    volume: up.map((v, i) => v + down[i]),
  }
}
export const dnsResponse = (e: Observation) =>
  e.kind === 'packet' && e.sport === 53 && e.dport !== 53 && !!(e.qtype || e.rcode)
export function groupDNS(events: Observation[]) {
  const grouped = new Map<
    string,
    {
      domain: string
      type: string
      client: string
      answers: Set<string>
      codes: Set<string>
      count: number
      responses: number
      first: number
      last: number
    }
  >()
  for (const e of events) {
    if (!e.domain || !(e.kind === 'dns' || e.qtype || e.proto === 'dns' || e.rcode)) continue
    const reply = dnsResponse(e),
      client = reply ? e.dst : e.src
    const k = JSON.stringify([client, e.domain.toLowerCase(), e.qtype]),
      row = grouped.get(k) ?? {
        domain: e.domain,
        type: e.qtype ?? 'N/A',
        client,
        answers: new Set<string>(),
        codes: new Set<string>(),
        count: 0,
        responses: 0,
        first: e.ts,
        last: e.ts,
      }
    if (!reply) row.count++
    if (reply || (e.kind === 'dns' && !!e.rcode)) row.responses++
    if (e.rcode) row.codes.add(e.rcode)
    row.last = Math.max(e.ts, row.last)
    row.first = Math.min(e.ts, row.first)
    e.answers.forEach((ip) => row.answers.add(ip))
    grouped.set(k, row)
  }
  return [...grouped.values()].map(({ answers, codes, ...row }) => ({
    ...row,
    answers: [...answers].join(', '),
    rcode: [...codes].join(', ') || 'N/A',
  }))
}
export function trafficDirection(e: Observation, local: Set<string>) {
  return local.has(e.src)
    ? local.has(e.dst)
      ? 'Local'
      : 'Outbound'
    : local.has(e.dst)
      ? 'Inbound'
      : 'Unassigned'
}
export const sumBytes = (events: Observation[]) => events.reduce((s, e) => s + total(e), 0)
export function rateScale(mbps: number) {
  return mbps >= 1
    ? { factor: 1, unit: 'Mb/s' }
    : mbps >= 0.001
      ? { factor: 1000, unit: 'kb/s' }
      : { factor: 1000000, unit: 'b/s' }
}
export function mbps(values: number[]) {
  const avg = values.reduce((s, n) => s + n, 0) / Math.max(1, values.length)
  const { factor, unit } = rateScale(avg)
  return (avg > 0 && avg * factor < 0.01 ? '<0.01' : count(avg * factor)) + ' ' + unit
}
