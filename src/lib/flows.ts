import type { Observation } from '@/types'
/**
 * A packet conversation is the observed, bidirectional five-tuple over a
 * continuous interval. A new interval starts after 60 seconds of silence.
 * Zeek connection summaries already represent flows and must stay separate.
 */
export interface Conversation extends Observation {
  firstIndex: number
  last: number
  eventCount: number
}
function key(e: Observation) {
  const a = [e.src, e.sport],
    b = [e.dst, e.dport]
  return JSON.stringify([
    e.proto,
    ...[a, b].sort((left, right) => JSON.stringify(left).localeCompare(JSON.stringify(right))),
  ])
}
export function conversations(events: Observation[]) {
  const result: Conversation[] = [],
    open = new Map<string, Conversation>()
  events.forEach((event, index) => {
    if (!['conn', 'packet'].includes(event.kind)) return
    const tuple = key(event),
      old = open.get(tuple)
    if (event.kind === 'conn' || !old || event.ts - old.last > 60_000 || old.last > event.ts) {
      const row = {
        ...event,
        firstIndex: index,
        eventCount: 1,
        last: event.ts + (event.duration ?? 0) * 1000,
      }
      result.push(row)
      if (event.kind === 'packet') open.set(tuple, row)
      return
    }
    old.last = event.ts
    old.eventCount++
    old.duration = (old.last - old.ts) / 1000
    old.state = event.state ?? old.state
    const reverse = event.src !== old.src || event.sport !== old.sport
    if (reverse) {
      old.reply_bytes = (old.reply_bytes ?? 0) + event.bytes
      old.reply_packets = (old.reply_packets ?? 0) + (event.packets ?? 1)
    } else {
      old.bytes += event.bytes
      old.packets = (old.packets ?? 1) + (event.packets ?? 1)
    }
  })
  return result
}
