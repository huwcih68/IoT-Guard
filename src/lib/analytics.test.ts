import { describe, it, expect } from 'vitest'
import { demo, updateDemo } from '@/services/demo'
import { bandwidth, groupDNS, trafficDirection, sumBytes } from './analytics'
import { conversations } from './flows'
import { mbps } from './analytics'
import { level, toCSV, duration } from './utils'
import { empty } from '@/types'
describe('workspace projections', () => {
  const s = demo(),
    span = s.sessions[0]
  it('conserves the full volume across chart bins', () => {
    const series = bandwidth(s.events, s.devices, span.start, span.end)
    expect(series.volume.reduce((a, b) => a + b)).toBe(sumBytes(s.events))
    expect(series.labels.length).toBeLessThanOrEqual(70)
  })
  it('preserves DNS response states and excludes non-DNS events', () => {
    const e = s.events[0]
    const rows = groupDNS([
      e,
      e,
      { ...e, rcode: 'NXDOMAIN', answers: [] },
      { ...e, kind: 'ssl', proto: 'tcp', qtype: null, rcode: null },
    ])
    expect(rows).toHaveLength(1)
    expect(rows[0].count).toBe(3)
    expect(rows[0].rcode).toContain('NXDOMAIN')
  })
  it('does not modify the real workspace when demo state changes', () => {
    const next = updateDemo(s, { op: 'device', device: 'd0', name: 'Changed' })
    expect(next.devices[0].name).toBe('Changed')
    expect(s.devices[0].name).not.toBe('Changed')
    expect(empty.devices).toHaveLength(0)
  })
  it('treats unknown risk and unassigned flows separately', () => {
    expect([null, 0, 24, 25, 49, 50, 74, 75, 100].map(level)).toEqual([
      'Unknown',
      'Normal',
      'Normal',
      'Suspicious',
      'Suspicious',
      'High',
      'High',
      'Critical',
      'Critical',
    ])
    expect(trafficDirection(s.events[0], new Set())).toBe('Unassigned')
    expect(duration(90061000)).toBe('25:01:01')
  })
  it('escapes formulas, embedded quotes and commas in CSV', () => {
    expect(toCSV([{ test: '  =1+1', second: 'a,"b"', third: '\tdata' }])).toContain(
      `"'  =1+1","a,""b""","'\tdata"`,
    )
  })
})
it('counts DNS requests once and assigns replies to the querying device', () => {
  const e = { ...demo().events[0], kind: 'packet', rcode: null, answers: [] }
  const reply = {
    ...e,
    src: e.dst,
    dst: e.src,
    sport: e.dport,
    dport: e.sport,
    rcode: 'NOERROR',
    answers: ['192.0.2.10'],
  }
  const rows = groupDNS([e, reply])
  expect(rows).toHaveLength(1)
  expect(rows[0]).toMatchObject({ count: 1, responses: 1, client: e.src, answers: '192.0.2.10' })
  expect(mbps([0.0006])).toBe('600 b/s')
})
it('aggregates bidirectional packets and respects the idle timeout', () => {
  const e = { ...demo().events[0], kind: 'packet', reply_bytes: null, reply_packets: null }
  const reply = { ...e, src: e.dst, dst: e.src, sport: e.dport, dport: e.sport, ts: e.ts + 500, bytes: 900 }
  const rows = conversations([e, reply, { ...e, ts: e.ts + 61000 }])
  expect(rows).toHaveLength(2)
  expect(rows[0]).toMatchObject({ bytes: 64, reply_bytes: 900, duration: 0.5, eventCount: 2 })
})
