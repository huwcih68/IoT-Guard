import { describe, expect, it } from 'vitest'
import { empty } from '@/types'
import { snapshotInterval } from './polling'

describe('snapshot polling', () => {
  const idle = { ...empty.sensor, remote_configured: false }
  it('skips idle reads without a configured remote, including older desktop snapshots', () => {
    expect(snapshotInterval()).toBe(false)
    expect(snapshotInterval(empty.sensor)).toBe(false)
    expect(snapshotInterval(idle)).toBe(false)
  })
  it('checks for a configured remote even while it is disconnected', () => {
    expect(snapshotInterval({ ...idle, remote_configured: true })).toBe(10000)
  })
  it.each([{ running: true }, { training: 'Running' }, { remote: 'Connected' }])(
    'prioritizes active updates for %j',
    (state) => {
      expect(snapshotInterval({ ...idle, ...state })).toBe(2500)
      expect(snapshotInterval({ ...idle, ...state, remote_configured: true })).toBe(2500)
    },
  )
})
