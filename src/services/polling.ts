import type { Sensor } from '@/types'

/** Full snapshots can contain 25,000 observations. Pull only while a producer can change them. */
export function snapshotInterval(sensor?: Sensor): number | false {
  if (!sensor) return false
  if (sensor.running || sensor.training === 'Running' || sensor.remote === 'Connected') return 2500
  return sensor.remote_configured ? 10000 : false
}
