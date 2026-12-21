import { count } from '@/lib/utils'
import { Blank } from '@/components/ui/shared'
export function Ranking({
  rows,
  format = count,
}: {
  rows: [string, number][]
  format?: (n: number) => string
}) {
  return rows.length ? (
    <div className="ranking">
      {rows.slice(0, 5).map(([label, n]) => (
        <div key={label}>
          <div>
            <span title={label}>{label}</span>
            <strong>{format(n)}</strong>
          </div>
          <progress max={Math.max(1, rows[0][1])} value={n} />
        </div>
      ))}
    </div>
  ) : (
    <Blank />
  )
}
