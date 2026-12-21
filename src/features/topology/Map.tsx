import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Maximize } from 'lucide-react'
import { useT } from '@/stores/ui'
import { useWorkspace } from '@/services/workspace'
import { Chart } from '@/components/charts/Chart'
import { Button } from '@/components/ui/button'
import { Badge, Blank, Heading, Panel } from '@/components/ui/shared'
import { total } from '@/lib/utils'
export function NetworkMap() {
  const { data } = useWorkspace(),
    t = useT(),
    navigate = useNavigate(),
    [version, reset] = useState(0),
    [filter, set] = useState('')
  const devices = new Map(data.devices.flatMap((d) => [...d.ips, d.ip].map((ip) => [ip, d] as const)))
  const links = new Map<string, { source: string; target: string; value: number; alert: boolean }>(),
    alerts = new Set(data.alerts.map((a) => a.event_index))
  data.events.forEach((e, i) => {
    if (filter === 'alerts' && !alerts.has(i)) return
    if (filter === 'trusted' && !devices.get(e.src)?.trusted && !devices.get(e.dst)?.trusted) return
    if (!e.src || !e.dst || e.src === e.dst) return
    const id = e.src + '>' + e.dst,
      line = links.get(id) ?? { source: e.src, target: e.dst, value: 0, alert: false }
    line.value += total(e)
    line.alert ||= alerts.has(i)
    links.set(id, line)
  })
  const edges = [...links.values()].sort((a, b) => b.value - a.value).slice(0, 60)
  const nodes = [...new Set(edges.flatMap((v) => [v.source, v.target]))]
  return (
    <div className="stack">
      <Heading title={t('Network map', 'Bản đồ mạng')}>
        <select aria-label="Links" value={filter} onChange={(e) => set(e.target.value)}>
          <option value="">{t('All links', 'Mọi liên kết')}</option>
          <option value="alerts">{t('Alert evidence', 'Bằng chứng cảnh báo')}</option>
          <option value="trusted">{t('Trusted devices', 'Thiết bị tin cậy')}</option>
        </select>
        <Button onClick={() => reset(version + 1)}>
          <Maximize />
          {t('Fit to screen', 'Vừa màn hình')}
        </Button>
      </Heading>
      <Panel
        title={t('Observed logical connections', 'Kết nối logic quan sát được')}
        aside={
          <Badge>
            {edges.length} / {links.size}
          </Badge>
        }
      >
        {edges.length ? (
          <Chart
            key={version + '-' + filter}
            label="Observed topology"
            height="60vh"
            click={(name) => {
              const d = devices.get(name)
              if (d) navigate('/devices?device=' + encodeURIComponent(d.id))
            }}
            options={(c) => ({
              tooltip: { trigger: 'item' },
              series: [
                {
                  type: 'graph',
                  layout: 'circular',
                  roam: true,
                  top: '10%',
                  bottom: '10%',
                  left: '12%',
                  right: '12%',
                  edgeSymbol: ['none', 'arrow'],
                  edgeSymbolSize: 6,
                  label: {
                    show: nodes.length <= 32,
                    position: 'right',
                    color: c('text'),
                    formatter: ({ name }: { name: string }) => devices.get(name)?.name ?? name,
                  },
                  emphasis: { focus: 'adjacency', label: { show: true } },
                  data: nodes.map((name) => {
                    const d = devices.get(name)
                    return {
                      id: name,
                      name,
                      symbolSize: d ? 26 : 13,
                      symbol: d ? 'roundRect' : 'circle',
                      itemStyle: {
                        color: c(
                          !d
                            ? 'muted'
                            : d.risk == null
                              ? 'line'
                              : d.risk >= 75
                                ? 'rose'
                                : d.risk >= 50
                                  ? 'amber'
                                  : 'second',
                        ),
                      },
                    }
                  }),
                  links: edges.map((e) => ({
                    ...e,
                    lineStyle: {
                      color: c(e.alert ? 'rose' : 'line'),
                      opacity: e.alert ? 0.8 : 0.32,
                      width: 1 + Math.log10(1 + e.value) / 3,
                      curveness: 0.1,
                    },
                  })),
                },
              ],
            })}
          />
        ) : (
          <Blank />
        )}
      </Panel>
      <p>
        {t(
          'Up to 60 links ranked by bytes. Squares are inventory addresses. Red lines have alert evidence. Drag to pan and scroll to zoom.',
          'Tối đa 60 liên kết theo dung lượng. Ô vuông là địa chỉ thiết bị. Đường đỏ có bằng chứng cảnh báo. Kéo để di chuyển, cuộn để thu phóng.',
        )}
      </p>
    </div>
  )
}
