import { token } from '@/lib/token'
import { useEffect, useRef } from 'react'
import * as echarts from 'echarts/core'
import { GraphChart, LineChart, PieChart, BarChart, HeatmapChart } from 'echarts/charts'
import { GridComponent, TooltipComponent, VisualMapComponent, LegendComponent } from 'echarts/components'
import { SVGRenderer } from 'echarts/renderers'
import { useAppearance } from '@/stores/ui'
import type { EChartsCoreOption } from 'echarts/core'
echarts.use([
  GraphChart,
  LineChart,
  PieChart,
  BarChart,
  HeatmapChart,
  GridComponent,
  TooltipComponent,
  VisualMapComponent,
  LegendComponent,
  SVGRenderer,
])
export function Chart({
  options,
  height = 250,
  label,
  click,
}: {
  options: (color: typeof token) => EChartsCoreOption
  height?: number | string
  label: string
  click?: (name: string) => void
}) {
  const node = useRef<HTMLDivElement>(null),
    chart = useRef<echarts.EChartsType | null>(null),
    prefs = useAppearance()
  useEffect(() => {
    const el = node.current!,
      e = echarts.init(el, undefined, { renderer: 'svg' })
    chart.current = e
    // Scale only the drawing during a fold. Recompute axes once at the final
    // size, even if the sidebar reverses before its transition finishes.
    const sidebar = el.closest('.shell')?.querySelector('.sidebar')
    let fold: Animation | undefined
    function resize() {
      if (e.isDisposed()) return
      const transition = sidebar?.getAnimations().find(
        (a) => a instanceof CSSTransition && a.transitionProperty === 'width',
      )
      if (transition) {
        if (fold !== transition) {
          fold = transition
          transition.finished.then(resize, resize)
        }
        return
      }
      fold = undefined
      el.style.removeProperty('--chart-transform')
      e.resize()
    }
    const observer = new ResizeObserver(([entry]) => {
      if (!fold) resize()
      if (fold && e.getWidth()) {
        el.style.setProperty('--chart-transform', `scaleX(${entry.contentRect.width / e.getWidth()})`)
      }
    })
    observer.observe(el)
    return () => {
      observer.disconnect()
      e.dispose()
      chart.current = null
    }
  }, [])
  useEffect(() => {
    const e = chart.current!
    const colors = ['line', 'second', 'ai', 'amber', 'rose', 'muted'].map(token)
    const config = options(token)
    e.setOption(
      {
        animation: !prefs.reduce && !matchMedia('(prefers-reduced-motion: reduce)').matches,
        animationDuration: 200,
        animationDurationUpdate: 180,
        textStyle: { color: token('muted'), fontFamily: token('chart-font') },
        color: colors,
        ...config,
        tooltip: {
          renderMode: 'richText',
          confine: true,
          trigger: 'axis',
          backgroundColor: token('raised'),
          borderColor: token('border'),
          textStyle: { color: token('text') },
          ...(config.tooltip ?? {}),
        },
      },
      true,
    )
    if (click) e.on('click', (ev) => click(ev.name))
    return () => {
      e.off('click')
    }
  }, [prefs, options, click])
  return <div className="chart" ref={node} style={{ height }} role="img" aria-label={label} />
}
export function Trend({
  labels,
  series,
  height = 218,
  unit = '',
}: {
  labels: string[]
  series: [string, number[]][]
  height?: number
  unit?: string
}) {
  return (
    <Chart
      height={height}
      label={series.map((s) => s[0]).join(', ')}
      options={(c) => ({
        grid: { top: 16, left: 8, right: 24, bottom: 4, containLabel: true },
        xAxis: {
          type: 'category',
          data: labels,
          boundaryGap: false,
          axisTick: { show: false },
          axisLine: { show: false },
          axisLabel: {
            color: c('muted'),
            hideOverlap: true,
            margin: 12,
            interval: Math.max(0, Math.floor(labels.length / 6) - 1),
          },
        },
        yAxis: {
          type: 'value',
          splitNumber: 4,
          axisLabel: { color: c('muted'), formatter: '{value}' + unit },
          splitLine: { lineStyle: { color: c('border'), type: 'dashed' } },
        },
        series: series.map(([name, data], i) => ({
          type: 'line',
          name,
          data,
          showSymbol: data.length === 1,
          symbolSize: 6,
          smooth: 0.22,
          lineStyle: { width: 2 },
          areaStyle: {
            color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
              { offset: 0, color: c(i ? 'second' : 'line') },
              { offset: 1, color: c('surface') },
            ]),
            opacity: 0.23,
          },
        })),
      })}
    />
  )
}
export function Spark({ points, color = 'line' }: { points: number[]; color?: string }) {
  if (points.length < 2) return null
  const top = Math.max(1, ...points),
    bottom = Math.min(...points)
  const line = points
    .map(
      (n, i) =>
        (i ? 'L' : 'M') +
        (i * 92) / (points.length - 1) +
        ',' +
        (29 - (26 * (n - bottom)) / Math.max(1, top - bottom)),
    )
    .join(' ')
  return (
    <svg className="spark" viewBox="0 0 92 32" style={{ color: 'var(--' + color + ')' }} aria-hidden>
      <path d={line + ' V32 H0 Z'} fill="currentColor" opacity=".09" />
      <path d={line} fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinejoin="round" />
    </svg>
  )
}
