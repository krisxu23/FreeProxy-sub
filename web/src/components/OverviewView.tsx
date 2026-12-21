import {
  Activity,
  CheckCircle2,
  Copy,
  Globe2,
  Home,
  Plane,
  Radio,
  ExternalLink,
} from 'lucide-react'
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { toast } from 'sonner'
import { buildSubUrl, formatRelativeTime, REPO_LINKS } from '../lib/constants'
import type { LinkMode, SummaryData, ViewId } from '../types'
import { KpiCard } from './KpiCard'

interface OverviewViewProps {
  data: SummaryData
  linkMode: LinkMode
  onLinkModeChange: (mode: LinkMode) => void
  onNavigate: (view: ViewId, subTab?: string) => void
  dark: boolean
}

export function OverviewView({ data, linkMode, onLinkModeChange, onNavigate, dark }: OverviewViewProps) {
  const { totals, aggregator, pnh, tables } = data
  const resTw = tables.residential.find((r) => r.code === 'TW')?.count ?? 0
  const resHk = tables.residential.find((r) => r.code === 'HK')?.count ?? 0

  const topCountries = [...tables.country]
    .sort((a, b) => b.count - a.count)
    .slice(0, 10)
    .map((r) => ({ name: r.code, label: `${r.flag} ${r.label.split(' ')[0]}`, count: r.count }))

  const quickItems: Array<{ label: string; badge: string; category: 'all' | 'residential' | 'airport'; format: 'yaml' | 'txt' }> = [
    { label: '总订阅 Clash', badge: `${totals.nodes}`, category: 'all', format: 'yaml' },
    { label: '总订阅 Base64', badge: `${totals.nodes}`, category: 'all', format: 'txt' },
    { label: '全部家宽合计', badge: `${totals.residential}`, category: 'residential', format: 'yaml' },
    { label: '全部机场合计', badge: `${totals.airport}`, category: 'airport', format: 'yaml' },
  ]

  const copyQuick = async (item: (typeof quickItems)[number]) => {
    const row =
      item.category === 'all'
        ? null
        : item.category === 'residential'
          ? tables.residential.find((r) => r.code === 'ALL') || null
          : tables.airport.find((r) => r.code === 'ALL') || null
    const url = buildSubUrl(item.category, row, item.format, linkMode)
    await navigator.clipboard.writeText(url)
    toast.success(`已复制「${item.label}」`, { description: url })
  }

  return (
    <div className="space-y-6 fade-in">
      {/* KPI Grid */}
      <section className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <KpiCard
          title="总可用节点 (Mihomo 真测)"
          value={totals.nodes.toLocaleString()}
          hint={`去重原始池 ${totals.rawUnique.toLocaleString()} 条`}
          icon={Globe2}
          tone="primary"
          onClick={() => onNavigate('subscriptions', 'country')}
        />
        <KpiCard
          title="常规家宽节点"
          value={totals.residential}
          hint={`台湾 ${resTw} · 香港 ${resHk}（6 重信号严筛）`}
          icon={Home}
          tone="ok"
          onClick={() => onNavigate('subscriptions', 'residential')}
        />
        <KpiCard
          title="独立机场专线"
          value={totals.airport}
          hint={`来自 aggregator ${aggregator.subscribes} 条健康订阅`}
          icon={Plane}
          tone="primary"
          onClick={() => onNavigate('subscriptions', 'airport')}
        />
        <KpiCard
          title="订阅源健康度"
          value={`${totals.sourcesOk}/${totals.sourcesTotal}`}
          hint={`${totals.sourcesFailed} 个源失败 · 更新于 ${formatRelativeTime(data.updatedAt)}`}
          icon={Radio}
          tone={totals.sourcesFailed > totals.sourcesOk ? 'warn' : 'ok'}
          onClick={() => onNavigate('sources')}
        />
      </section>

      {/* Quick Copy Bar */}
      <section className="card p-4 sm:p-5">
        <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
          <div>
            <h2 className="text-sm font-semibold">一键复制常用订阅</h2>
            <p className="text-xs text-[var(--fg-subtle)] mt-0.5">切换网关短链 / 免翻 CDN / 官方 Raw，所有按钮即时生效</p>
          </div>
          <div className="inline-flex rounded-md border border-[var(--border)] bg-[var(--surface-muted)] p-0.5">
            {(
              [
                ['gateway', 'CF 短链'],
                ['cdn', 'jsDelivr'],
                ['raw', 'GitHub Raw'],
              ] as const
            ).map(([m, label]) => (
              <button
                key={m}
                type="button"
                onClick={() => onLinkModeChange(m)}
                className={`control-btn px-2.5 py-1 text-xs font-medium cursor-pointer ${
                  linkMode === m
                    ? 'bg-[var(--surface)] text-[var(--fg)] shadow-xs'
                    : 'text-[var(--fg-subtle)] hover:text-[var(--fg)]'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
          {quickItems.map((item) => (
            <button
              key={item.label}
              type="button"
              onClick={() => copyQuick(item)}
              className="control-btn group flex items-center justify-between gap-2 border border-[var(--border)] hover:border-[var(--primary)] hover:bg-[var(--primary-soft)] px-3.5 py-3 text-left cursor-pointer"
            >
              <div className="min-w-0">
                <div className="text-sm font-medium truncate">{item.label}</div>
                <div className="text-[11px] font-mono text-[var(--fg-subtle)] tabular-nums mt-0.5">
                  {item.badge} 节点 · {item.format.toUpperCase()}
                </div>
              </div>
              <Copy className="h-4 w-4 shrink-0 text-[var(--fg-subtle)] group-hover:text-[var(--primary)]" />
            </button>
          ))}
        </div>
      </section>

      {/* Bottom grid: Chart + Pipeline */}
      <section className="grid grid-cols-1 xl:grid-cols-3 gap-4">
        <div className="card p-4 sm:p-5 xl:col-span-2 min-w-0">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="text-sm font-semibold">普通节点地区分布 Top 10</h2>
              <p className="text-xs text-[var(--fg-subtle)] mt-0.5">按真实出口 IP 归属国家统计（含全部已测活直连节点）</p>
            </div>
            <span className="text-xs font-mono text-[var(--fg-subtle)] tabular-nums">共 {tables.country.length} 地区</span>
          </div>
          <div className="h-[270px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={topCountries} layout="vertical" margin={{ top: 0, right: 20, left: 4, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" horizontal={false} stroke={dark ? '#232c38' : '#e2e8f0'} />
                <XAxis
                  type="number"
                  tick={{ fill: dark ? '#94a3b8' : '#64748b', fontSize: 11, fontFamily: 'JetBrains Mono' }}
                  axisLine={false}
                  tickLine={false}
                />
                <YAxis
                  type="category"
                  dataKey="label"
                  width={76}
                  tick={{ fill: dark ? '#cbd5e1' : '#334155', fontSize: 12 }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip
                  cursor={{ fill: dark ? 'rgba(255,255,255,0.04)' : 'rgba(15,23,42,0.04)' }}
                  contentStyle={{
                    background: dark ? '#11161d' : '#ffffff',
                    border: `1px solid ${dark ? '#232c38' : '#e2e8f0'}`,
                    borderRadius: 8,
                    fontSize: 12,
                  }}
                />
                <Bar dataKey="count" name="节点数" fill={dark ? '#3b82f6' : '#2563eb'} radius={[0, 4, 4, 0]} maxBarSize={20} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="card p-4 sm:p-5 flex flex-col">
          <h2 className="text-sm font-semibold">三仓自动流水线</h2>
          <p className="text-xs text-[var(--fg-subtle)] mt-0.5 mb-4">GitHub Actions 自动跑完，Cloudflare 零成本聚合</p>

          <div className="space-y-3 flex-1">
            {[
              {
                name: 'ProxyNodeHub',
                role: '每 6h 抓取 GitHub 与公开源',
                metric: `${pnh.rawCount.toLocaleString()} 条候选`,
                status: pnh.ok ? '正常' : '异常',
                href: REPO_LINKS.pnh,
              },
              {
                name: 'airport/ (内置)',
                role: '每日 03:15 注册 + TG 直发校验',
                metric: `${aggregator.subscribes} 订阅 / ${aggregator.domains} 池`,
                status: '正常',
                href: REPO_LINKS.aggregator,
              },
              {
                name: 'scripts/ (测活导出)',
                role: '每 1h Mihomo 真隧道测活导出',
                metric: `${totals.nodes.toLocaleString()} 可用节点`,
                status: '正常',
                href: REPO_LINKS.freesub,
              },
            ].map((repo) => (
              <div key={repo.name} className="rounded-lg border border-[var(--border)] bg-[var(--surface-muted)] p-3">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-[var(--ok)]" />
                    <span className="text-sm font-semibold truncate">{repo.name}</span>
                  </div>
                  <a
                    href={repo.href}
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center gap-1 text-[11px] text-[var(--fg-subtle)] hover:text-[var(--primary)]"
                  >
                    仓库 <ExternalLink className="h-3 w-3" />
                  </a>
                </div>
                <div className="mt-1 text-xs text-[var(--fg-subtle)]">{repo.role}</div>
                <div className="mt-1.5 flex items-center justify-between text-[11px] font-mono tabular-nums">
                  <span className="text-[var(--fg-muted)]">{repo.metric}</span>
                  <span className="text-[var(--ok)]">{repo.status}</span>
                </div>
              </div>
            ))}
          </div>

          <div className="mt-4 pt-3 border-t border-[var(--border)] flex items-center gap-2 text-[11px] text-[var(--fg-subtle)]">
            <Activity className="h-3.5 w-3.5" />
            <span>本轮数据时间：{new Date(data.updatedAt).toLocaleString('zh-CN')}</span>
          </div>
        </div>
      </section>
    </div>
  )
}
