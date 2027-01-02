import { useEffect, useRef, useState } from 'react'
import {
  Check,
  CheckCircle2,
  Copy,
  ExternalLink,
  Globe2,
  Home,
  Plane,
  QrCode,
  Radio,
} from 'lucide-react'
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { toast } from 'sonner'
import { copyText } from '../lib/clipboard'
import { buildSubUrl, formatRelativeTime, redactUrlSecrets, REPO_LINKS } from '../lib/constants'
import type { LinkMode, SummaryData, ViewId } from '../types'
import { KpiCard } from './KpiCard'
import { PipelineBanner } from './PipelineBanner'

interface OverviewViewProps {
  data: SummaryData
  linkMode: LinkMode
  subKey: string
  onLinkModeChange: (mode: LinkMode) => void
  onNavigate: (view: ViewId, subTab?: string) => void
  onOpenQr: (title: string, url: string) => void
  onOpenCommand: () => void
  dark: boolean
}

export function OverviewView({
  data,
  linkMode,
  subKey,
  onLinkModeChange,
  onNavigate,
  onOpenQr,
  onOpenCommand,
  dark,
}: OverviewViewProps) {
  const [copiedKey, setCopiedKey] = useState<string | null>(null)
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null)

  useEffect(() => () => {
    if (copyTimerRef.current) clearTimeout(copyTimerRef.current)
  }, [])
  const { totals, aggregator, pnh, tables } = data
  const resTw = tables.residential.find((r) => r.code === 'TW')?.count ?? 0
  const resHk = tables.residential.find((r) => r.code === 'HK')?.count ?? 0
  const healthPct = totals.sourcesTotal > 0 ? Math.round((totals.sourcesOk / totals.sourcesTotal) * 100) : 0
  const survivePct = totals.rawUnique > 0 ? Math.min(100, Math.round((totals.nodes / totals.rawUnique) * 100)) : 0

  const topCountries = [...tables.country]
    .sort((a, b) => b.count - a.count)
    .slice(0, 10)
    .map((r) => ({ name: r.code, label: `${r.flag} ${r.label.split(' ')[0]}`, count: r.count }))

  const sourcePie = [
    { name: '健康源', value: totals.sourcesOk, color: dark ? '#34d399' : '#059669' },
    { name: '异常/超时', value: totals.sourcesFailed, color: dark ? '#fb7185' : '#e11d48' },
  ].filter((x) => x.value > 0)

  const quickItems: Array<{ label: string; badge: string; category: 'all' | 'residential' | 'socks-https' | 'airport'; format: 'yaml' | 'txt'; accent: string }> = [
    { label: '总订阅 Clash', badge: `${totals.nodes}`, category: 'all', format: 'yaml', accent: 'var(--cyan)' },
    { label: '总订阅 Base64', badge: `${totals.nodes}`, category: 'all', format: 'txt', accent: 'var(--primary)' },
    { label: '全部家宽合计', badge: `${totals.residential}`, category: 'residential', format: 'yaml', accent: 'var(--ok)' },
    { label: 'HTTPS / SOCKS5', badge: `${totals.socksHttps}`, category: 'socks-https', format: 'yaml', accent: 'var(--warn)' },
    { label: '全部机场合计', badge: `${totals.airport}`, category: 'airport', format: 'yaml', accent: 'var(--violet)' },
  ]

  const getUrl = (item: (typeof quickItems)[number]) => {
    const row =
      item.category === 'all'
        ? null
        : item.category === 'residential'
          ? tables.residential.find((r) => r.code === 'ALL') || null
          : item.category === 'socks-https'
            ? tables.socksHttps?.find((r) => r.code === 'ALL') || null
            : tables.airport.find((r) => r.code === 'ALL') || null
    return buildSubUrl(item.category, row, item.format, linkMode, subKey)
  }

  const copyQuick = async (item: (typeof quickItems)[number]) => {
    const url = getUrl(item)
    if (!url) {
      toast.error('订阅链接暂不可用，请稍后重试')
      return
    }
    const ok = await copyText(url)
    if (!ok) return
    setCopiedKey(item.label)
    toast.success(`已复制「${item.label}」`, { description: redactUrlSecrets(url) })
    if (copyTimerRef.current) clearTimeout(copyTimerRef.current)
    copyTimerRef.current = setTimeout(() => setCopiedKey((cur) => (cur === item.label ? null : cur)), 1600)
  }

  return (
    <div className="space-y-6 fade-in">
      <PipelineBanner data={data} linkMode={linkMode} subKey={subKey} onNavigate={onNavigate} onOpenCommand={onOpenCommand} />

      {/* Spotlight KPI Grid */}
      <section className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <KpiCard
          title="总可用节点 (Concord 真测)"
          value={totals.nodes}
          numericValue={totals.nodes}
          hint={`去重原始池 ${totals.rawUnique.toLocaleString()} 条 · 存活率 ${survivePct}%`}
          icon={Globe2}
          tone="cyan"
          progress={survivePct}
          onClick={() => onNavigate('subscriptions', 'country')}
        />
        <KpiCard
          title="常规家宽节点"
          value={totals.residential}
          numericValue={totals.residential}
          hint={`台湾 ${resTw} · 香港 ${resHk}（IPPure 主审 · 原生优先）`}
          icon={Home}
          tone="ok"
          progress={Math.min(100, totals.residential * 3)}
          onClick={() => onNavigate('subscriptions', 'residential')}
        />
        <KpiCard
          title="独立机场专线"
          value={totals.airport}
          numericValue={totals.airport}
          hint={`来自 ${aggregator.subscribes} 条健康订阅 / ${aggregator.validDomains} 有效站`}
          icon={Plane}
          tone="primary"
          progress={Math.min(100, totals.airport * 2)}
          onClick={() => onNavigate('subscriptions', 'airport')}
        />
        <KpiCard
          title="上游源健康率"
          value={`${healthPct}%`}
          hint={`${totals.sourcesOk}/${totals.sourcesTotal} 正常 · ${totals.sourcesFailed} 异常 · ${formatRelativeTime(data.updatedAt)}`}
          icon={Radio}
          tone={data.sourcesDegraded || data.healthOk === false || healthPct < 50 ? 'warn' : 'ok'}
          progress={healthPct}
          onClick={() => onNavigate('sources')}
        />
      </section>

      {/* Quick Copy Dock */}
      <section className="card p-4 sm:p-5">
        <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
          <div>
            <h2 className="text-sm font-bold">一键订阅快取坞</h2>
            <p className="text-xs text-[var(--fg-subtle)] mt-0.5">切换 CF 短链 / 免翻 CDN / GitHub Raw，全站链接实时联动</p>
          </div>
          <div className="inline-flex rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] p-1">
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
                className={`control-btn px-3 py-1 text-xs font-medium cursor-pointer ${
                  linkMode === m
                    ? 'bg-[var(--surface-solid)] text-[var(--fg)] shadow-sm'
                    : 'text-[var(--fg-subtle)] hover:text-[var(--fg)]'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-5 gap-3">
          {quickItems.map((item) => {
            const isCopied = copiedKey === item.label
            const url = getUrl(item)
            return (
              <div
                key={item.label}
                className="group relative flex items-center justify-between gap-2 rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] hover:border-[var(--border-strong)] hover:bg-[var(--surface-hover)] p-3.5 transition-all"
              >
                <span
                  className="absolute left-0 top-3 bottom-3 w-0.5 rounded-full opacity-70"
                  style={{ backgroundColor: item.accent }}
                  aria-hidden="true"
                />
                <button
                  type="button"
                  onClick={() => copyQuick(item)}
                  disabled={!url}
                  className="flex-1 min-w-0 text-left pl-1.5 cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
                >
                  <div className="text-sm font-semibold truncate">{item.label}</div>
                  <div className="text-[11px] font-mono text-[var(--fg-subtle)] tabular-nums mt-0.5">
                    {item.badge} 节点 · {item.format.toUpperCase()}
                  </div>
                </button>
                <div className="flex items-center gap-1 shrink-0">
                  <button
                    type="button"
                    onClick={() => onOpenQr(item.label, url)}
                    disabled={!url}
                    aria-label={`扫码 ${item.label}`}
                    className="control-btn p-1.5 text-[var(--fg-subtle)] hover:text-[var(--fg)] hover:bg-[var(--surface-solid)] cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
                  >
                    <QrCode className="h-3.5 w-3.5" />
                  </button>
                  <button
                    type="button"
                    onClick={() => copyQuick(item)}
                    disabled={!url}
                    aria-label={`复制 ${item.label}`}
                    className={`control-btn p-1.5 cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed ${
                      isCopied ? 'text-[var(--ok)] bg-[var(--ok-soft)]' : 'text-[var(--fg-subtle)] hover:text-[var(--cyan)] hover:bg-[var(--surface-solid)]'
                    }`}
                  >
                    {isCopied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                  </button>
                </div>
              </div>
            )
          })}
        </div>
      </section>

      {/* Rich Data Charts */}
      <section className="grid grid-cols-1 xl:grid-cols-3 gap-4">
        <div className="card p-4 sm:p-5 xl:col-span-2 min-w-0">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="text-sm font-bold">地区节点分布 Top 10</h2>
              <p className="text-xs text-[var(--fg-subtle)] mt-0.5">点击任意柱条可跳转全部国家订阅表</p>
            </div>
            <span className="rounded-full border border-[var(--border)] bg-[var(--surface-muted)] px-2.5 py-0.5 text-[11px] font-mono text-[var(--fg-subtle)] tabular-nums">
              {tables.country.length} 地区
            </span>
          </div>
          <div className="h-[290px] w-full">
            {topCountries.length === 0 ? (
              <div className="flex h-full items-center justify-center rounded-xl border border-dashed border-[var(--border)] text-xs text-[var(--fg-subtle)]">
                暂无地区分布数据
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={topCountries}
                  layout="vertical"
                  margin={{ top: 4, right: 20, left: 6, bottom: 4 }}
                >
                  <defs>
                    <linearGradient id="subhubBarGrad" x1="0" y1="0" x2="1" y2="0">
                      <stop offset="0%" stopColor={dark ? '#06b6d4' : '#0891b2'} stopOpacity={0.85} />
                      <stop offset="60%" stopColor={dark ? '#3b82f6' : '#2563eb'} stopOpacity={0.95} />
                      <stop offset="100%" stopColor={dark ? '#8b5cf6' : '#7c3aed'} stopOpacity={1} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" horizontal={false} stroke={dark ? 'rgba(148,163,184,0.12)' : 'rgba(15,23,42,0.08)'} />
                  <XAxis
                    type="number"
                    tick={{ fill: dark ? '#8fa3be' : '#64748b', fontSize: 11, fontFamily: 'JetBrains Mono' }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <YAxis
                    type="category"
                    dataKey="label"
                    width={82}
                    tick={{ fill: dark ? '#e2e8f0' : '#334155', fontSize: 12 }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <Tooltip
                    cursor={{ fill: dark ? 'rgba(34,211,238,0.06)' : 'rgba(37,99,235,0.05)' }}
                    contentStyle={{
                      background: dark ? '#0d1322' : '#ffffff',
                      border: `1px solid ${dark ? 'rgba(56,189,248,0.3)' : '#cbd5e1'}`,
                      borderRadius: 12,
                      fontSize: 12,
                      boxShadow: '0 10px 30px -10px rgba(0,0,0,0.45)',
                    }}
                  />
                  <Bar
                    dataKey="count"
                    name="可用节点"
                    fill="url(#subhubBarGrad)"
                    radius={[0, 8, 8, 0]}
                    maxBarSize={20}
                    className="cursor-pointer"
                    onClick={() => onNavigate('subscriptions', 'country')}
                  />
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        {/* Source health Donut + Repo links */}
        <div className="card p-4 sm:p-5 flex flex-col justify-between gap-4">
          <div>
            <div className="flex items-center justify-between mb-2">
              <h2 className="text-sm font-bold">上游源健康度</h2>
              <span className="text-[11px] font-mono text-[var(--fg-subtle)]">{totals.sourcesTotal} 源</span>
            </div>

            <div className="relative h-[170px] w-full">
              {sourcePie.length === 0 ? (
                <div className="flex h-full items-center justify-center rounded-xl border border-dashed border-[var(--border)] text-xs text-[var(--fg-subtle)]">
                  暂无源健康数据
                </div>
              ) : (
                <>
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie
                        data={sourcePie}
                        dataKey="value"
                        nameKey="name"
                        innerRadius={52}
                        outerRadius={74}
                        paddingAngle={4}
                        strokeWidth={0}
                      >
                        {sourcePie.map((entry) => (
                          <Cell key={entry.name} fill={entry.color} />
                        ))}
                      </Pie>
                      <Tooltip
                        contentStyle={{
                          background: dark ? '#0d1322' : '#ffffff',
                          border: `1px solid ${dark ? 'rgba(56,189,248,0.3)' : '#cbd5e1'}`,
                          borderRadius: 10,
                          fontSize: 12,
                        }}
                      />
                    </PieChart>
                  </ResponsiveContainer>
                  <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
                    <span className="font-mono text-2xl font-bold tabular-nums text-[var(--fg)]">{healthPct}%</span>
                    <span className="text-[10px] text-[var(--fg-subtle)]">在线率</span>
                  </div>
                </>
              )}
            </div>

            <div className="flex items-center justify-center gap-4 text-xs mt-1">
              <span className="flex items-center gap-1.5 text-[var(--fg-muted)]">
                <span className="h-2.5 w-2.5 rounded-full bg-[var(--ok)]" />
                正常 {totals.sourcesOk}
              </span>
              <span className="flex items-center gap-1.5 text-[var(--fg-muted)]">
                <span className="h-2.5 w-2.5 rounded-full bg-[var(--bad)]" />
                异常 {totals.sourcesFailed}
              </span>
            </div>
          </div>

          <div className="space-y-2 border-t border-[var(--border)] pt-3">
            {[
              { name: '采集器原始池', metric: `${pnh.rawCount.toLocaleString()} 条`, href: REPO_LINKS.freesub },
              { name: 'airport/ 机场池', metric: `${aggregator.subscribes} 订阅`, href: REPO_LINKS.aggregator },
              { name: 'FreeProxy-sub', metric: `${totals.nodes.toLocaleString()} 存活`, href: REPO_LINKS.freesub },
            ].map((repo) => (
              <a
                key={repo.name}
                href={repo.href}
                target="_blank"
                rel="noreferrer"
                className="flex items-center justify-between gap-2 rounded-lg border border-[var(--border)] bg-[var(--surface-muted)] hover:border-[var(--border-strong)] px-3 py-2 text-xs transition-colors"
              >
                <span className="flex items-center gap-1.5 font-medium truncate">
                  <CheckCircle2 className="h-3.5 w-3.5 text-[var(--ok)] shrink-0" />
                  {repo.name}
                </span>
                <span className="flex items-center gap-1 font-mono text-[11px] text-[var(--fg-subtle)] shrink-0">
                  {repo.metric}
                  <ExternalLink className="h-3 w-3" />
                </span>
              </a>
            ))}
          </div>
        </div>
      </section>
    </div>
  )
}
