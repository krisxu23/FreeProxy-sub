import { useEffect, useMemo, useState } from 'react'
import { ArrowUpDown, Loader2, Lock, Search } from 'lucide-react'
import { fetchPool } from '../lib/api'
import type { PoolResponse, PoolTab, SummaryData } from '../types'

interface SourcesViewProps {
  data: SummaryData
}

const POOL_TABS: Array<{ id: PoolTab; label: string; countKey: keyof SummaryData['aggregator'] }> = [
  { id: 'valid', label: '有效机场', countKey: 'validDomains' },
  { id: 'domains', label: '活跃待检池', countKey: 'domains' },
  { id: 'blocked', label: '14天冷却', countKey: 'blocked' },
  { id: 'subscribes', label: '健康订阅 (脱敏)', countKey: 'subscribes' },
]

export function SourcesView({ data }: SourcesViewProps) {
  const [section, setSection] = useState<'aggregator' | 'health'>('aggregator')
  const [poolTab, setPoolTab] = useState<PoolTab>('valid')
  const [poolData, setPoolData] = useState<PoolResponse | null>(null)
  const [loading, setLoading] = useState(false)
  const [query, setQuery] = useState('')
  const [subKey, setSubKey] = useState('')
  const [appliedKey, setAppliedKey] = useState('')
  const [sortBy, setSortBy] = useState<'count' | 'elapsed' | 'status'>('count')
  const [onlyFailed, setOnlyFailed] = useState(false)

  useEffect(() => {
    if (section !== 'aggregator') return
    let alive = true
    setLoading(true)
    fetchPool(poolTab, poolTab === 'subscribes' ? appliedKey : '')
      .then((res) => {
        if (alive) setPoolData(res)
      })
      .catch(() => {
        if (alive) setPoolData({ tab: poolTab, total: 0, items: [], keyProtected: false })
      })
      .finally(() => {
        if (alive) setLoading(false)
      })
    return () => {
      alive = false
    }
  }, [poolTab, section, appliedKey])

  const filteredPool = useMemo(() => {
    const q = query.trim().toLowerCase()
    return (poolData?.items || []).filter((it) => !q || it.value.toLowerCase().includes(q) || (it.meta || '').toLowerCase().includes(q))
  }, [poolData, query])

  const sortedSources = useMemo(() => {
    const q = query.trim().toLowerCase()
    return [...(data.sources || [])]
      .filter((s) => (!onlyFailed || !s.ok) && (!q || s.url.toLowerCase().includes(q) || (s.error || '').toLowerCase().includes(q)))
      .sort((a, b) => {
        if (sortBy === 'elapsed') return (b.elapsed_ms || 0) - (a.elapsed_ms || 0)
        if (sortBy === 'status') return Number(a.ok) - Number(b.ok)
        return (b.raw_count || 0) - (a.raw_count || 0)
      })
  }, [data.sources, onlyFailed, query, sortBy])

  return (
    <div className="space-y-5 fade-in">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="inline-flex rounded-md border border-[var(--border)] bg-[var(--surface-muted)] p-0.5">
          <button
            type="button"
            onClick={() => {
              setSection('aggregator')
              setQuery('')
            }}
            className={`control-btn px-3 py-1.5 text-xs font-medium cursor-pointer ${
              section === 'aggregator' ? 'bg-[var(--surface)] text-[var(--fg)] shadow-xs' : 'text-[var(--fg-subtle)]'
            }`}
          >
            Aggregator 机场池
          </button>
          <button
            type="button"
            onClick={() => {
              setSection('health')
              setQuery('')
            }}
            className={`control-btn px-3 py-1.5 text-xs font-medium cursor-pointer ${
              section === 'health' ? 'bg-[var(--surface)] text-[var(--fg)] shadow-xs' : 'text-[var(--fg-subtle)]'
            }`}
          >
            上游源健康度 ({data.totals.sourcesOk}/{data.totals.sourcesTotal})
          </button>
        </div>

        <div className="relative w-full sm:w-72">
          <Search className="h-4 w-4 text-[var(--fg-subtle)] absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={section === 'aggregator' ? '筛选域名或日期...' : '筛选源 URL 或错误...'}
            className="w-full rounded-md border border-[var(--border)] bg-[var(--surface)] pl-9 pr-3 py-1.5 text-sm focus:outline-none focus:border-[var(--primary)]"
          />
        </div>
      </div>

      {section === 'aggregator' ? (
        <div className="card overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-2 p-3 border-b border-[var(--border)] bg-[var(--surface-muted)]">
            <div className="flex flex-wrap gap-1.5">
              {POOL_TABS.map((t) => (
                <button
                  key={t.id}
                  type="button"
                  onClick={() => setPoolTab(t.id)}
                  className={`control-btn px-2.5 py-1 text-xs font-medium cursor-pointer flex items-center gap-1.5 ${
                    poolTab === t.id
                      ? 'bg-[var(--surface)] text-[var(--primary)] border border-[var(--border)]'
                      : 'text-[var(--fg-muted)] hover:text-[var(--fg)]'
                  }`}
                >
                  <span>{t.label}</span>
                  <span className="font-mono tabular-nums text-[11px] opacity-80">{data.aggregator[t.countKey]}</span>
                </button>
              ))}
            </div>
            {poolTab === 'subscribes' && (
              <form
                onSubmit={(e) => {
                  e.preventDefault()
                  setAppliedKey(subKey.trim())
                }}
                className="flex flex-wrap items-center gap-2 text-[11px]"
              >
                <span className="inline-flex items-center gap-1 text-[var(--warn)]">
                  <Lock className="h-3 w-3" /> {poolData?.keyProtected === false && appliedKey ? '已解锁 (经网关校验)' : '默认脱敏，输入 SUB_KEY 解锁网关视图'}
                </span>
                <input
                  type="password"
                  value={subKey}
                  onChange={(e) => setSubKey(e.target.value)}
                  placeholder="SUB_KEY"
                  className="w-28 rounded border border-[var(--border)] bg-[var(--surface)] px-2 py-0.5 text-[11px] focus:outline-none focus:border-[var(--primary)]"
                />
                <button
                  type="submit"
                  className="control-btn px-2 py-0.5 border border-[var(--border)] bg-[var(--surface)] text-[var(--fg)] cursor-pointer"
                >
                  解锁
                </button>
              </form>
            )}
          </div>

          {loading ? (
            <div className="py-12 flex items-center justify-center gap-2 text-xs text-[var(--fg-subtle)]">
              <Loader2 className="h-4 w-4 animate-spin" /> 正在读取池子列表…
            </div>
          ) : (
            <div className="overflow-x-auto max-h-[520px] overflow-y-auto">
              <table className="w-full text-left border-collapse">
                <tbody className="divide-y divide-[var(--border)] text-xs">
                  {filteredPool.length === 0 ? (
                    <tr>
                      <td className="py-10 text-center text-[var(--fg-subtle)]">暂无匹配记录</td>
                    </tr>
                  ) : (
                    filteredPool.map((item, idx) => (
                      <tr key={`${item.value}-${idx}`} className="hover:bg-[var(--surface-hover)]">
                        <td className="py-2.5 px-4 font-mono text-[var(--fg)] break-all">{item.value}</td>
                        <td className="py-2.5 px-4 text-right whitespace-nowrap text-[var(--fg-subtle)]">{item.meta}</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          )}
        </div>
      ) : (
        <div className="card overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-2 p-3 border-b border-[var(--border)] bg-[var(--surface-muted)]">
            <label className="inline-flex items-center gap-2 text-xs text-[var(--fg-muted)] cursor-pointer">
              <input
                type="checkbox"
                checked={onlyFailed}
                onChange={(e) => setOnlyFailed(e.target.checked)}
                className="accent-[var(--primary)]"
              />
              仅看失败源 ({data.totals.sourcesFailed})
            </label>
            <div className="inline-flex items-center gap-1.5 text-xs">
              <ArrowUpDown className="h-3.5 w-3.5 text-[var(--fg-subtle)]" />
              {(
                [
                  ['count', '按节点数'],
                  ['elapsed', '按耗时'],
                  ['status', '失败优先'],
                ] as const
              ).map(([s, label]) => (
                <button
                  key={s}
                  type="button"
                  onClick={() => setSortBy(s)}
                  className={`control-btn px-2 py-1 cursor-pointer ${
                    sortBy === s ? 'bg-[var(--surface)] text-[var(--primary)] border border-[var(--border)]' : 'text-[var(--fg-subtle)]'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          <div className="overflow-x-auto max-h-[520px] overflow-y-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead className="sticky top-0 bg-[var(--surface-muted)] border-b border-[var(--border)] text-[11px] text-[var(--fg-subtle)]">
                <tr>
                  <th className="py-2.5 px-4">源标识</th>
                  <th className="py-2.5 px-4">状态</th>
                  <th className="py-2.5 px-4 text-right">原始节点</th>
                  <th className="py-2.5 px-4 text-right">耗时</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border)]">
                {sortedSources.map((s, idx) => (
                  <tr key={`${s.url}-${idx}`} className="hover:bg-[var(--surface-hover)]">
                    <td className="py-2.5 px-4 font-mono max-w-[360px] truncate" title={s.url}>
                      {s.url}
                    </td>
                    <td className="py-2.5 px-4 whitespace-nowrap">
                      {s.ok ? (
                        <span className="inline-flex rounded-full bg-[var(--ok-soft)] text-[var(--ok)] px-2 py-0.5 font-medium">
                          HTTP {s.status_code || 200}
                        </span>
                      ) : (
                        <span className="inline-flex rounded-full bg-[var(--bad-soft)] text-[var(--bad)] px-2 py-0.5 font-medium">
                          {s.error || `HTTP ${s.status_code || '?'}`}
                        </span>
                      )}
                    </td>
                    <td className="py-2.5 px-4 text-right font-mono tabular-nums">{s.raw_count.toLocaleString()}</td>
                    <td className="py-2.5 px-4 text-right font-mono tabular-nums text-[var(--fg-subtle)]">{s.elapsed_ms} ms</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  )
}
