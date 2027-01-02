import { useEffect, useMemo, useRef, useState } from 'react'
import { ArrowUpDown, Loader2, Lock, Search, Unlock } from 'lucide-react'
import { fetchPool } from '../lib/api'
import type { PoolResponse, PoolTab, SummaryData } from '../types'
import { SpotlightCard } from './SpotlightCard'

interface SourcesViewProps {
  data: SummaryData
  subKey: string
  onSubKeyChange: (next: string) => void
}

const POOL_TABS: Array<{ id: PoolTab; label: string; countKey: keyof SummaryData['aggregator']; color: string }> = [
  { id: 'valid', label: '有效机场', countKey: 'validDomains', color: 'var(--ok)' },
  { id: 'domains', label: '活跃待检池', countKey: 'domains', color: 'var(--cyan)' },
  { id: 'blocked', label: '14天冷却', countKey: 'blocked', color: 'var(--warn)' },
  { id: 'subscribes', label: '健康订阅 (脱敏)', countKey: 'subscribes', color: 'var(--violet)' },
]

export function SourcesView({ data, subKey: globalSubKey, onSubKeyChange }: SourcesViewProps) {
  const [section, setSection] = useState<'aggregator' | 'health'>('aggregator')
  const [poolTab, setPoolTab] = useState<PoolTab>('valid')
  const [poolData, setPoolData] = useState<PoolResponse | null>(null)
  const [poolError, setPoolError] = useState<string | null>(null)
  const [reloadTick, setReloadTick] = useState(0)
  const [loading, setLoading] = useState(false)
  const [query, setQuery] = useState('')
  const [subKey, setSubKey] = useState(globalSubKey)
  const [sortBy, setSortBy] = useState<'count' | 'elapsed' | 'status'>('count')
  const [onlyFailed, setOnlyFailed] = useState(false)
  const lastPoolTabRef = useRef<PoolTab | null>(null)

  useEffect(() => {
    setSubKey(globalSubKey)
  }, [globalSubKey])

  useEffect(() => {
    if (section !== 'aggregator') return
    let alive = true
    setLoading(true)
    setPoolError(null)
    if (lastPoolTabRef.current !== poolTab) {
      setPoolData(null)
      lastPoolTabRef.current = poolTab
    }
    fetchPool(poolTab, poolTab === 'subscribes' ? globalSubKey : '')
      .then((res) => {
        if (alive) setPoolData(res)
      })
      .catch((err) => {
        if (alive) setPoolError(String(err))
      })
      .finally(() => {
        if (alive) setLoading(false)
      })
    return () => {
      alive = false
    }
  }, [poolTab, section, globalSubKey, reloadTick, data?.updatedAt])

  const filteredPool = useMemo(() => {
    const q = query.trim().toLowerCase()
    return (poolData?.items || []).filter(
      (it) => !q || String(it.value ?? '').toLowerCase().includes(q) || String(it.meta ?? '').toLowerCase().includes(q),
    )
  }, [poolData, query])

  const validSources = useMemo(
    () => (data.sources || []).filter((s) => Boolean(s) && typeof s === 'object'),
    [data.sources],
  )

  const sortedSources = useMemo(() => {
    const q = query.trim().toLowerCase()
    return [...validSources]
      .filter((s) => {
        if (onlyFailed && s.ok) return false
        if (!q) return true
        return String(s.url ?? '').toLowerCase().includes(q) || String(s.error ?? '').toLowerCase().includes(q)
      })
      .sort((a, b) => {
        if (sortBy === 'elapsed') return Number(b.elapsed_ms || 0) - Number(a.elapsed_ms || 0)
        if (sortBy === 'status') return Number(a.ok) - Number(b.ok)
        return Number(b.raw_count || 0) - Number(a.raw_count || 0)
      })
  }, [validSources, onlyFailed, query, sortBy])

  const maxElapsed = useMemo(() => Math.max(500, ...validSources.map((s) => Number(s.elapsed_ms) || 0)), [validSources])
  const poolMax = Math.max(1, data.aggregator.domains, data.aggregator.blocked, data.aggregator.subscribes, data.aggregator.validDomains)
  const unlocked = poolData?.tab === 'subscribes' && poolData.masked === false && Boolean(globalSubKey)

  return (
    <div className="space-y-5 fade-in">
      {/* Pool funnel strip */}
      <section className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        {POOL_TABS.map((t) => {
          const val = data.aggregator[t.countKey]
          const pct = Math.max(6, Math.min(100, Math.round((val / poolMax) * 100)))
          const active = section === 'aggregator' && poolTab === t.id
          return (
            <SpotlightCard
              key={t.id}
              role="button"
              tabIndex={0}
              onClick={() => {
                setSection('aggregator')
                setPoolTab(t.id)
                setQuery('')
              }}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault()
                  setSection('aggregator')
                  setPoolTab(t.id)
                  setQuery('')
                }
              }}
              className={`p-3.5 sm:p-4 cursor-pointer ${active ? 'border-[var(--border-strong)] bg-[var(--primary-soft)]/40' : ''}`}
            >
              <div className="flex items-center justify-between gap-2 text-xs text-[var(--fg-subtle)]">
                <span className="truncate">{t.label}</span>
                <span className="h-2 w-2 rounded-full shrink-0" style={{ backgroundColor: t.color }} />
              </div>
              <div className="mt-1.5 font-mono text-2xl font-bold tabular-nums">{val}</div>
              <div className="mt-2 h-1 w-full rounded-full bg-[var(--surface-muted)] overflow-hidden">
                <div className="h-full rounded-full" style={{ width: `${pct}%`, backgroundColor: t.color }} />
              </div>
            </SpotlightCard>
          )
        })}
      </section>

      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="inline-flex rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] p-1">
          <button
            type="button"
            onClick={() => {
              setSection('aggregator')
              setQuery('')
            }}
            className={`control-btn px-3 py-1.5 text-xs font-medium cursor-pointer ${
              section === 'aggregator' ? 'bg-[var(--surface-solid)] text-[var(--fg)] shadow-sm' : 'text-[var(--fg-subtle)]'
            }`}
          >
            airport/ 域名池
          </button>
          <button
            type="button"
            onClick={() => {
              setSection('health')
              setQuery('')
            }}
            className={`control-btn px-3 py-1.5 text-xs font-medium cursor-pointer ${
              section === 'health' ? 'bg-[var(--surface-solid)] text-[var(--fg)] shadow-sm' : 'text-[var(--fg-subtle)]'
            }`}
          >
            上游源体检 ({data.totals.sourcesOk}/{data.totals.sourcesTotal})
          </button>
        </div>

        <div className="relative w-full sm:w-72">
          <Search className="h-4 w-4 text-[var(--cyan)] absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={section === 'aggregator' ? '筛选域名或日期…' : '筛选源 URL 或错误…'}
            className="w-full rounded-xl border border-[var(--border)] bg-[var(--surface)] pl-9 pr-3 py-1.5 text-sm focus:outline-none focus:border-[var(--cyan)]"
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
                      ? 'bg-[var(--surface-solid)] text-[var(--cyan)] border border-[var(--border-strong)]'
                      : 'text-[var(--fg-muted)] hover:text-[var(--fg)]'
                  }`}
                >
                  <span>{t.label}</span>
                  <span className="font-mono tabular-nums text-[11px] opacity-80">{data.aggregator[t.countKey]}</span>
                </button>
              ))}
            </div>
            {poolTab === 'subscribes' &&
              (data.keyProtected ? (
                <form
                  onSubmit={(e) => {
                    e.preventDefault()
                    onSubKeyChange(subKey.trim())
                  }}
                  className="flex flex-wrap items-center gap-2 text-[11px]"
                >
                  <span className={`inline-flex items-center gap-1 ${unlocked ? 'text-[var(--ok)]' : 'text-[var(--warn)]'}`}>
                    {unlocked ? <Unlock className="h-3 w-3" /> : <Lock className="h-3 w-3" />}
                    {unlocked ? '已解锁 (经网关校验)' : '默认脱敏，输入 SUB_KEY 解锁网关视图'}
                  </span>
                  <input
                    type="password"
                    value={subKey}
                    onChange={(e) => setSubKey(e.target.value)}
                    placeholder="SUB_KEY"
                    className="w-28 rounded-lg border border-[var(--border)] bg-[var(--surface-solid)] px-2 py-0.5 text-[11px] focus:outline-none focus:border-[var(--cyan)]"
                  />
                  <button
                    type="submit"
                    className="control-btn px-2.5 py-0.5 border border-[var(--border)] bg-[var(--surface-solid)] text-[var(--fg)] hover:border-[var(--cyan)] cursor-pointer"
                  >
                    解锁
                  </button>
                </form>
              ) : (
                <span className="inline-flex items-center gap-1 text-[11px] text-[var(--fg-subtle)]">
                  <Lock className="h-3 w-3" />
                  未配置 SUB_KEY，完整链接不可解锁
                </span>
              ))}
          </div>

          {poolData?.truncated && (
            <div className="px-4 py-2 text-[11px] text-[var(--warn)] border-b border-[var(--border)] bg-[var(--warn-soft)]">
              仅展示前 {poolData.shown ?? poolData.items.length} 条，共 {poolData.total} 条；搜索仅覆盖已展示部分。
            </div>
          )}

          {loading && !poolData ? (
            <div className="py-12 flex items-center justify-center gap-2 text-xs text-[var(--fg-subtle)]">
              <Loader2 className="h-4 w-4 animate-spin text-[var(--cyan)]" /> 正在读取池子列表…
            </div>
          ) : poolError && !poolData ? (
            <div className="py-10 flex flex-col items-center justify-center gap-3 text-xs text-[var(--bad)]">
              <span>加载失败：{poolError}</span>
              <button
                type="button"
                onClick={() => setReloadTick((v) => v + 1)}
                className="control-btn px-3 py-1 border border-[var(--border)] bg-[var(--surface-solid)] text-[var(--fg)] hover:border-[var(--cyan)] cursor-pointer"
              >
                重试
              </button>
            </div>
          ) : (
            <div className="relative">
              {(loading || poolError) && (
                <div className="px-4 py-1.5 text-[11px] border-b border-[var(--border)] bg-[var(--surface-muted)] flex items-center justify-between gap-2">
                  {loading ? (
                    <span className="inline-flex items-center gap-1.5 text-[var(--fg-subtle)]">
                      <Loader2 className="h-3 w-3 animate-spin text-[var(--cyan)]" /> 正在更新列表…
                    </span>
                  ) : (
                    <>
                      <span className="text-[var(--bad)] truncate">刷新失败：{poolError}</span>
                      <button
                        type="button"
                        onClick={() => setReloadTick((v) => v + 1)}
                        className="control-btn px-2 py-0.5 border border-[var(--border)] bg-[var(--surface-solid)] text-[var(--fg)] hover:border-[var(--cyan)] cursor-pointer shrink-0"
                      >
                        重试
                      </button>
                    </>
                  )}
                </div>
              )}
              <div className={`overflow-x-auto max-h-[520px] overflow-y-auto transition-opacity ${loading ? 'opacity-65' : ''}`}>
                <table className="w-full text-left border-collapse">
                  <tbody className="divide-y divide-[var(--border)] text-xs">
                    {filteredPool.length === 0 ? (
                      <tr>
                        <td className="py-10 text-center text-[var(--fg-subtle)]">暂无匹配记录</td>
                      </tr>
                    ) : (
                      filteredPool.map((item, idx) => (
                        <tr key={`${item.value}-${idx}`} className="hover:bg-[var(--surface-hover)] transition-colors">
                          <td className="py-2.5 px-4 font-mono text-[var(--fg)] break-all">{item.value}</td>
                          <td className="py-2.5 px-4 text-right whitespace-nowrap text-[var(--fg-subtle)]">{item.meta}</td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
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
                className="accent-[var(--cyan)]"
              />
              仅看异常源 ({data.totals.sourcesFailed})
            </label>
            <div className="inline-flex items-center gap-1.5 text-xs">
              <ArrowUpDown className="h-3.5 w-3.5 text-[var(--fg-subtle)]" />
              {(
                [
                  ['count', '按节点数'],
                  ['elapsed', '按耗时'],
                  ['status', '异常优先'],
                ] as const
              ).map(([s, label]) => (
                <button
                  key={s}
                  type="button"
                  onClick={() => setSortBy(s)}
                  className={`control-btn px-2 py-1 cursor-pointer ${
                    sortBy === s ? 'bg-[var(--surface-solid)] text-[var(--cyan)] border border-[var(--border-strong)]' : 'text-[var(--fg-subtle)]'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          {data.sourcesTruncated && (
            <div className="px-4 py-2 text-[11px] text-[var(--warn)] border-b border-[var(--border)] bg-[var(--warn-soft)]">
              仅展示前 {data.sources.length} 条源（共 {data.totals.sourcesTotal} 条），搜索仅覆盖已展示部分。
            </div>
          )}

          <div className="overflow-x-auto max-h-[520px] overflow-y-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead className="sticky top-0 bg-[var(--surface-solid)] border-b border-[var(--border)] text-[11px] uppercase tracking-wider text-[var(--fg-subtle)] z-10">
                <tr>
                  <th className="py-2.5 px-4">源标识</th>
                  <th className="py-2.5 px-4">状态</th>
                  <th className="py-2.5 px-4 text-right">原始节点</th>
                  <th className="py-2.5 px-4 w-36 text-right">耗时</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border)]">
                {sortedSources.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="py-10 text-center text-[var(--fg-subtle)]">
                      暂无匹配的源记录
                    </td>
                  </tr>
                ) : (
                  sortedSources.map((s, idx) => {
                  const urlText = String(s.url ?? '')
                  const errorText = String(s.error ?? '')
                  const elapsed = Number(s.elapsed_ms) || 0
                  const rawCount = Number(s.raw_count)
                  const latPct = Math.max(4, Math.min(100, Math.round((elapsed / maxElapsed) * 100)))
                  const latColor = elapsed > 8000 ? 'var(--bad)' : elapsed > 3000 ? 'var(--warn)' : 'var(--ok)'
                  return (
                    <tr key={`${urlText}-${idx}`} className="hover:bg-[var(--surface-hover)] transition-colors">
                      <td className="py-2.5 px-4 font-mono max-w-[360px] truncate" title={urlText}>
                        {urlText || '—'}
                      </td>
                      <td className="py-2.5 px-4 whitespace-nowrap">
                        {s.ok ? (
                          <span className="inline-flex rounded-full bg-[var(--ok-soft)] text-[var(--ok)] px-2 py-0.5 font-medium">
                            HTTP {s.status_code || 200}
                          </span>
                        ) : (
                          <span className="inline-flex rounded-full bg-[var(--bad-soft)] text-[var(--bad)] px-2 py-0.5 font-medium">
                            {errorText || `HTTP ${s.status_code || '?'}`}
                          </span>
                        )}
                      </td>
                      <td className="py-2.5 px-4 text-right font-mono tabular-nums font-medium">
                        {(Number.isFinite(rawCount) ? rawCount : 0).toLocaleString()}
                      </td>
                      <td className="py-2.5 px-4">
                        <div className="flex items-center justify-end gap-2">
                          <span className="font-mono tabular-nums text-[var(--fg-subtle)]">{elapsed}ms</span>
                          <div className="hidden sm:block h-1.5 w-12 rounded-full bg-[var(--surface-muted)] overflow-hidden">
                            <div className="h-full rounded-full" style={{ width: `${latPct}%`, backgroundColor: latColor }} />
                          </div>
                        </div>
                      </td>
                    </tr>
                  )
                }))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  )
}
