import { useEffect, useMemo, useRef, useState } from 'react'
import { Check, Copy, Eye, QrCode, Search, Sparkles } from 'lucide-react'
import { toast } from 'sonner'
import { copyText } from '../lib/clipboard'
import { buildSubUrl, redactUrlSecrets } from '../lib/constants'
import type { LinkMode, RegionRow, SubCategory, SubFormat, SummaryData } from '../types'

interface SubscriptionsViewProps {
  data: SummaryData
  initialTab?: SubCategory
  linkMode: LinkMode
  subKey: string
  onLinkModeChange: (mode: LinkMode) => void
  onOpenQr: (title: string, url: string) => void
  onOpenPreview: (title: string, yamlPath: string) => void
}

const TABS = [
  { id: 'all', label: '总订阅' },
  { id: 'residential', label: '家宽专区' },
  { id: 'socks-https', label: 'HTTPS/SOCKS5' },
  { id: 'airport', label: '机场专线' },
  { id: 'country', label: '全部国家' },
] as const

export function SubscriptionsView({
  data,
  initialTab = 'residential',
  linkMode,
  subKey,
  onLinkModeChange,
  onOpenQr,
  onOpenPreview,
}: SubscriptionsViewProps) {
  const [tab, setTab] = useState<SubCategory>(initialTab)
  const [format, setFormat] = useState<SubFormat>('yaml')
  const [query, setQuery] = useState('')
  const [copiedId, setCopiedId] = useState<string | null>(null)
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null)

  useEffect(() => () => {
    if (copyTimerRef.current) clearTimeout(copyTimerRef.current)
  }, [])

  const rows: Array<{ category: SubCategory; row: RegionRow | null; title: string; count: number; yamlPath: string; pinned?: boolean }> = useMemo(() => {
    const q = query.trim().toLowerCase()
    if (tab === 'all') {
      const resAll = data.tables.residential.find((r) => r.code === 'ALL')
      const shAll = data.tables.socksHttps?.find((r) => r.code === 'ALL')
      const airAll = data.tables.airport.find((r) => r.code === 'ALL')
      return [
        {
          category: 'all',
          row: null,
          title: '🚀 全部测活节点总池',
          count: data.totals.nodes,
          yamlPath: 'clash.yaml',
          pinned: true,
        },
        ...(resAll
          ? [
              {
                category: 'residential' as const,
                row: resAll,
                title: '🏠 全部家宽合计',
                count: data.totals.residential,
                yamlPath: 'residential-clash.yaml',
                pinned: true,
              },
            ]
          : []),
        ...(shAll
          ? [
              {
                category: 'socks-https' as const,
                row: shAll,
                title: '🔌 HTTPS / SOCKS5 代理',
                count: data.totals.socksHttps,
                yamlPath: shAll.yamlPath || 'socks-https-clash.yaml',
                pinned: true,
              },
            ]
          : []),
        ...(airAll
          ? [
              {
                category: 'airport' as const,
                row: airAll,
                title: '🛫 全部机场合计',
                count: data.totals.airport,
                yamlPath: 'airport-clash.yaml',
                pinned: true,
              },
            ]
          : []),
      ]
    }
    const list = tab === 'socks-https' ? data.tables.socksHttps || [] : data.tables[tab] || []
    return list
      .filter((r) => tab === 'socks-https' || !q || r.label.toLowerCase().includes(q) || r.code.toLowerCase().includes(q))
      .map((r) => ({
        category: tab,
        row: r,
        title: `${r.flag} ${r.label}`,
        count: r.count,
        yamlPath: r.yamlPath,
        pinned: r.code === 'ALL',
      }))
  }, [data, query, tab])

  const rowsWithUrl = useMemo(
    () =>
      rows.map((item) => ({
        ...item,
        url: buildSubUrl(item.category, item.row, format, linkMode, subKey),
      })),
    [rows, format, linkMode, subKey],
  )

  const maxCount = useMemo(() => {
    const nonPinned = rows.filter((r) => !r.pinned)
    const source = nonPinned.length > 0 ? nonPinned : rows
    return Math.max(1, ...source.map((r) => r.count))
  }, [rows])

  const copyRow = async (item: (typeof rowsWithUrl)[number], key: string) => {
    const url = item.url
    if (!url) {
      toast.error('订阅链接暂不可用，请稍后重试')
      return
    }
    const ok = await copyText(url)
    if (!ok) return
    setCopiedId(key)
    toast.success(`已复制「${item.title}」`, { description: redactUrlSecrets(url) })
    if (copyTimerRef.current) clearTimeout(copyTimerRef.current)
    copyTimerRef.current = setTimeout(() => setCopiedId((cur) => (cur === key ? null : cur)), 1600)
  }

  return (
    <div className="space-y-5 fade-in">
      <div className="card p-4 flex flex-col gap-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="inline-flex flex-wrap rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] p-1">
            {TABS.map((t) => (
              <button
                key={t.id}
                type="button"
                onClick={() => setTab(t.id)}
                className={`control-btn px-3 py-1.5 text-xs font-medium cursor-pointer ${
                  tab === t.id
                    ? 'bg-[var(--surface-solid)] text-[var(--fg)] shadow-sm'
                    : 'text-[var(--fg-subtle)] hover:text-[var(--fg)]'
                }`}
              >
                {t.label}
              </button>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="inline-flex rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] p-1">
              {(
                [
                  ['yaml', 'Clash YAML'],
                  ['txt', 'Base64 TXT'],
                ] as const
              ).map(([f, label]) => (
                <button
                  key={f}
                  type="button"
                  onClick={() => setFormat(f)}
                  className={`control-btn px-2.5 py-1 text-xs font-medium cursor-pointer ${
                    format === f
                      ? 'bg-[var(--surface-solid)] text-[var(--fg)] shadow-sm'
                      : 'text-[var(--fg-subtle)] hover:text-[var(--fg)]'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>

            <div className="inline-flex rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] p-1">
              {(
                [
                  ['gateway', 'CF 短链'],
                  ['cdn', 'CDN'],
                  ['raw', 'Raw'],
                ] as const
              ).map(([m, label]) => (
                <button
                  key={m}
                  type="button"
                  onClick={() => onLinkModeChange(m)}
                  className={`control-btn px-2.5 py-1 text-xs font-medium cursor-pointer ${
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
        </div>

        {tab !== 'all' && tab !== 'socks-https' && (
          <div className="relative">
            <Search className="h-4 w-4 text-[var(--cyan)] absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="search"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="筛选地区（如 台湾 / TW / JP / US）"
              className="w-full rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] pl-9 pr-3 py-2 text-sm focus:outline-none focus:border-[var(--cyan)]"
            />
          </div>
        )}
      </div>

      {tab === 'all' ? (
        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
          {rowsWithUrl.map((item) => {
            const key = `${item.category}-${item.row?.code || 'ALL'}`
            const url = item.url
            const isCopied = copiedId === key
            return (
              <div key={key} className="hero-surface p-5 flex flex-col justify-between gap-4">
                <div className="space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-1 rounded-full bg-[var(--cyan-soft)] text-[var(--cyan)] px-2.5 py-0.5 text-[10px] font-semibold">
                      <Sparkles className="h-3 w-3" /> 置顶总池
                    </span>
                    <span className="font-mono text-[11px] uppercase text-[var(--fg-subtle)]">{format}</span>
                  </div>
                  <h3 className="text-base font-bold">{item.title}</h3>
                  <div className="font-mono text-3xl font-extrabold text-gradient tabular-nums">
                    {item.count.toLocaleString()}
                  </div>
                  <div className="rounded-lg border border-[var(--border)] bg-[var(--surface-muted)] px-2.5 py-1.5 font-mono text-[11px] text-[var(--fg-subtle)] truncate">
                    {url || '暂不可用'}
                  </div>
                </div>

                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => copyRow(item, key)}
                    disabled={!url}
                    className="control-btn btn-primary-glow flex-1 inline-flex items-center justify-center gap-1.5 py-2 text-xs font-semibold cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
                  >
                    {isCopied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                    <span>{isCopied ? '已复制' : `复制 ${format.toUpperCase()}`}</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => onOpenQr(item.title, url)}
                    disabled={!url}
                    aria-label={`二维码 ${item.title}`}
                    className="control-btn p-2 border border-[var(--border)] bg-[var(--surface-solid)] text-[var(--fg-muted)] hover:border-[var(--border-strong)] cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
                  >
                    <QrCode className="h-4 w-4" />
                  </button>
                  <button
                    type="button"
                    onClick={() => onOpenPreview(item.title, item.yamlPath)}
                    disabled={!item.yamlPath}
                    aria-label={`预览 ${item.title}`}
                    className="control-btn p-2 border border-[var(--border)] bg-[var(--surface-solid)] text-[var(--fg-muted)] hover:border-[var(--border-strong)] cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
                  >
                    <Eye className="h-4 w-4" />
                  </button>
                </div>
              </div>
            )
          })}
        </div>
      ) : (
        <div className="card overflow-hidden">
          {/* Mobile card list (no horizontal clipping at 390px) */}
          <div className="md:hidden divide-y divide-[var(--border)]">
            {rowsWithUrl.length === 0 ? (
              <div className="py-10 text-center text-xs text-[var(--fg-subtle)]">
                {tab === 'socks-https' ? '当前暂无 HTTPS / SOCKS5 代理订阅数据' : '未找到匹配的地区订阅'}
              </div>
            ) : (
              rowsWithUrl.map((item) => {
                const key = `m-${item.category}-${item.row?.code || 'ALL'}-${item.title}`
                const url = item.url
                const isCopied = copiedId === key
                return (
                  <div
                    key={key}
                    className={`p-3.5 space-y-2.5 ${item.pinned ? 'bg-[var(--cyan-soft)]/50' : ''}`}
                  >
                    <div className="flex items-center justify-between gap-2 min-w-0">
                      <div className="flex items-center gap-1.5 min-w-0">
                        <span className="text-sm font-semibold truncate">{item.title}</span>
                        {item.pinned && (
                          <span className="shrink-0 inline-flex rounded-full bg-[var(--cyan-soft)] px-2 py-0.5 text-[10px] font-semibold text-[var(--cyan)]">
                            置顶
                          </span>
                        )}
                      </div>
                      <span className="shrink-0 font-mono tabular-nums text-sm font-bold text-[var(--fg)]">
                        {item.count}
                      </span>
                    </div>
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        onClick={() => copyRow(item, key)}
                        disabled={!url}
                        className="control-btn btn-primary-glow flex-1 inline-flex items-center justify-center gap-1.5 px-3 py-1.5 text-xs font-semibold cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
                      >
                        {isCopied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                        <span>{isCopied ? '已复制' : `复制 ${format.toUpperCase()}`}</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => onOpenQr(item.title, url)}
                        disabled={!url}
                        aria-label={`二维码 ${item.title}`}
                        className="control-btn p-1.5 border border-[var(--border)] bg-[var(--surface-solid)] text-[var(--fg-muted)] cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
                      >
                        <QrCode className="h-4 w-4" />
                      </button>
                      <button
                        type="button"
                        onClick={() => onOpenPreview(item.title, item.yamlPath)}
                        disabled={!item.yamlPath}
                        aria-label={`预览 ${item.title}`}
                        className="control-btn p-1.5 border border-[var(--border)] bg-[var(--surface-solid)] text-[var(--fg-muted)] cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
                      >
                        <Eye className="h-4 w-4" />
                      </button>
                    </div>
                  </div>
                )
              })
            )}
          </div>

          {/* Desktop high-density table with proportion bar */}
          <div className="hidden md:block overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-[var(--border)] bg-[var(--surface-muted)] text-[11px] font-semibold uppercase tracking-wider text-[var(--fg-subtle)]">
                  <th className="py-3 px-4 whitespace-nowrap">地区 / 分组</th>
                  <th className="py-3 px-4 whitespace-nowrap w-44">节点规模</th>
                  <th className="py-3 px-4 whitespace-nowrap">订阅路径 ({format.toUpperCase()})</th>
                  <th className="py-3 px-4 text-right whitespace-nowrap">操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border)] text-sm">
                {rowsWithUrl.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="py-10 text-center text-xs text-[var(--fg-subtle)]">
                      {tab === 'socks-https' ? '当前暂无 HTTPS / SOCKS5 代理订阅数据' : '未找到匹配的地区订阅'}
                    </td>
                  </tr>
                ) : (
                  rowsWithUrl.map((item) => {
                    const key = `${item.category}-${item.row?.code || 'ALL'}-${item.title}`
                    const url = item.url
                    const isCopied = copiedId === key
                    const pct = Math.max(4, Math.min(100, Math.round((item.count / maxCount) * 100)))
                    return (
                      <tr
                        key={key}
                        className={`hover:bg-[var(--surface-hover)] transition-colors ${
                          item.pinned ? 'bg-[var(--cyan-soft)]/40' : ''
                        }`}
                      >
                        <td className="py-3 px-4 font-semibold whitespace-nowrap">
                          <span>{item.title}</span>
                          {item.pinned && (
                            <span className="ml-2 inline-flex rounded-full bg-[var(--cyan-soft)] px-2 py-0.5 text-[10px] font-semibold text-[var(--cyan)]">
                              置顶合计
                            </span>
                          )}
                        </td>
                        <td className="py-3 px-4">
                          <div className="flex items-center gap-2.5">
                            <span className="font-mono tabular-nums font-bold w-11 text-right">{item.count}</span>
                            <div className="h-1.5 flex-1 rounded-full bg-[var(--surface-muted)] overflow-hidden">
                              <div
                                className="h-full rounded-full bg-gradient-to-r from-[var(--cyan)] via-[var(--primary)] to-[var(--violet)]"
                                style={{ width: `${pct}%` }}
                              />
                            </div>
                          </div>
                        </td>
                        <td className="py-3 px-4 max-w-[340px]">
                          <div className="text-[11px] font-mono text-[var(--fg-subtle)] truncate">{url || '暂不可用'}</div>
                        </td>
                        <td className="py-3 px-4 text-right whitespace-nowrap">
                          <div className="inline-flex items-center gap-1.5">
                            <button
                              type="button"
                              onClick={() => copyRow(item, key)}
                              disabled={!url}
                              className="control-btn btn-primary-glow inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-semibold cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
                            >
                              {isCopied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                              <span>{isCopied ? '已复制' : '复制'}</span>
                            </button>
                            <button
                              type="button"
                              onClick={() => onOpenQr(item.title, url)}
                              disabled={!url}
                              aria-label={`二维码 ${item.title}`}
                              className="control-btn p-1.5 border border-[var(--border)] bg-[var(--surface-solid)] text-[var(--fg-muted)] hover:border-[var(--border-strong)] cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
                            >
                              <QrCode className="h-3.5 w-3.5" />
                            </button>
                            <button
                              type="button"
                              onClick={() => onOpenPreview(item.title, item.yamlPath)}
                              disabled={!item.yamlPath}
                              aria-label={`预览 ${item.title}`}
                              className="control-btn p-1.5 border border-[var(--border)] bg-[var(--surface-solid)] text-[var(--fg-muted)] hover:border-[var(--border-strong)] cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
                            >
                              <Eye className="h-3.5 w-3.5" />
                            </button>
                          </div>
                        </td>
                      </tr>
                    )
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  )
}
