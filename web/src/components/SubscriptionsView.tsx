import { useMemo, useState } from 'react'
import { Copy, Eye, QrCode, Search } from 'lucide-react'
import { toast } from 'sonner'
import { buildSubUrl } from '../lib/constants'
import type { LinkMode, RegionRow, SubFormat, SummaryData } from '../types'

interface SubscriptionsViewProps {
  data: SummaryData
  initialTab?: 'all' | 'residential' | 'airport' | 'country'
  linkMode: LinkMode
  onLinkModeChange: (mode: LinkMode) => void
  onOpenQr: (title: string, url: string) => void
  onOpenPreview: (title: string, yamlPath: string) => void
}

const TABS = [
  { id: 'all', label: '总订阅' },
  { id: 'residential', label: '家宽专区' },
  { id: 'airport', label: '机场专线' },
  { id: 'country', label: '全部国家' },
] as const

export function SubscriptionsView({
  data,
  initialTab = 'residential',
  linkMode,
  onLinkModeChange,
  onOpenQr,
  onOpenPreview,
}: SubscriptionsViewProps) {
  const [tab, setTab] = useState<'all' | 'residential' | 'airport' | 'country'>(initialTab)
  const [format, setFormat] = useState<SubFormat>('yaml')
  const [query, setQuery] = useState('')

  const rows: Array<{ category: 'all' | 'residential' | 'airport' | 'country'; row: RegionRow | null; title: string; count: number; yamlPath: string; pinned?: boolean }> = useMemo(() => {
    const q = query.trim().toLowerCase()
    if (tab === 'all') {
      return [
        {
          category: 'all',
          row: null,
          title: '🚀 全部测活节点总池',
          count: data.totals.nodes,
          yamlPath: 'clash.yaml',
          pinned: true,
        },
        ...(data.tables.residential.find((r) => r.code === 'ALL')
          ? [
              {
                category: 'residential' as const,
                row: data.tables.residential.find((r) => r.code === 'ALL')!,
                title: '🌍 全部家宽合计',
                count: data.totals.residential,
                yamlPath: 'residential-clash.yaml',
              },
            ]
          : []),
        ...(data.tables.airport.find((r) => r.code === 'ALL')
          ? [
              {
                category: 'airport' as const,
                row: data.tables.airport.find((r) => r.code === 'ALL')!,
                title: '🛫 全部机场合计',
                count: data.totals.airport,
                yamlPath: 'airport-clash.yaml',
              },
            ]
          : []),
      ]
    }
    const list = data.tables[tab] || []
    return list
      .filter((r) => !q || r.label.toLowerCase().includes(q) || r.code.toLowerCase().includes(q))
      .map((r) => ({
        category: tab,
        row: r,
        title: `${r.flag} ${r.label}`,
        count: r.count,
        yamlPath: r.yamlPath,
        pinned: r.code === 'ALL',
      }))
  }, [data, query, tab])

  const copyRow = async (item: (typeof rows)[number]) => {
    const url = buildSubUrl(item.category, item.row, format, linkMode)
    await navigator.clipboard.writeText(url)
    toast.success(`已复制「${item.title}」`, { description: url })
  }

  return (
    <div className="space-y-5 fade-in">
      <div className="card p-4 flex flex-col gap-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="inline-flex flex-wrap rounded-md border border-[var(--border)] bg-[var(--surface-muted)] p-0.5">
            {TABS.map((t) => (
              <button
                key={t.id}
                type="button"
                onClick={() => setTab(t.id)}
                className={`control-btn px-3 py-1.5 text-xs font-medium cursor-pointer ${
                  tab === t.id
                    ? 'bg-[var(--surface)] text-[var(--fg)] shadow-xs'
                    : 'text-[var(--fg-subtle)] hover:text-[var(--fg)]'
                }`}
              >
                {t.label}
              </button>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="inline-flex rounded-md border border-[var(--border)] bg-[var(--surface-muted)] p-0.5">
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
                      ? 'bg-[var(--surface)] text-[var(--fg)] shadow-xs'
                      : 'text-[var(--fg-subtle)] hover:text-[var(--fg)]'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>

            <div className="inline-flex rounded-md border border-[var(--border)] bg-[var(--surface-muted)] p-0.5">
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
                      ? 'bg-[var(--surface)] text-[var(--fg)] shadow-xs'
                      : 'text-[var(--fg-subtle)] hover:text-[var(--fg)]'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>
        </div>

        {tab !== 'all' && (
          <div className="relative">
            <Search className="h-4 w-4 text-[var(--fg-subtle)] absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="search"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="搜索地区（如 台湾 / TW / JP）"
              className="w-full rounded-md border border-[var(--border)] bg-[var(--bg)] pl-9 pr-3 py-2 text-sm focus:outline-none focus:border-[var(--primary)]"
            />
          </div>
        )}
      </div>

      <div className="card overflow-hidden">
        {/* Mobile card list (no horizontal clipping at 390px) */}
        <div className="md:hidden divide-y divide-[var(--border)]">
          {rows.length === 0 ? (
            <div className="py-10 text-center text-xs text-[var(--fg-subtle)]">未找到匹配的地区订阅</div>
          ) : (
            rows.map((item) => {
              const url = buildSubUrl(item.category, item.row, format, linkMode)
              return (
                <div
                  key={`m-${item.category}-${item.row?.code || 'ALL'}-${item.title}`}
                  className={`p-3.5 space-y-2.5 ${item.pinned ? 'bg-[var(--primary-soft)]/50' : ''}`}
                >
                  <div className="flex items-center justify-between gap-2 min-w-0">
                    <div className="flex items-center gap-1.5 min-w-0">
                      <span className="text-sm font-medium truncate">{item.title}</span>
                      {item.pinned && (
                        <span className="shrink-0 inline-flex rounded-full bg-[var(--primary-soft)] px-2 py-0.5 text-[10px] font-semibold text-[var(--primary)]">
                          置顶
                        </span>
                      )}
                    </div>
                    <span className="shrink-0 font-mono tabular-nums text-sm font-semibold text-[var(--fg)]">
                      {item.count}
                    </span>
                  </div>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => copyRow(item)}
                      className="control-btn flex-1 inline-flex items-center justify-center gap-1.5 bg-[var(--primary)] hover:bg-[var(--primary-hover)] text-[var(--primary-fg)] px-3 py-1.5 text-xs font-medium cursor-pointer"
                    >
                      <Copy className="h-3.5 w-3.5" />
                      <span>复制 {format.toUpperCase()}</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => onOpenQr(item.title, url)}
                      title="二维码导入"
                      aria-label={`二维码 ${item.title}`}
                      className="control-btn p-1.5 border border-[var(--border)] text-[var(--fg-muted)] hover:bg-[var(--surface)] cursor-pointer"
                    >
                      <QrCode className="h-4 w-4" />
                    </button>
                    <button
                      type="button"
                      onClick={() => onOpenPreview(item.title, item.yamlPath)}
                      title="预览节点"
                      aria-label={`预览 ${item.title}`}
                      className="control-btn p-1.5 border border-[var(--border)] text-[var(--fg-muted)] hover:bg-[var(--surface)] cursor-pointer"
                    >
                      <Eye className="h-4 w-4" />
                    </button>
                  </div>
                </div>
              )
            })
          )}
        </div>

        {/* Desktop high-density table */}
        <div className="hidden md:block overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-[var(--border)] bg-[var(--surface-muted)] text-[11px] font-semibold uppercase tracking-wide text-[var(--fg-subtle)]">
                <th className="py-3 px-4 whitespace-nowrap">地区 / 分组</th>
                <th className="py-3 px-4 text-right whitespace-nowrap">节点数</th>
                <th className="py-3 px-4 whitespace-nowrap">订阅路径 ({format.toUpperCase()})</th>
                <th className="py-3 px-4 text-right whitespace-nowrap">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border)] text-sm">
              {rows.length === 0 ? (
                <tr>
                  <td colSpan={4} className="py-10 text-center text-xs text-[var(--fg-subtle)]">
                    未找到匹配的地区订阅
                  </td>
                </tr>
              ) : (
                rows.map((item) => {
                  const url = buildSubUrl(item.category, item.row, format, linkMode)
                  return (
                    <tr
                      key={`${item.category}-${item.row?.code || 'ALL'}-${item.title}`}
                      className={`hover:bg-[var(--surface-hover)] transition-colors ${
                        item.pinned ? 'bg-[var(--primary-soft)]/50' : ''
                      }`}
                    >
                      <td className="py-3 px-4 font-medium whitespace-nowrap">
                        <span>{item.title}</span>
                        {item.pinned && (
                          <span className="ml-2 inline-flex rounded-full bg-[var(--primary-soft)] px-2 py-0.5 text-[10px] font-semibold text-[var(--primary)]">
                            置顶合计
                          </span>
                        )}
                      </td>
                      <td className="py-3 px-4 text-right font-mono tabular-nums font-semibold">
                        {item.count}
                      </td>
                      <td className="py-3 px-4 hidden md:table-cell max-w-[340px]">
                        <div className="text-[11px] font-mono text-[var(--fg-subtle)] truncate">{url}</div>
                      </td>
                      <td className="py-3 px-4 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => copyRow(item)}
                            className="control-btn inline-flex items-center gap-1 bg-[var(--primary)] hover:bg-[var(--primary-hover)] text-[var(--primary-fg)] px-2.5 py-1.5 text-xs font-medium cursor-pointer"
                          >
                            <Copy className="h-3.5 w-3.5" />
                            <span>复制</span>
                          </button>
                          <button
                            type="button"
                            onClick={() => onOpenQr(item.title, url)}
                            title="二维码导入"
                            aria-label={`二维码 ${item.title}`}
                            className="control-btn p-1.5 border border-[var(--border)] text-[var(--fg-muted)] hover:bg-[var(--surface)] cursor-pointer"
                          >
                            <QrCode className="h-3.5 w-3.5" />
                          </button>
                          <button
                            type="button"
                            onClick={() => onOpenPreview(item.title, item.yamlPath)}
                            title="预览节点"
                            aria-label={`预览 ${item.title}`}
                            className="control-btn p-1.5 border border-[var(--border)] text-[var(--fg-muted)] hover:bg-[var(--surface)] cursor-pointer"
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
    </div>
  )
}
