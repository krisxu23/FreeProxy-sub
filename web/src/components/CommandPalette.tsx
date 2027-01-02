import { useEffect, useMemo, useRef, useState } from 'react'
import { BookOpen, Copy, Globe2, Home, LayoutDashboard, Layers, Moon, Plane, Plug, Search, Server, Sun } from 'lucide-react'
import { toast } from 'sonner'
import { copyText } from '../lib/clipboard'
import { buildSubUrl, redactUrlSecrets } from '../lib/constants'
import type { LinkMode, RegionRow, SubCategory, SummaryData, ViewId } from '../types'

interface CommandPaletteProps {
  open: boolean
  data: SummaryData
  linkMode: LinkMode
  subKey: string
  dark: boolean
  onClose: () => void
  onNavigate: (view: ViewId, subTab?: string) => void
  onToggleTheme: () => void
}

interface CommandItem {
  id: string
  group: string
  label: string
  meta: string
  icon: typeof Search
  action: () => void
}

export function CommandPalette({
  open,
  data,
  linkMode,
  subKey,
  dark,
  onClose,
  onNavigate,
  onToggleTheme,
}: CommandPaletteProps) {
  const [query, setQuery] = useState('')
  const [cursor, setCursor] = useState(0)
  const inputRef = useRef<HTMLInputElement>(null)
  const prevFocusRef = useRef<HTMLElement | null>(null)
  const itemRefs = useRef<Array<HTMLButtonElement | null>>([])

  useEffect(() => {
    if (!open) return
    prevFocusRef.current = document.activeElement instanceof HTMLElement ? document.activeElement : null
    setQuery('')
    setCursor(0)
    requestAnimationFrame(() => inputRef.current?.focus())
    return () => {
      const prev = prevFocusRef.current
      prevFocusRef.current = null
      if (prev && prev.isConnected) {
        requestAnimationFrame(() => prev.focus())
      }
    }
  }, [open])

  const copySub = async (label: string, cat: SubCategory, row: RegionRow | null) => {
    const url = buildSubUrl(cat, row, 'yaml', linkMode, subKey)
    if (!url) {
      toast.error('订阅链接暂不可用，请稍后重试')
      return
    }
    const ok = await copyText(url)
    if (!ok) return
    toast.success(`已复制「${label}」YAML`, { description: redactUrlSecrets(url) })
    onClose()
  }

  const allItems = useMemo<CommandItem[]>(() => {
    const navs: CommandItem[] = [
      { id: 'nav-overview', group: '快速跳转', label: '总览仪表盘', meta: '页面', icon: LayoutDashboard, action: () => { onNavigate('overview'); onClose() } },
      { id: 'nav-subs', group: '快速跳转', label: '订阅中心', meta: '页面', icon: Layers, action: () => { onNavigate('subscriptions'); onClose() } },
      { id: 'nav-sources', group: '快速跳转', label: '机场池与源健康', meta: '页面', icon: Server, action: () => { onNavigate('sources'); onClose() } },
      { id: 'nav-guide', group: '快速跳转', label: '使用与判定规则', meta: '页面', icon: BookOpen, action: () => { onNavigate('guide'); onClose() } },
      { id: 'toggle-theme', group: '快速跳转', label: dark ? '切换浅色模式' : '切换深色模式', meta: '外观', icon: dark ? Sun : Moon, action: () => { onToggleTheme(); onClose() } },
    ]
    const resAll = data.tables.residential.find((r) => r.code === 'ALL') || null
    const shAll = data.tables.socksHttps?.find((r) => r.code === 'ALL') || null
    const airAll = data.tables.airport.find((r) => r.code === 'ALL') || null
    const quickSubs: CommandItem[] = [
      { id: 'copy-all', group: '一键复制订阅', label: '🚀 全部测活节点总池 (Clash)', meta: `${data.totals.nodes} 节点`, icon: Copy, action: () => copySub('全部节点总池', 'all', null) },
      ...(resAll && buildSubUrl('residential', resAll, 'yaml', linkMode, subKey)
        ? [{ id: 'copy-res', group: '一键复制订阅', label: '🏠 全部家宽合计 (Clash)', meta: `${data.totals.residential} 节点`, icon: Home, action: () => copySub('全部家宽合计', 'residential', resAll) }]
        : []),
      ...(shAll && buildSubUrl('socks-https', shAll, 'yaml', linkMode, subKey)
        ? [{ id: 'copy-socks-https', group: '一键复制订阅', label: '🔌 HTTPS / SOCKS5 代理 (Clash)', meta: `${data.totals.socksHttps} 节点`, icon: Plug, action: () => copySub('HTTPS / SOCKS5 代理', 'socks-https', shAll) }]
        : []),
      ...(airAll && buildSubUrl('airport', airAll, 'yaml', linkMode, subKey)
        ? [{ id: 'copy-air', group: '一键复制订阅', label: '🛫 全部机场合计 (Clash)', meta: `${data.totals.airport} 节点`, icon: Plane, action: () => copySub('全部机场合计', 'airport', airAll) }]
        : []),
    ]
    const resRows: CommandItem[] = data.tables.residential
      .filter((r) => r.code !== 'ALL' && buildSubUrl('residential', r, 'yaml', linkMode, subKey))
      .map((r) => ({
        id: `res-${r.code}`,
        group: '家宽地区订阅',
        label: `${r.flag} ${r.label} 家宽`,
        meta: `${r.code} · ${r.count} 节点`,
        icon: Home,
        action: () => copySub(`${r.flag} ${r.label} 家宽`, 'residential', r),
      }))
    const ctyRows: CommandItem[] = data.tables.country
      .filter((r) => buildSubUrl('country', r, 'yaml', linkMode, subKey))
      .map((r) => ({
        id: `cty-${r.code}`,
        group: '全部国家订阅',
        label: `${r.flag} ${r.label}`,
        meta: `${r.code} · ${r.count} 节点`,
        icon: Globe2,
        action: () => copySub(`${r.flag} ${r.label}`, 'country', r),
      }))
    return [...navs, ...quickSubs, ...resRows, ...ctyRows]
  }, [data, dark, linkMode, subKey])

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    if (!q) return allItems.slice(0, 14)
    return allItems.filter((it) => it.label.toLowerCase().includes(q) || it.meta.toLowerCase().includes(q) || it.group.toLowerCase().includes(q)).slice(0, 20)
  }, [allItems, query])

  useEffect(() => {
    setCursor(0)
  }, [query])

  useEffect(() => {
    if (!open) return
    itemRefs.current[cursor]?.scrollIntoView({ block: 'nearest' })
  }, [open, cursor, filtered.length])

  useEffect(() => {
    if (!open) return
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose()
      else if (e.key === 'ArrowDown') {
        e.preventDefault()
        setCursor((c) => (filtered.length ? (c + 1) % filtered.length : 0))
      } else if (e.key === 'ArrowUp') {
        e.preventDefault()
        setCursor((c) => (filtered.length ? (c - 1 + filtered.length) % filtered.length : 0))
      } else if (e.key === 'Enter' && filtered[cursor]) {
        e.preventDefault()
        filtered[cursor].action()
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [open, filtered, cursor, onClose])

  if (!open) return null

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-black/60 backdrop-blur-md pt-[12vh] px-4"
      role="dialog"
      aria-modal="true"
      aria-label="全局命令面板"
      onClick={onClose}
    >
      <div
        className="w-full max-w-lg rounded-2xl border border-[var(--border-strong)] bg-[var(--surface-solid)] shadow-2xl overflow-hidden zoom-in"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-3 px-4 py-3 border-b border-[var(--border)]">
          <Search className="h-4 w-4 text-[var(--cyan)] shrink-0" />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="搜索国家/地区、订阅、页面或输入主题…"
            aria-controls="command-palette-listbox"
            aria-activedescendant={filtered[cursor] ? `cmd-opt-${filtered[cursor].id}` : undefined}
            className="flex-1 bg-transparent text-sm text-[var(--fg)] placeholder:text-[var(--fg-subtle)] focus:outline-none"
          />
          <kbd className="rounded border border-[var(--border)] bg-[var(--surface-muted)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--fg-subtle)]">
            ESC
          </kbd>
        </div>

        <div id="command-palette-listbox" role="listbox" className="max-h-[360px] overflow-y-auto p-2 space-y-1">
          {filtered.length === 0 ? (
            <div className="py-10 text-center text-xs text-[var(--fg-subtle)]">没有找到匹配项</div>
          ) : (
            filtered.map((item, idx) => {
              const Icon = item.icon
              const active = idx === cursor
              return (
                <button
                  key={item.id}
                  id={`cmd-opt-${item.id}`}
                  ref={(el) => {
                    itemRefs.current[idx] = el
                  }}
                  type="button"
                  role="option"
                  aria-selected={active}
                  onMouseEnter={() => setCursor(idx)}
                  onClick={item.action}
                  className={`w-full flex items-center justify-between gap-3 rounded-xl px-3 py-2.5 text-left transition-colors cursor-pointer ${
                    active ? 'bg-[var(--primary-soft)] text-[var(--fg)]' : 'text-[var(--fg-muted)] hover:bg-[var(--surface-hover)]'
                  }`}
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    <Icon className={`h-4 w-4 shrink-0 ${active ? 'text-[var(--cyan)]' : 'text-[var(--fg-subtle)]'}`} />
                    <div className="min-w-0">
                      <div className="text-sm font-medium truncate">{item.label}</div>
                      <div className="text-[10px] text-[var(--fg-subtle)]">{item.group}</div>
                    </div>
                  </div>
                  <span className="shrink-0 font-mono text-[11px] tabular-nums text-[var(--fg-subtle)]">{item.meta}</span>
                </button>
              )
            })
          )}
        </div>
      </div>
    </div>
  )
}
