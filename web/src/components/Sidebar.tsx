import { Activity, BookOpen, Layers, LayoutDashboard, Moon, Search, Server, Sun } from 'lucide-react'
import type { ViewId } from '../types'

interface SidebarProps {
  active: ViewId
  onChange: (view: ViewId) => void
  dark: boolean
  onToggleTheme: () => void
  updatedLabel: string
  onOpenCommand: () => void
}

const NAV_ITEMS: Array<{ id: ViewId; label: string; shortLabel: string; icon: typeof LayoutDashboard }> = [
  { id: 'overview', label: '总览仪表盘', shortLabel: '总览', icon: LayoutDashboard },
  { id: 'subscriptions', label: '订阅中心', shortLabel: '订阅', icon: Layers },
  { id: 'sources', label: '机场池与源', shortLabel: '来源', icon: Server },
  { id: 'guide', label: '使用与规则', shortLabel: '指南', icon: BookOpen },
]

export function Sidebar({ active, onChange, dark, onToggleTheme, updatedLabel, onOpenCommand }: SidebarProps) {
  return (
    <>
      <aside className="hidden lg:flex lg:w-64 lg:shrink-0 lg:flex-col border-r border-[var(--border)] bg-[var(--bg-elevated)] backdrop-blur-xl sticky top-0 h-screen z-20">
        <div className="flex items-center gap-3 px-5 h-16 border-b border-[var(--border)]">
          <div className="relative flex h-9 w-9 items-center justify-center rounded-xl btn-primary-glow">
            <Activity className="h-4.5 w-4.5" strokeWidth={2.4} />
          </div>
          <div className="min-w-0">
            <div className="text-sm font-bold tracking-tight leading-tight flex items-center gap-1.5">
              <span>SubHub</span>
              <span className="rounded-md bg-[var(--cyan-soft)] px-1.5 py-0.5 text-[9px] font-mono font-semibold text-[var(--cyan)]">
                PRO
              </span>
            </div>
            <div className="text-[11px] text-[var(--fg-subtle)] leading-tight truncate">FreeProxy-sub 控制台</div>
          </div>
        </div>

        <div className="p-3">
          <button
            type="button"
            onClick={onOpenCommand}
            className="control-btn w-full flex items-center justify-between gap-2 border border-[var(--border)] bg-[var(--surface-muted)] hover:border-[var(--border-strong)] px-3 py-2 text-xs text-[var(--fg-subtle)] cursor-pointer"
          >
            <span className="flex items-center gap-2">
              <Search className="h-3.5 w-3.5 text-[var(--cyan)]" />
              快速搜索…
            </span>
            <kbd className="rounded border border-[var(--border)] bg-[var(--surface-solid)] px-1.5 py-0.5 font-mono text-[10px]">
              ⌘K
            </kbd>
          </button>
        </div>

        <nav className="flex-1 px-3 space-y-1" aria-label="主导航">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon
            const isActive = active === item.id
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onChange(item.id)}
                className={`control-btn relative w-full flex items-center gap-2.5 px-3 py-2.5 text-sm font-medium cursor-pointer ${
                  isActive
                    ? 'bg-[var(--primary-soft)] text-[var(--fg)]'
                    : 'text-[var(--fg-muted)] hover:bg-[var(--surface-hover)] hover:text-[var(--fg)]'
                }`}
              >
                {isActive && (
                  <span
                    className="absolute left-0 top-2 bottom-2 w-1 rounded-full bg-gradient-to-b from-[var(--cyan)] to-[var(--primary)]"
                    aria-hidden="true"
                  />
                )}
                <Icon
                  className={`h-4 w-4 shrink-0 ${isActive ? 'text-[var(--cyan)]' : ''}`}
                  strokeWidth={isActive ? 2.2 : 1.9}
                />
                <span>{item.label}</span>
              </button>
            )
          })}
        </nav>

        <div className="p-4 border-t border-[var(--border)] space-y-3">
          <div className="rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] p-3 space-y-2">
            <div className="flex items-center justify-between text-xs">
              <span className="flex items-center gap-2 text-[var(--fg-muted)] font-medium">
                <span className="beacon-dot" />
                实时遥测
              </span>
              <span className="font-mono text-[11px] tabular-nums text-[var(--ok)]">{updatedLabel}</span>
            </div>
            <div className="text-[10px] font-mono text-[var(--fg-subtle)]">
              update 1h · airport 24h · CD
            </div>
          </div>

          <button
            type="button"
            onClick={onToggleTheme}
            className="control-btn w-full flex items-center justify-center gap-2 px-3 py-2 text-xs font-medium border border-[var(--border)] bg-[var(--surface)] text-[var(--fg-muted)] hover:border-[var(--border-strong)] hover:text-[var(--fg)] cursor-pointer"
          >
            {dark ? <Sun className="h-3.5 w-3.5 text-[var(--warn)]" /> : <Moon className="h-3.5 w-3.5 text-[var(--primary)]" />}
            <span>{dark ? '切换浅色外观' : '切换深色曜石'}</span>
          </button>
        </div>
      </aside>

      {/* Mobile floating glass bottom dock */}
      <nav
        className="lg:hidden fixed bottom-3 inset-x-3 z-40 grid grid-cols-4 rounded-2xl border border-[var(--border-strong)] bg-[var(--bg-elevated)] backdrop-blur-xl shadow-2xl p-1"
        aria-label="移动端导航"
      >
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon
          const isActive = active === item.id
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => onChange(item.id)}
              className={`flex flex-col items-center justify-center gap-0.5 rounded-xl py-2 text-[11px] font-medium transition-colors cursor-pointer ${
                isActive ? 'bg-[var(--primary-soft)] text-[var(--cyan)]' : 'text-[var(--fg-subtle)]'
              }`}
            >
              <Icon className="h-4 w-4" strokeWidth={isActive ? 2.3 : 1.8} />
              <span>{item.shortLabel}</span>
            </button>
          )
        })}
      </nav>
    </>
  )
}
