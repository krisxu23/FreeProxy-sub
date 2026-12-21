import { Activity, BookOpen, Layers, LayoutDashboard, Moon, Server, Sun } from 'lucide-react'
import type { ViewId } from '../types'

interface SidebarProps {
  active: ViewId
  onChange: (view: ViewId) => void
  dark: boolean
  onToggleTheme: () => void
  updatedLabel: string
}

const NAV_ITEMS: Array<{ id: ViewId; label: string; shortLabel: string; icon: typeof LayoutDashboard }> = [
  { id: 'overview', label: '总览仪表盘', shortLabel: '总览', icon: LayoutDashboard },
  { id: 'subscriptions', label: '订阅中心', shortLabel: '订阅', icon: Layers },
  { id: 'sources', label: '机场池与源', shortLabel: '来源', icon: Server },
  { id: 'guide', label: '使用与规则', shortLabel: '指南', icon: BookOpen },
]

export function Sidebar({ active, onChange, dark, onToggleTheme, updatedLabel }: SidebarProps) {
  return (
    <>
      <aside className="hidden lg:flex lg:w-60 lg:shrink-0 lg:flex-col border-r border-[var(--border)] bg-[var(--surface)] sticky top-0 h-screen">
        <div className="flex items-center gap-2.5 px-5 h-16 border-b border-[var(--border)]">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-[var(--primary)] text-white">
            <Activity className="h-4 w-4" strokeWidth={2.2} />
          </div>
          <div className="min-w-0">
            <div className="text-sm font-semibold tracking-tight leading-tight">SubHub</div>
            <div className="text-[11px] text-[var(--fg-subtle)] leading-tight truncate">FreeProxy-sub 控制台</div>
          </div>
        </div>

        <nav className="flex-1 p-3 space-y-1" aria-label="主导航">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon
            const isActive = active === item.id
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onChange(item.id)}
                className={`control-btn w-full flex items-center gap-2.5 px-3 py-2 text-sm font-medium cursor-pointer ${
                  isActive
                    ? 'bg-[var(--primary-soft)] text-[var(--primary)]'
                    : 'text-[var(--fg-muted)] hover:bg-[var(--surface-hover)] hover:text-[var(--fg)]'
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" strokeWidth={1.9} />
                <span>{item.label}</span>
              </button>
            )
          })}
        </nav>

        <div className="p-4 border-t border-[var(--border)] space-y-3">
          <div className="flex items-center justify-between text-xs text-[var(--fg-subtle)]">
            <span className="flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-[var(--ok)]" />
              数据更新
            </span>
            <span className="font-mono tabular-nums">{updatedLabel}</span>
          </div>
          <button
            type="button"
            onClick={onToggleTheme}
            className="control-btn w-full flex items-center justify-center gap-2 px-3 py-2 text-xs font-medium border border-[var(--border)] text-[var(--fg-muted)] hover:bg-[var(--surface-hover)] hover:text-[var(--fg)] cursor-pointer"
          >
            {dark ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
            <span>{dark ? '切换浅色模式' : '切换深色模式'}</span>
          </button>
        </div>
      </aside>

      {/* Mobile bottom tab bar */}
      <nav
        className="lg:hidden fixed bottom-0 inset-x-0 z-40 grid grid-cols-4 border-t border-[var(--border)] bg-[var(--surface)]/95 backdrop-blur-sm"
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
              className={`flex flex-col items-center justify-center gap-1 py-2.5 text-[11px] font-medium cursor-pointer ${
                isActive ? 'text-[var(--primary)]' : 'text-[var(--fg-subtle)]'
              }`}
            >
              <Icon className="h-4 w-4" strokeWidth={isActive ? 2.2 : 1.8} />
              <span>{item.shortLabel}</span>
            </button>
          )
        })}
      </nav>
    </>
  )
}
