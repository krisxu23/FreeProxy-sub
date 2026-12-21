import type { LucideIcon } from 'lucide-react'

interface KpiCardProps {
  title: string
  value: string | number
  hint: string
  icon: LucideIcon
  tone?: 'default' | 'primary' | 'ok' | 'warn'
  onClick?: () => void
}

const TONE_MAP = {
  default: 'text-[var(--fg-subtle)] bg-[var(--surface-muted)]',
  primary: 'text-[var(--primary)] bg-[var(--primary-soft)]',
  ok: 'text-[var(--ok)] bg-[var(--ok-soft)]',
  warn: 'text-[var(--warn)] bg-[var(--warn-soft)]',
}

export function KpiCard({ title, value, hint, icon: Icon, tone = 'default', onClick }: KpiCardProps) {
  const Tag = onClick ? 'button' : 'div'
  return (
    <Tag
      type={onClick ? 'button' : undefined}
      onClick={onClick}
      className={`card p-4 sm:p-5 text-left w-full ${
        onClick ? 'cursor-pointer hover:border-[var(--border-strong)] transition-colors' : ''
      }`}
    >
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="text-xs font-medium text-[var(--fg-subtle)]">{title}</div>
          <div className="mt-2 text-2xl sm:text-[28px] font-semibold tracking-tight tabular-nums font-mono leading-none">
            {value}
          </div>
        </div>
        <div className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-lg ${TONE_MAP[tone]}`}>
          <Icon className="h-4 w-4" strokeWidth={2} />
        </div>
      </div>
      <div className="mt-3 text-xs text-[var(--fg-muted)] truncate">{hint}</div>
    </Tag>
  )
}
