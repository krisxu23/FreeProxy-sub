import type { LucideIcon } from 'lucide-react'
import { AnimatedNumber } from './AnimatedNumber'
import { SpotlightCard } from './SpotlightCard'

interface KpiCardProps {
  title: string
  value: number | string
  numericValue?: number
  hint: string
  icon: LucideIcon
  tone?: 'default' | 'primary' | 'cyan' | 'ok' | 'warn'
  progress?: number
  onClick?: () => void
}

const TONE_MAP = {
  default: { icon: 'text-[var(--fg-subtle)] bg-[var(--surface-muted)]', bar: 'bg-[var(--fg-subtle)]' },
  primary: { icon: 'text-[var(--primary)] bg-[var(--primary-soft)]', bar: 'bg-gradient-to-r from-[var(--primary)] to-[var(--violet)]' },
  cyan: { icon: 'text-[var(--cyan)] bg-[var(--cyan-soft)]', bar: 'bg-gradient-to-r from-[var(--cyan)] to-[var(--primary)]' },
  ok: { icon: 'text-[var(--ok)] bg-[var(--ok-soft)]', bar: 'bg-gradient-to-r from-[var(--ok)] to-[var(--cyan)]' },
  warn: { icon: 'text-[var(--warn)] bg-[var(--warn-soft)]', bar: 'bg-gradient-to-r from-[var(--warn)] to-[var(--bad)]' },
}

export function KpiCard({
  title,
  value,
  numericValue,
  hint,
  icon: Icon,
  tone = 'default',
  progress,
  onClick,
}: KpiCardProps) {
  const styles = TONE_MAP[tone]
  return (
    <SpotlightCard
      role={onClick ? 'button' : undefined}
      tabIndex={onClick ? 0 : undefined}
      onClick={onClick}
      onKeyDown={onClick ? (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onClick() } } : undefined}
      className={`p-4 sm:p-5 text-left w-full ${onClick ? 'cursor-pointer' : ''}`}
    >
      <div className="relative z-10 flex items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="text-xs font-medium text-[var(--fg-subtle)]">{title}</div>
          <div className="mt-2 text-2xl sm:text-[30px] font-bold tracking-tight tabular-nums font-mono leading-none">
            {typeof numericValue === 'number' ? <AnimatedNumber value={numericValue} /> : value}
          </div>
        </div>
        <div className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-xl ${styles.icon}`}>
          <Icon className="h-4.5 w-4.5" strokeWidth={2.1} />
        </div>
      </div>

      <div className="relative z-10 mt-3 text-xs text-[var(--fg-muted)] truncate">{hint}</div>

      {typeof progress === 'number' && (
        <div className="relative z-10 mt-3 h-1.5 w-full overflow-hidden rounded-full bg-[var(--surface-muted)]">
          <div
            className={`h-full rounded-full transition-all duration-700 ${styles.bar}`}
            style={{ width: `${Math.max(4, Math.min(100, progress))}%` }}
          />
        </div>
      )}
    </SpotlightCard>
  )
}
