import { ArrowRight, Check, Copy, Cpu, Globe2, ShieldCheck, Sparkles, Zap } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { toast } from 'sonner'
import { copyText } from '../lib/clipboard'
import { buildSubUrl, formatRelativeTime, redactUrlSecrets } from '../lib/constants'
import type { LinkMode, SummaryData, ViewId } from '../types'
import { AnimatedNumber } from './AnimatedNumber'

interface PipelineBannerProps {
  data: SummaryData
  linkMode: LinkMode
  subKey: string
  onNavigate: (view: ViewId, subTab?: string) => void
  onOpenCommand: () => void
}

export function PipelineBanner({ data, linkMode, subKey, onNavigate, onOpenCommand }: PipelineBannerProps) {
  const [copied, setCopied] = useState(false)
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null)
  const { totals, aggregator, pnh } = data
  const healthPct = totals.sourcesTotal > 0 ? Math.round((totals.sourcesOk / totals.sourcesTotal) * 100) : 0

  useEffect(() => () => {
    if (copyTimerRef.current) clearTimeout(copyTimerRef.current)
  }, [])

  const copyMaster = async () => {
    const url = buildSubUrl('all', null, 'yaml', linkMode, subKey)
    if (!url) {
      toast.error('订阅链接暂不可用，请稍后重试')
      return
    }
    const ok = await copyText(url)
    if (!ok) return
    setCopied(true)
    toast.success('已复制全量总订阅 (Clash YAML)', { description: redactUrlSecrets(url) })
    if (copyTimerRef.current) clearTimeout(copyTimerRef.current)
    copyTimerRef.current = setTimeout(() => setCopied(false), 1800)
  }

  return (
    <section className="hero-surface p-5 sm:p-7">
      <div className="relative z-10 grid grid-cols-1 xl:grid-cols-12 gap-6 items-center">
        {/* Left: live headline + actions */}
        <div className="xl:col-span-7 space-y-4">
          <div className="inline-flex flex-wrap items-center gap-2">
            <span
              className={`inline-flex items-center gap-2 rounded-full border px-3 py-1 text-[11px] font-semibold ${
                data.degraded
                  ? 'border-[var(--warn)]/30 bg-[var(--warn-soft)] text-[var(--warn)]'
                  : 'border-[var(--ok)]/30 bg-[var(--ok-soft)] text-[var(--ok)]'
              }`}
            >
              <span className="beacon-dot" />
              {data.degraded ? '部分源降级 · 自动测活' : '全链路在线 · 自动测活'}
            </span>
            <span className="inline-flex items-center gap-1 rounded-full border border-[var(--border)] bg-[var(--surface-muted)] px-2.5 py-1 text-[11px] font-mono text-[var(--fg-subtle)]">
              更新于 {formatRelativeTime(data.updatedAt)}
            </span>
          </div>

          <div className="space-y-1.5">
            <h2 className="text-2xl sm:text-3xl lg:text-[34px] font-extrabold tracking-tight leading-[1.15]">
              <span className="text-gradient font-mono tabular-nums">
                <AnimatedNumber value={totals.nodes} />
              </span>{' '}
              <span className="text-[var(--fg)]">个真隧道存活节点</span>
            </h2>
            <p className="text-xs sm:text-sm text-[var(--fg-muted)] max-w-xl leading-relaxed">
              单仓融合 <span className="font-mono text-[var(--fg)]">采集器</span> 广域发现、
              <span className="font-mono text-[var(--fg)]">airport/</span> 自动注册与{' '}
              <span className="font-mono text-[var(--fg)]">Concord v0.1.1+3</span> 全协议真测，
              覆盖 <span className="font-semibold text-[var(--fg)]">{data.tables.country.length}</span> 个地区，
              严筛 <span className="font-semibold text-[var(--ok)]">{totals.residential}</span> 条家宽与{' '}
              <span className="font-semibold text-[var(--cyan)]">{totals.airport}</span> 条机场专线。
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5 pt-1">
            <button
              type="button"
              onClick={copyMaster}
              className="control-btn btn-primary-glow inline-flex items-center gap-2 px-4 py-2.5 text-xs sm:text-sm font-semibold cursor-pointer"
            >
              {copied ? <Check className="h-4 w-4" /> : <Copy className="h-4 w-4" />}
              <span>{copied ? '已复制总订阅' : '一键复制 Clash 总订阅'}</span>
            </button>
            <button
              type="button"
              onClick={() => onNavigate('subscriptions', 'residential')}
              className="control-btn inline-flex items-center gap-1.5 border border-[var(--border)] bg-[var(--surface-solid)]/80 hover:border-[var(--border-strong)] hover:bg-[var(--surface-hover)] px-3.5 py-2.5 text-xs sm:text-sm font-medium text-[var(--fg)] cursor-pointer"
            >
              <Sparkles className="h-3.5 w-3.5 text-[var(--ok)]" />
              <span>浏览家宽专区</span>
              <ArrowRight className="h-3.5 w-3.5 text-[var(--fg-subtle)]" />
            </button>
            <button
              type="button"
              onClick={onOpenCommand}
              className="control-btn hidden sm:inline-flex items-center gap-2 border border-[var(--border)] bg-[var(--surface-muted)] hover:border-[var(--border-strong)] px-3 py-2.5 text-xs text-[var(--fg-subtle)] cursor-pointer"
            >
              <span>快速搜地区</span>
              <kbd className="rounded border border-[var(--border)] bg-[var(--surface-solid)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--fg-muted)]">
                Ctrl K
              </kbd>
            </button>
          </div>
        </div>

        {/* Right: animated telemetry topology */}
        <div className="xl:col-span-5">
          <div className="rounded-2xl border border-[var(--border)] bg-[var(--bg-elevated)] p-4">
            <div className="flex items-center justify-between text-[11px] text-[var(--fg-subtle)] mb-3">
              <span className="font-mono uppercase tracking-wider">Telemetry Pipeline</span>
              <span className="font-mono text-[var(--ok)] tabular-nums">源健康 {healthPct}%</span>
            </div>

            <div className="grid grid-cols-[1fr_auto_1fr] items-center gap-2">
              <div className="space-y-2">
                <div className="rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] px-3 py-2">
                  <div className="flex items-center gap-1.5 text-[11px] font-medium text-[var(--fg-muted)]">
                    <Globe2 className="h-3.5 w-3.5 text-[var(--cyan)]" />
                    <span className="truncate">采集器原始池</span>
                  </div>
                  <div className="mt-1 font-mono text-xs font-semibold tabular-nums">
                    {pnh.rawCount.toLocaleString()} 条
                  </div>
                </div>
                <div className="rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] px-3 py-2">
                  <div className="flex items-center gap-1.5 text-[11px] font-medium text-[var(--fg-muted)]">
                    <Zap className="h-3.5 w-3.5 text-[var(--violet)]" />
                    <span className="truncate">airport/ 池</span>
                  </div>
                  <div className="mt-1 font-mono text-xs font-semibold tabular-nums">
                    {aggregator.subscribes} 条订阅
                  </div>
                </div>
              </div>

              <svg width="36" height="86" viewBox="0 0 36 86" className="shrink-0 overflow-visible" aria-hidden="true">
                <path
                  d="M 0 21 C 18 21, 18 43, 36 43"
                  fill="none"
                  stroke="var(--cyan)"
                  strokeOpacity="0.45"
                  strokeWidth="1.8"
                  className="pipeline-dash"
                />
                <path
                  d="M 0 65 C 18 65, 18 43, 36 43"
                  fill="none"
                  stroke="var(--violet)"
                  strokeOpacity="0.45"
                  strokeWidth="1.8"
                  className="pipeline-dash"
                />
                <circle cx="34" cy="43" r="3" fill="var(--ok)" />
              </svg>

              <div className="space-y-2">
                <div className="rounded-xl border border-[var(--cyan)]/30 bg-[var(--cyan-soft)] px-3 py-2.5">
                  <div className="flex items-center gap-1.5 text-[11px] font-semibold text-[var(--cyan)]">
                    <Cpu className="h-3.5 w-3.5" />
                    <span>Concord 真测</span>
                  </div>
                  <div className="mt-1 font-mono text-xs font-bold tabular-nums text-[var(--fg)]">
                    {totals.rawUnique.toLocaleString()} → {totals.nodes.toLocaleString()}
                  </div>
                </div>
                <div className="rounded-xl border border-[var(--ok)]/30 bg-[var(--ok-soft)] px-3 py-2">
                  <div className="flex items-center gap-1.5 text-[11px] font-semibold text-[var(--ok)]">
                    <ShieldCheck className="h-3.5 w-3.5" />
                    <span>IPPure 原生家宽</span>
                  </div>
                  <div className="mt-1 font-mono text-xs font-bold tabular-nums text-[var(--fg)]">
                    {totals.residential} 条精选
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  )
}
