import { useEffect, useRef, useState } from 'react'
import { Check, CheckCircle2, Cloud, Copy, ExternalLink, ShieldCheck } from 'lucide-react'
import { toast } from 'sonner'
import { copyText } from '../lib/clipboard'
import { CLIENT_GUIDES, REPO_LINK_LABELS, REPO_LINKS, RESIDENTIAL_SIGNALS } from '../lib/constants'
import { SpotlightCard } from './SpotlightCard'

const DEPLOY_SNIPPET = `Root directory: web\nBuild command: npm run build\nOutput directory: dist`

export function GuideView() {
  const [copied, setCopied] = useState(false)
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null)

  useEffect(() => () => {
    if (copyTimerRef.current) clearTimeout(copyTimerRef.current)
  }, [])

  const copyDeploy = async () => {
    const ok = await copyText(DEPLOY_SNIPPET)
    if (!ok) return
    setCopied(true)
    toast.success('已复制 Cloudflare Pages 构建参数')
    if (copyTimerRef.current) clearTimeout(copyTimerRef.current)
    copyTimerRef.current = setTimeout(() => setCopied(false), 1600)
  }

  return (
    <div className="space-y-6 fade-in">
      <section className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {CLIENT_GUIDES.map((g) => (
          <SpotlightCard key={g.name} className="p-5">
            <div className="flex items-center justify-between gap-2 mb-3">
              <h2 className="text-sm font-bold">{g.name}</h2>
              <span className="rounded-full bg-[var(--cyan-soft)] text-[var(--cyan)] px-2.5 py-0.5 text-[11px] font-medium">
                {g.format}
              </span>
            </div>
            <ol className="space-y-2 text-xs text-[var(--fg-muted)] leading-relaxed list-decimal list-inside">
              {g.steps.map((s) => (
                <li key={s}>{s}</li>
              ))}
            </ol>
          </SpotlightCard>
        ))}
      </section>

      <section className="card p-5 sm:p-6">
        <div className="flex items-center gap-2 mb-4">
          <ShieldCheck className="h-4.5 w-4.5 text-[var(--ok)]" />
          <h2 className="text-sm font-bold">IPPure 主审与分池严筛流水线</h2>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3.5">
          {RESIDENTIAL_SIGNALS.map((sig) => (
            <SpotlightCard key={sig.step} className="p-4 bg-[var(--surface-muted)]">
              <div className="inline-flex rounded-lg bg-[var(--primary-soft)] px-2 py-0.5 font-mono text-[11px] text-[var(--cyan)] font-bold">
                STEP {sig.step}
              </div>
              <div className="text-sm font-semibold mt-2">{sig.title}</div>
              <p className="text-xs text-[var(--fg-subtle)] mt-1 leading-relaxed">{sig.desc}</p>
            </SpotlightCard>
          ))}
        </div>
      </section>

      <section className="hero-surface p-5 sm:p-6">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-4">
          <div className="flex items-center gap-2">
            <Cloud className="h-4.5 w-4.5 text-[var(--cyan)]" />
            <h2 className="text-sm font-bold">Cloudflare Pages 原生持续部署</h2>
          </div>
          <button
            type="button"
            onClick={copyDeploy}
            className="control-btn inline-flex items-center gap-1.5 border border-[var(--border)] bg-[var(--surface-solid)] hover:border-[var(--cyan)] px-3 py-1.5 text-xs font-medium cursor-pointer"
          >
            {copied ? <Check className="h-3.5 w-3.5 text-[var(--ok)]" /> : <Copy className="h-3.5 w-3.5" />}
            <span>{copied ? '已复制' : '复制参数'}</span>
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
          <div className="rounded-xl border border-[var(--border)] bg-[var(--bg-elevated)] p-4 space-y-1.5 font-mono">
            <div><span className="text-[var(--fg-subtle)]">Root directory:</span> <span className="text-[var(--cyan)]">web</span></div>
            <div><span className="text-[var(--fg-subtle)]">Build command:</span> <span className="text-[var(--cyan)]">npm run build</span></div>
            <div><span className="text-[var(--fg-subtle)]">Output directory:</span> <span className="text-[var(--cyan)]">dist</span></div>
          </div>
          <div className="rounded-xl border border-[var(--border)] bg-[var(--bg-elevated)] p-4 space-y-2 text-[var(--fg-muted)]">
            <div className="flex items-center gap-2">
              <CheckCircle2 className="h-3.5 w-3.5 text-[var(--ok)] shrink-0" />
              <span>可选 <code className="font-mono text-[var(--fg)]">SUB_KEY</code>：为订阅网关与机场视图加口令</span>
            </div>
            <div className="flex items-center gap-2">
              <CheckCircle2 className="h-3.5 w-3.5 text-[var(--ok)] shrink-0" />
              <span>可选 <code className="font-mono text-[var(--fg)]">GITHUB_TOKEN</code>：切换私有仓库时零改码启用</span>
            </div>
          </div>
        </div>

        <div className="mt-4 flex flex-wrap gap-2.5 text-xs">
          {Object.entries(REPO_LINKS).map(([k, href]) => (
            <a
              key={k}
              href={href}
              target="_blank"
              rel="noreferrer"
              className="control-btn inline-flex items-center gap-1.5 border border-[var(--border)] bg-[var(--surface-solid)] px-3 py-1.5 text-[var(--fg-muted)] hover:border-[var(--cyan)] hover:text-[var(--cyan)]"
            >
              <span>{REPO_LINK_LABELS[k as keyof typeof REPO_LINKS] || k}</span>
              <ExternalLink className="h-3 w-3" />
            </a>
          ))}
        </div>
      </section>
    </div>
  )
}
