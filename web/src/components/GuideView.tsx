import { CheckCircle2, Cloud, ExternalLink, ShieldCheck } from 'lucide-react'
import { CLIENT_GUIDES, REPO_LINKS, RESIDENTIAL_SIGNALS } from '../lib/constants'

export function GuideView() {
  return (
    <div className="space-y-6 fade-in">
      <section className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {CLIENT_GUIDES.map((g) => (
          <div key={g.name} className="card p-5">
            <div className="flex items-center justify-between gap-2 mb-3">
              <h2 className="text-sm font-semibold">{g.name}</h2>
              <span className="rounded-full bg-[var(--primary-soft)] text-[var(--primary)] px-2.5 py-0.5 text-[11px] font-medium">
                {g.format}
              </span>
            </div>
            <ol className="space-y-2 text-xs text-[var(--fg-muted)] leading-relaxed list-decimal list-inside">
              {g.steps.map((s) => (
                <li key={s}>{s}</li>
              ))}
            </ol>
          </div>
        ))}
      </section>

      <section className="card p-5">
        <div className="flex items-center gap-2 mb-4">
          <ShieldCheck className="h-4 w-4 text-[var(--ok)]" />
          <h2 className="text-sm font-semibold">家宽六重判定信号（宁缺毋滥）</h2>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
          {RESIDENTIAL_SIGNALS.map((sig) => (
            <div key={sig.step} className="rounded-lg border border-[var(--border)] bg-[var(--surface-muted)] p-3.5">
              <div className="font-mono text-[11px] text-[var(--primary)] font-semibold">{sig.step}</div>
              <div className="text-sm font-medium mt-1">{sig.title}</div>
              <p className="text-xs text-[var(--fg-subtle)] mt-1 leading-relaxed">{sig.desc}</p>
            </div>
          ))}
        </div>
      </section>

      <section className="card p-5">
        <div className="flex items-center gap-2 mb-3">
          <Cloud className="h-4 w-4 text-[var(--primary)]" />
          <h2 className="text-sm font-semibold">Cloudflare Pages 一键部署参数</h2>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
          <div className="rounded-lg border border-[var(--border)] bg-[var(--surface-muted)] p-3.5 space-y-1.5 font-mono">
            <div><span className="text-[var(--fg-subtle)]">Root directory:</span> web</div>
            <div><span className="text-[var(--fg-subtle)]">Build command:</span> npm run build</div>
            <div><span className="text-[var(--fg-subtle)]">Output directory:</span> dist</div>
          </div>
          <div className="rounded-lg border border-[var(--border)] bg-[var(--surface-muted)] p-3.5 space-y-1.5 text-[var(--fg-muted)]">
            <div className="flex items-center gap-1.5"><CheckCircle2 className="h-3.5 w-3.5 text-[var(--ok)]" /> 可选变量 <code className="font-mono">SUB_KEY</code>：给订阅链接与机场列表加口令</div>
            <div className="flex items-center gap-1.5"><CheckCircle2 className="h-3.5 w-3.5 text-[var(--ok)]" /> 可选变量 <code className="font-mono">GITHUB_TOKEN</code>：将来转私有仓库时零改码启用</div>
          </div>
        </div>
        <div className="mt-4 flex flex-wrap gap-3 text-xs">
          {Object.entries(REPO_LINKS).map(([k, href]) => (
            <a
              key={k}
              href={href}
              target="_blank"
              rel="noreferrer"
              className="control-btn inline-flex items-center gap-1.5 border border-[var(--border)] px-3 py-1.5 text-[var(--fg-muted)] hover:border-[var(--primary)] hover:text-[var(--primary)]"
            >
              <span>{k}</span>
              <ExternalLink className="h-3 w-3" />
            </a>
          ))}
        </div>
      </section>
    </div>
  )
}
