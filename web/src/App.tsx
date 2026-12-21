import { useEffect, useState } from 'react'
import { Loader2, Moon, RefreshCw, Sun } from 'lucide-react'
import { Toaster } from 'sonner'
import { GuideView } from './components/GuideView'
import { OverviewView } from './components/OverviewView'
import { PreviewModal } from './components/PreviewModal'
import { QrModal } from './components/QrModal'
import { Sidebar } from './components/Sidebar'
import { SourcesView } from './components/SourcesView'
import { SubscriptionsView } from './components/SubscriptionsView'
import { fetchPreview, fetchSummary } from './lib/api'
import { formatRelativeTime } from './lib/constants'
import type { LinkMode, SummaryData, ViewId } from './types'

const VIEW_TITLES: Record<ViewId, { title: string; subtitle: string }> = {
  overview: { title: '总览仪表盘', subtitle: 'FreeProxy-sub 单仓统一聚合 · 机场池 · Mihomo 测活 · 外部源健康度' },
  subscriptions: { title: '订阅中心', subtitle: '一键复制 Clash YAML / Base64 订阅，支持二维码导入与节点预览' },
  sources: { title: '机场池与源健康', subtitle: '查看 airport/ 域名池、14 天冷却表与上游订阅源体检状态' },
  guide: { title: '使用与判定规则', subtitle: '客户端导入指南、六重家宽判定标准与 Cloudflare Pages 部署配置' },
}

export default function App() {
  const [view, setView] = useState<ViewId>('overview')
  const [subTab, setSubTab] = useState<'all' | 'residential' | 'airport' | 'country'>('residential')
  const [linkMode, setLinkMode] = useState<LinkMode>('gateway')
  const [dark, setDark] = useState(() => document.documentElement.classList.contains('dark'))
  const [data, setData] = useState<SummaryData | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [qrState, setQrState] = useState<{ title: string; url: string } | null>(null)
  const [previewState, setPreviewState] = useState<{
    title: string
    file: string
    loading: boolean
    nodes: string[]
    error: string | null
  } | null>(null)

  const load = async () => {
    setLoading(true)
    setError(null)
    try {
      const res = await fetchSummary()
      setData(res)
    } catch (err) {
      setError(String(err))
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    load()
  }, [])

  const toggleTheme = () => {
    const next = !dark
    setDark(next)
    document.documentElement.classList.toggle('dark', next)
    localStorage.setItem('subhub-theme', next ? 'dark' : 'light')
  }

  const handleNavigate = (nextView: ViewId, nextSubTab?: string) => {
    setView(nextView)
    if (nextSubTab && ['all', 'residential', 'airport', 'country'].includes(nextSubTab)) {
      setSubTab(nextSubTab as 'all' | 'residential' | 'airport' | 'country')
    }
  }

  const openPreview = async (title: string, yamlPath: string) => {
    setPreviewState({ title, file: yamlPath, loading: true, nodes: [], error: null })
    try {
      const nodes = await fetchPreview(yamlPath)
      setPreviewState({ title, file: yamlPath, loading: false, nodes, error: null })
    } catch (err) {
      setPreviewState({ title, file: yamlPath, loading: false, nodes: [], error: String(err) })
    }
  }

  const meta = VIEW_TITLES[view]
  const updatedLabel = data ? formatRelativeTime(data.updatedAt) : '—'

  return (
    <div className="min-h-screen flex bg-[var(--bg)] text-[var(--fg)]">
      <Toaster position="top-right" richColors theme={dark ? 'dark' : 'light'} />

      <Sidebar
        active={view}
        onChange={setView}
        dark={dark}
        onToggleTheme={toggleTheme}
        updatedLabel={updatedLabel}
      />

      <main className="flex-1 min-w-0 pb-20 lg:pb-8">
        <header className="sticky top-0 z-30 h-16 border-b border-[var(--border)] bg-[var(--bg)]/90 backdrop-blur-sm px-4 sm:px-6 lg:px-8 flex items-center justify-between gap-3">
          <div className="min-w-0">
            <h1 className="text-base sm:text-lg font-semibold tracking-tight truncate">{meta.title}</h1>
            <p className="hidden sm:block text-xs text-[var(--fg-subtle)] truncate">{meta.subtitle}</p>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {data?.mode === 'local-preview' && (
              <span className="hidden sm:inline-flex rounded-full border border-[var(--border)] bg-[var(--surface)] px-2.5 py-1 text-[11px] font-medium text-[var(--fg-subtle)]">
                本地实时预览
              </span>
            )}
            <button
              type="button"
              onClick={load}
              disabled={loading}
              className="control-btn inline-flex items-center gap-1.5 border border-[var(--border)] bg-[var(--surface)] hover:bg-[var(--surface-hover)] px-2.5 py-1.5 text-xs font-medium text-[var(--fg-muted)] cursor-pointer disabled:opacity-60"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
              <span className="hidden sm:inline">刷新</span>
            </button>
            <button
              type="button"
              onClick={toggleTheme}
              aria-label="切换主题"
              className="lg:hidden control-btn p-1.5 border border-[var(--border)] bg-[var(--surface)] text-[var(--fg-muted)] cursor-pointer"
            >
              {dark ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>
          </div>
        </header>

        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-6">
          {loading && !data ? (
            <div className="card p-16 flex flex-col items-center justify-center gap-3 text-sm text-[var(--fg-subtle)]">
              <Loader2 className="h-5 w-5 animate-spin text-[var(--primary)]" />
              正在汇总 3 个仓库的最新数据…
            </div>
          ) : error && !data ? (
            <div className="card p-8 text-center">
              <p className="text-sm text-[var(--bad)] font-medium">数据加载失败：{error}</p>
              <button
                type="button"
                onClick={load}
                className="control-btn mt-4 bg-[var(--primary)] text-[var(--primary-fg)] px-4 py-2 text-xs font-medium cursor-pointer"
              >
                重试
              </button>
            </div>
          ) : data ? (
            <>
              {view === 'overview' && (
                <OverviewView
                  data={data}
                  linkMode={linkMode}
                  onLinkModeChange={setLinkMode}
                  onNavigate={handleNavigate}
                  dark={dark}
                />
              )}
              {view === 'subscriptions' && (
                <SubscriptionsView
                  key={subTab}
                  data={data}
                  initialTab={subTab}
                  linkMode={linkMode}
                  onLinkModeChange={setLinkMode}
                  onOpenQr={(title, url) => setQrState({ title, url })}
                  onOpenPreview={openPreview}
                />
              )}
              {view === 'sources' && <SourcesView data={data} />}
              {view === 'guide' && <GuideView />}
            </>
          ) : null}
        </div>
      </main>

      {qrState && <QrModal title={qrState.title} url={qrState.url} onClose={() => setQrState(null)} />}
      {previewState && (
        <PreviewModal
          title={previewState.title}
          file={previewState.file}
          loading={previewState.loading}
          nodes={previewState.nodes}
          error={previewState.error}
          onClose={() => setPreviewState(null)}
        />
      )}
    </div>
  )
}
