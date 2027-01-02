import { useEffect, useRef, useState } from 'react'
import { Lock, Loader2, Moon, RefreshCw, Search, Sun, Unlock } from 'lucide-react'
import { Toaster, toast } from 'sonner'
import { CommandPalette } from './components/CommandPalette'
import { GuideView } from './components/GuideView'
import { OverviewView } from './components/OverviewView'
import { PreviewModal } from './components/PreviewModal'
import { QrModal } from './components/QrModal'
import { Sidebar } from './components/Sidebar'
import { SourcesView } from './components/SourcesView'
import { SubscriptionsView } from './components/SubscriptionsView'
import { fetchPreview, fetchSummary } from './lib/api'
import { formatRelativeTime, getStoredSubKey, setStoredSubKey } from './lib/constants'
import type { LinkMode, SubCategory, SummaryData, ViewId } from './types'

const VIEW_TITLES: Record<ViewId, { title: string; subtitle: string }> = {
  overview: { title: '总览仪表盘', subtitle: 'FreeProxy-sub 节点情报 · 机场池 · Concord 全协议真测' },
  subscriptions: { title: '订阅中心', subtitle: '一键复制 Clash YAML / Base64 订阅，支持扫码导入与节点预览' },
  sources: { title: '机场池与源健康', subtitle: '查看 airport/ 域名漏斗、14 天冷却表与上游订阅源延迟体检' },
  guide: { title: '使用与判定规则', subtitle: '客户端导入指南、IPPure 主审家宽标准与 Cloudflare Pages 部署配置' },
}

export default function App() {
  const [view, setView] = useState<ViewId>('overview')
  const [subTab, setSubTab] = useState<SubCategory>('residential')
  const [linkMode, setLinkMode] = useState<LinkMode>('gateway')
  const [dark, setDark] = useState(() => document.documentElement.classList.contains('dark'))
  const [data, setData] = useState<SummaryData | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [cmdOpen, setCmdOpen] = useState(false)
  const [subKey, setSubKey] = useState(() => getStoredSubKey())
  const [keyDraft, setKeyDraft] = useState(() => getStoredSubKey())
  const [keyPromptOpen, setKeyPromptOpen] = useState(false)
  const [qrState, setQrState] = useState<{ title: string; url: string } | null>(null)
  const [previewState, setPreviewState] = useState<{
    title: string
    file: string
    loading: boolean
    nodes: string[]
    error: string | null
  } | null>(null)
  const dataRef = useRef<SummaryData | null>(null)
  const previewReqRef = useRef(0)
  const keyPopoverRef = useRef<HTMLDivElement>(null)

  const closeKeyPrompt = () => {
    setKeyDraft(subKey)
    setKeyPromptOpen(false)
  }

  useEffect(() => {
    if (!keyPromptOpen) return
    const onPointerDown = (e: MouseEvent) => {
      if (keyPopoverRef.current && !keyPopoverRef.current.contains(e.target as Node)) {
        setKeyDraft(subKey)
        setKeyPromptOpen(false)
      }
    }
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.stopPropagation()
        setKeyDraft(subKey)
        setKeyPromptOpen(false)
      }
    }
    document.addEventListener('mousedown', onPointerDown)
    window.addEventListener('keydown', onKeyDown)
    return () => {
      document.removeEventListener('mousedown', onPointerDown)
      window.removeEventListener('keydown', onKeyDown)
    }
  }, [keyPromptOpen, subKey])

  const load = async () => {
    setLoading(true)
    setError(null)
    try {
      const res = await fetchSummary()
      dataRef.current = res
      setData(res)
    } catch (err) {
      const msg = String(err)
      setError(msg)
      if (dataRef.current) toast.error('刷新失败', { description: msg })
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    load()
  }, [])

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        if (!dataRef.current) return
        e.preventDefault()
        setCmdOpen((v) => !v)
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])

  const toggleTheme = () => {
    const next = !dark
    setDark(next)
    document.documentElement.classList.toggle('dark', next)
    try {
      localStorage.setItem('subhub-theme', next ? 'dark' : 'light')
    } catch {
      // ignore storage errors
    }
  }

  const handleNavigate = (nextView: ViewId, nextSubTab?: string) => {
    setView(nextView)
    if (nextSubTab && ['all', 'residential', 'socks-https', 'airport', 'country'].includes(nextSubTab)) {
      setSubTab(nextSubTab as SubCategory)
    }
  }

  const openPreview = async (title: string, yamlPath: string) => {
    const reqId = ++previewReqRef.current
    setPreviewState({ title, file: yamlPath, loading: true, nodes: [], error: null })
    try {
      const nodes = await fetchPreview(yamlPath)
      if (reqId !== previewReqRef.current) return
      setPreviewState({ title, file: yamlPath, loading: false, nodes, error: null })
    } catch (err) {
      if (reqId !== previewReqRef.current) return
      setPreviewState({ title, file: yamlPath, loading: false, nodes: [], error: String(err) })
    }
  }

  const closePreview = () => {
    previewReqRef.current += 1
    setPreviewState(null)
  }

  const meta = VIEW_TITLES[view]
  const updatedLabel = data ? formatRelativeTime(data.updatedAt) : '—'

  return (
    <div className="relative min-h-screen flex bg-[var(--bg)] text-[var(--fg)]">
      {/* Ambient aurora + dot-grid backdrop */}
      <div className="subhub-backdrop" aria-hidden="true">
        <div className="aurora-orb aurora-orb-1" />
        <div className="aurora-orb aurora-orb-2" />
        <div className="aurora-orb aurora-orb-3" />
        <div className="subhub-grid" />
      </div>

      <Toaster position="top-right" richColors theme={dark ? 'dark' : 'light'} />

      <Sidebar
        active={view}
        onChange={setView}
        dark={dark}
        onToggleTheme={toggleTheme}
        updatedLabel={updatedLabel}
        onOpenCommand={() => {
          if (!dataRef.current) return
          setCmdOpen(true)
        }}
      />

      <main className="relative z-10 flex-1 min-w-0 pb-24 lg:pb-10">
        <header className="sticky top-0 z-30 h-16 border-b border-[var(--border)] bg-[var(--bg-elevated)] backdrop-blur-xl px-4 sm:px-6 lg:px-8 flex items-center justify-between gap-3">
          <div className="min-w-0">
            <h1 className="text-base sm:text-lg font-bold tracking-tight truncate">{meta.title}</h1>
            <p className="hidden sm:block text-xs text-[var(--fg-subtle)] truncate">{meta.subtitle}</p>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {data && (
              <button
                type="button"
                onClick={() => setCmdOpen(true)}
                className="control-btn inline-flex items-center gap-2 border border-[var(--border)] bg-[var(--surface)] hover:border-[var(--border-strong)] px-2.5 sm:px-3 py-1.5 text-xs text-[var(--fg-subtle)] cursor-pointer"
              >
                <Search className="h-3.5 w-3.5 text-[var(--cyan)]" />
                <span className="hidden md:inline">搜索订阅或地区…</span>
                <kbd className="hidden sm:inline rounded border border-[var(--border)] bg-[var(--surface-muted)] px-1.5 py-0.5 font-mono text-[10px]">
                  ⌘K
                </kbd>
              </button>
            )}
            {data?.keyProtected && (
              <div className="relative" ref={keyPopoverRef}>
                <button
                  type="button"
                  onClick={() => {
                    if (keyPromptOpen) {
                      closeKeyPrompt()
                    } else {
                      setKeyDraft(subKey)
                      setKeyPromptOpen(true)
                    }
                  }}
                  aria-expanded={keyPromptOpen}
                  className={`control-btn inline-flex items-center gap-1.5 border px-2.5 py-1.5 text-xs font-medium cursor-pointer ${
                    subKey
                      ? 'border-[var(--ok)]/40 bg-[var(--ok)]/10 text-[var(--ok)]'
                      : 'border-[var(--warn)]/40 bg-[var(--warn)]/10 text-[var(--warn)]'
                  }`}
                >
                  {subKey ? <Unlock className="h-3.5 w-3.5" /> : <Lock className="h-3.5 w-3.5" />}
                  <span className="hidden sm:inline">{subKey ? '已填口令' : 'SUB_KEY'}</span>
                </button>
                {keyPromptOpen && (
                  <form
                    onSubmit={(e) => {
                      e.preventDefault()
                      const v = keyDraft.trim()
                      setStoredSubKey(v)
                      setSubKey(v)
                      setKeyDraft(v)
                      setKeyPromptOpen(false)
                      toast.success(v ? '已应用 SUB_KEY 到网关链接' : '已清除会话 SUB_KEY')
                    }}
                    className="absolute right-0 top-10 z-50 w-64 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-elevated)] p-3 shadow-xl backdrop-blur-xl space-y-2"
                  >
                    <div className="text-[11px] text-[var(--fg-muted)]">输入后将自动附加到网关链接与二维码（仅存当前会话，不影响 CDN/Raw）。</div>
                    <input
                      type="password"
                      autoFocus
                      value={keyDraft}
                      onChange={(e) => setKeyDraft(e.target.value)}
                      placeholder="输入 SUB_KEY"
                      className="w-full rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2.5 py-1.5 text-xs font-mono outline-none"
                    />
                    <div className="flex items-center justify-end gap-2">
                      {subKey && (
                        <button
                          type="button"
                          onClick={() => {
                            setStoredSubKey('')
                            setSubKey('')
                            setKeyDraft('')
                            setKeyPromptOpen(false)
                            toast.success('已清除会话 SUB_KEY')
                          }}
                          className="control-btn px-2 py-1 text-[11px] text-[var(--fg-muted)] hover:text-[var(--fg)] cursor-pointer"
                        >
                          清除
                        </button>
                      )}
                      <button
                        type="submit"
                        className="control-btn rounded-lg bg-[var(--primary)] px-2.5 py-1 text-[11px] font-medium text-white cursor-pointer"
                      >
                        应用
                      </button>
                    </div>
                  </form>
                )}
              </div>
            )}
            {data?.mode === 'local-preview' && (
              <span className="hidden sm:inline-flex items-center gap-1.5 rounded-full border border-[var(--cyan)]/30 bg-[var(--cyan-soft)] px-2.5 py-1 text-[11px] font-medium text-[var(--cyan)]">
                本地实时预览
              </span>
            )}
            <button
              type="button"
              onClick={load}
              disabled={loading}
              className="control-btn inline-flex items-center gap-1.5 border border-[var(--border)] bg-[var(--surface)] hover:border-[var(--border-strong)] hover:text-[var(--fg)] px-2.5 py-1.5 text-xs font-medium text-[var(--fg-muted)] cursor-pointer disabled:opacity-60"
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
            <div className="space-y-4">
              <div className="hero-surface h-48 flex flex-col items-center justify-center gap-3 text-sm text-[var(--fg-subtle)]">
                <Loader2 className="h-6 w-6 animate-spin text-[var(--cyan)]" />
                正在同步最新节点情报与订阅池…
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
                {[0, 1, 2, 3].map((i) => (
                  <div key={i} className="card h-28 animate-pulse bg-[var(--surface-muted)]" />
                ))}
              </div>
            </div>
          ) : error && !data ? (
            <div className="card p-10 text-center">
              <p className="text-sm text-[var(--bad)] font-medium">数据加载失败：{error}</p>
              <button
                type="button"
                onClick={load}
                className="control-btn btn-primary-glow mt-4 px-5 py-2 text-xs font-semibold cursor-pointer"
              >
                重试连接
              </button>
            </div>
          ) : data ? (
            <>
              {data.degraded && (
                <div className="mb-4 rounded-xl border border-[var(--warn)]/40 bg-[var(--warn-soft)] px-4 py-3 text-xs text-[var(--warn)]">
                  {data.readmeOk === false
                    ? 'README 数据拉取失败，节点统计与地区订阅表暂不可用；以下仅展示源健康与机场池数据。'
                    : data.healthOk === false
                      ? '上游源健康数据拉取失败，源健康统计暂不可用。'
                      : data.sourcesDegraded
                        ? data.totals.sourcesFailed > 0
                          ? `上游源异常 ${data.totals.sourcesFailed} 个，采集器或源健康数据可能不完整。`
                          : '采集器数据异常或缺失，采集器原始池指标可能不完整。'
                        : '部分上游数据源拉取失败，页面数据可能不完整。'}
                </div>
              )}
              {view === 'overview' && (
                <OverviewView
                  data={data}
                  linkMode={linkMode}
                  subKey={subKey}
                  onLinkModeChange={setLinkMode}
                  onNavigate={handleNavigate}
                  onOpenQr={(title, url) => setQrState({ title, url })}
                  onOpenCommand={() => setCmdOpen(true)}
                  dark={dark}
                />
              )}
              {view === 'subscriptions' && (
                <SubscriptionsView
                  key={subTab}
                  data={data}
                  initialTab={subTab}
                  linkMode={linkMode}
                  subKey={subKey}
                  onLinkModeChange={setLinkMode}
                  onOpenQr={(title, url) => setQrState({ title, url })}
                  onOpenPreview={openPreview}
                />
              )}
              {view === 'sources' && (
                <SourcesView
                  data={data}
                  subKey={subKey}
                  onSubKeyChange={(next) => {
                    setStoredSubKey(next)
                    setSubKey(next)
                    setKeyDraft(next)
                  }}
                />
              )}
              {view === 'guide' && <GuideView />}
            </>
          ) : null}
        </div>
      </main>

      {data && (
        <CommandPalette
          open={cmdOpen}
          data={data}
          linkMode={linkMode}
          subKey={subKey}
          dark={dark}
          onClose={() => setCmdOpen(false)}
          onNavigate={handleNavigate}
          onToggleTheme={toggleTheme}
        />
      )}
      {qrState && <QrModal title={qrState.title} url={qrState.url} onClose={() => setQrState(null)} />}
      {previewState && (
        <PreviewModal
          title={previewState.title}
          file={previewState.file}
          loading={previewState.loading}
          nodes={previewState.nodes}
          error={previewState.error}
          onClose={closePreview}
        />
      )}
    </div>
  )
}
