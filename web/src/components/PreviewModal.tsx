import { useEffect, useRef } from 'react'
import { Loader2, Terminal, X } from 'lucide-react'

interface PreviewModalProps {
  title: string
  file: string
  loading: boolean
  nodes: string[]
  error: string | null
  onClose: () => void
}

export function PreviewModal({ title, file, loading, nodes, error, onClose }: PreviewModalProps) {
  const closeBtnRef = useRef<HTMLButtonElement>(null)

  useEffect(() => {
    const prev = document.activeElement instanceof HTMLElement ? document.activeElement : null
    requestAnimationFrame(() => closeBtnRef.current?.focus())
    return () => {
      if (prev && prev.isConnected) requestAnimationFrame(() => prev.focus())
    }
  }, [])

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose])

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-md p-4"
      role="dialog"
      aria-modal="true"
      aria-label={title}
      onClick={onClose}
    >
      <div
        className="w-full max-w-md rounded-2xl border border-[var(--border-strong)] bg-[var(--surface-solid)] p-5 shadow-2xl zoom-in"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between gap-2 pb-3 border-b border-[var(--border)]">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-[var(--cyan-soft)] text-[var(--cyan)]">
              <Terminal className="h-4 w-4" />
            </div>
            <div className="min-w-0">
              <h3 className="text-sm font-bold truncate">{title}</h3>
              <div className="text-[11px] font-mono text-[var(--fg-subtle)] truncate">{file}</div>
            </div>
          </div>
          <button
            ref={closeBtnRef}
            type="button"
            onClick={onClose}
            aria-label="关闭弹窗"
            className="control-btn p-1.5 text-[var(--fg-subtle)] hover:bg-[var(--surface-hover)] hover:text-[var(--fg)] cursor-pointer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="mt-4 min-h-[120px]">
          {loading ? (
            <div className="flex items-center justify-center gap-2 py-10 text-xs text-[var(--fg-subtle)]">
              <Loader2 className="h-4 w-4 animate-spin text-[var(--cyan)]" />
              正在加载节点预览…
            </div>
          ) : error ? (
            <div className="rounded-xl bg-[var(--bad-soft)] text-[var(--bad)] px-3 py-2 text-xs">{error}</div>
          ) : nodes.length === 0 ? (
            <div className="py-8 text-center text-xs text-[var(--fg-subtle)]">暂无可预览的节点名称</div>
          ) : (
            <ul className="space-y-1.5">
              {nodes.map((name, i) => (
                <li
                  key={`${name}-${i}`}
                  className="flex items-center gap-2 rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] px-3 py-2 text-xs font-mono"
                >
                  <span className="text-[10px] text-[var(--cyan)] tabular-nums w-4 shrink-0">
                    {String(i + 1).padStart(2, '0')}
                  </span>
                  <span className="truncate">{name}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </div>
  )
}
