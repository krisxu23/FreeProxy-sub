import { useEffect } from 'react'
import { Loader2, X } from 'lucide-react'

interface PreviewModalProps {
  title: string
  file: string
  loading: boolean
  nodes: string[]
  error: string | null
  onClose: () => void
}

export function PreviewModal({ title, file, loading, nodes, error, onClose }: PreviewModalProps) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose])

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4"
      role="dialog"
      aria-modal="true"
      aria-label={title}
      onClick={onClose}
    >
      <div className="card w-full max-w-md p-5 shadow-xl fade-in" onClick={(e) => e.stopPropagation()}>
        <div className="flex items-center justify-between gap-2 pb-3 border-b border-[var(--border)]">
          <div className="min-w-0">
            <h3 className="text-sm font-semibold truncate">{title}</h3>
            <div className="text-[11px] font-mono text-[var(--fg-subtle)] truncate">{file}</div>
          </div>
          <button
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
              <Loader2 className="h-4 w-4 animate-spin" />
              正在加载节点预览…
            </div>
          ) : error ? (
            <div className="rounded-md bg-[var(--bad-soft)] text-[var(--bad)] px-3 py-2 text-xs">{error}</div>
          ) : nodes.length === 0 ? (
            <div className="py-8 text-center text-xs text-[var(--fg-subtle)]">暂无可预览的节点名称</div>
          ) : (
            <ul className="space-y-1.5">
              {nodes.map((name, i) => (
                <li
                  key={`${name}-${i}`}
                  className="rounded-md border border-[var(--border)] bg-[var(--surface-muted)] px-3 py-2 text-xs font-mono truncate"
                >
                  {name}
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </div>
  )
}
