import { useEffect } from 'react'
import { Copy, X } from 'lucide-react'
import { QRCodeSVG } from 'qrcode.react'
import { toast } from 'sonner'

interface QrModalProps {
  title: string
  url: string
  onClose: () => void
}

export function QrModal({ title, url, onClose }: QrModalProps) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose])

  const copy = async () => {
    await navigator.clipboard.writeText(url)
    toast.success('已复制订阅链接')
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4"
      role="dialog"
      aria-modal="true"
      aria-label={title}
      onClick={onClose}
    >
      <div className="card w-full max-w-sm p-5 shadow-xl fade-in" onClick={(e) => e.stopPropagation()}>
        <div className="flex items-center justify-between gap-2 pb-3 border-b border-[var(--border)]">
          <h3 className="text-sm font-semibold truncate">{title}</h3>
          <button
            type="button"
            onClick={onClose}
            aria-label="关闭弹窗"
            className="control-btn p-1.5 text-[var(--fg-subtle)] hover:bg-[var(--surface-hover)] hover:text-[var(--fg)] cursor-pointer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="my-5 flex flex-col items-center gap-3">
          <div className="rounded-xl border border-[var(--border)] bg-white p-3">
            <QRCodeSVG value={url} size={184} level="M" />
          </div>
          <p className="text-xs text-[var(--fg-subtle)] text-center">使用 Shadowrocket / Clash Verge / FlClash 扫码导入</p>
        </div>

        <div className="rounded-md border border-[var(--border)] bg-[var(--surface-muted)] px-3 py-2 text-[11px] font-mono break-all text-[var(--fg-muted)]">
          {url}
        </div>

        <button
          type="button"
          onClick={copy}
          className="control-btn mt-4 w-full flex items-center justify-center gap-2 bg-[var(--primary)] hover:bg-[var(--primary-hover)] text-[var(--primary-fg)] py-2 text-sm font-medium cursor-pointer"
        >
          <Copy className="h-4 w-4" />
          复制订阅链接
        </button>
      </div>
    </div>
  )
}
