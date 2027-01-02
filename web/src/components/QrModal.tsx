import { useEffect, useRef, useState } from 'react'
import { Check, Copy, X } from 'lucide-react'
import { QRCodeSVG } from 'qrcode.react'
import { toast } from 'sonner'
import { copyText } from '../lib/clipboard'

interface QrModalProps {
  title: string
  url: string
  onClose: () => void
}

export function QrModal({ title, url, onClose }: QrModalProps) {
  const [copied, setCopied] = useState(false)
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null)
  const closeBtnRef = useRef<HTMLButtonElement>(null)

  useEffect(() => {
    const prev = document.activeElement instanceof HTMLElement ? document.activeElement : null
    requestAnimationFrame(() => closeBtnRef.current?.focus())
    return () => {
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current)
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

  const copy = async () => {
    if (!url) return
    const ok = await copyText(url)
    if (!ok) return
    setCopied(true)
    toast.success('已复制订阅链接')
    if (copyTimerRef.current) clearTimeout(copyTimerRef.current)
    copyTimerRef.current = setTimeout(() => setCopied(false), 1600)
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-md p-4"
      role="dialog"
      aria-modal="true"
      aria-label={title}
      onClick={onClose}
    >
      <div
        className="w-full max-w-sm rounded-2xl border border-[var(--border-strong)] bg-[var(--surface-solid)] p-5 shadow-2xl zoom-in"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between gap-2 pb-3 border-b border-[var(--border)]">
          <h3 className="text-sm font-bold truncate">{title}</h3>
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

        <div className="my-5 flex flex-col items-center gap-3">
          <div className="rounded-2xl border-2 border-[var(--cyan)]/30 bg-white p-3.5 shadow-[0_0_32px_-8px_rgba(34,211,238,0.45)]">
            <QRCodeSVG value={url} size={184} level="M" />
          </div>
          <p className="text-xs text-[var(--fg-subtle)] text-center">使用 Shadowrocket / Clash Verge / FlClash 扫码导入</p>
        </div>

        <div className="rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] px-3 py-2 text-[11px] font-mono break-all text-[var(--fg-muted)]">
          {url}
        </div>

        <button
          type="button"
          onClick={copy}
          className="control-btn btn-primary-glow mt-4 w-full flex items-center justify-center gap-2 py-2.5 text-sm font-semibold cursor-pointer"
        >
          {copied ? <Check className="h-4 w-4" /> : <Copy className="h-4 w-4" />}
          <span>{copied ? '已复制链接' : '复制订阅链接'}</span>
        </button>
      </div>
    </div>
  )
}
