import { useEffect, useRef, useState } from 'react'

interface AnimatedNumberProps {
  value: number
  duration?: number
  format?: (n: number) => string
}

export function AnimatedNumber({ value, duration = 680, format = (n) => Math.round(n).toLocaleString() }: AnimatedNumberProps) {
  const [display, setDisplay] = useState(value)
  const currentRef = useRef(value)

  useEffect(() => {
    const startVal = currentRef.current
    if (startVal === value) return
    if (duration <= 0) {
      currentRef.current = value
      setDisplay(value)
      return
    }
    const prefersReduced =
      typeof window !== 'undefined' && window.matchMedia?.('(prefers-reduced-motion: reduce)').matches
    if (prefersReduced) {
      currentRef.current = value
      setDisplay(value)
      return
    }
    let raf = 0
    const start = performance.now()
    const tick = (now: number) => {
      const progress = Math.min((now - start) / duration, 1)
      const eased = 1 - Math.pow(1 - progress, 3)
      const next = startVal + (value - startVal) * eased
      currentRef.current = next
      setDisplay(next)
      if (progress < 1) {
        raf = requestAnimationFrame(tick)
      } else {
        currentRef.current = value
      }
    }
    raf = requestAnimationFrame(tick)
    return () => cancelAnimationFrame(raf)
  }, [value, duration])

  return <>{format(display)}</>
}
