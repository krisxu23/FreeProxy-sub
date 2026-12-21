import type { HTMLAttributes, MouseEvent, ReactNode } from 'react'

interface SpotlightCardProps extends HTMLAttributes<HTMLDivElement> {
  children: ReactNode
}

export function SpotlightCard({ children, className = '', onMouseMove, ...rest }: SpotlightCardProps) {
  const handleMove = (e: MouseEvent<HTMLDivElement>) => {
    const rect = e.currentTarget.getBoundingClientRect()
    e.currentTarget.style.setProperty('--mx', `${e.clientX - rect.left}px`)
    e.currentTarget.style.setProperty('--my', `${e.clientY - rect.top}px`)
    onMouseMove?.(e)
  }

  return (
    <div onMouseMove={handleMove} className={`card spotlight-card ${className}`} {...rest}>
      {children}
    </div>
  )
}
