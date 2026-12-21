import type { PoolResponse, PoolTab, SummaryData } from '../types'

export async function fetchSummary(): Promise<SummaryData> {
  const res = await fetch('/api/summary', { cache: 'no-store' })
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
  return (await res.json()) as SummaryData
}

export async function fetchPool(tab: PoolTab, key = ''): Promise<PoolResponse> {
  const qs = new URLSearchParams({ tab })
  const headers: Record<string, string> = {}
  if (key.trim()) headers['X-Sub-Key'] = key.trim()
  const res = await fetch(`/api/pool?${qs.toString()}`, { cache: 'no-store', headers })
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
  return (await res.json()) as PoolResponse
}

export async function fetchPreview(yamlFile: string): Promise<string[]> {
  const qs = new URLSearchParams({ file: yamlFile })
  const res = await fetch(`/api/preview?${qs.toString()}`, { cache: 'no-store' })
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
  const data = (await res.json()) as { nodes?: string[] }
  return data.nodes || []
}
