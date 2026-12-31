export type ViewId = 'overview' | 'subscriptions' | 'sources' | 'guide'
export type LinkMode = 'gateway' | 'cdn' | 'raw'
export type SubFormat = 'yaml' | 'txt'
export type SubCategory = 'all' | 'residential' | 'socks-https' | 'airport' | 'country'
export type PoolTab = 'valid' | 'domains' | 'blocked' | 'subscribes'

export interface RegionRow {
  flag: string
  label: string
  code: string
  count: number
  txtPath: string
  yamlPath: string
  concordYamlPath?: string
}

export interface SourceHealthItem {
  url: string
  resolved_url?: string
  source_type?: string
  ok: boolean
  status_code?: number | null
  raw_count: number
  error?: string | null
  elapsed_ms: number
}

export interface SummaryData {
  mode: string
  degraded?: boolean
  readmeOk?: boolean
  healthOk?: boolean
  sourcesDegraded?: boolean
  updatedAt: string | null
  totals: {
    nodes: number
    residential: number
    socksHttps: number
    airport: number
    rawUnique: number
    sourcesOk: number
    sourcesFailed: number
    sourcesTotal: number
  }
  aggregator: {
    subscribes: number
    validDomains: number
    domains: number
    blocked: number
  }
  pnh: {
    rawCount: number
    ok: boolean
    elapsedMs: number
  }
  tables: {
    residential: RegionRow[]
    socksHttps: RegionRow[]
    airport: RegionRow[]
    country: RegionRow[]
  }
  sources: SourceHealthItem[]
  sourcesTruncated?: boolean
  // 是否在部署环境配置了 SUB_KEY（/api/summary 契约，与 /api/pool 的 masked 不同）
  keyProtected: boolean
}

export interface PoolResponse {
  tab: PoolTab
  total: number
  shown?: number
  truncated?: boolean
  items: Array<{ value: string; meta?: string; masked?: boolean }>
  // 本次响应中的 subscribes 链接是否被脱敏（/api/pool 契约）
  masked: boolean
}
