import {
  computePnh,
  corsPreflightResponse,
  fetchAirportPoolText,
  fetchUpstreamText,
  getOwner,
  isCollectorSourceUrl,
  jsonResponse,
  MAX_SOURCES,
  normalizeHealthCounts,
  normalizeSourceItem,
  parseHealthPayload,
  parseManifestPayload,
  parseReadmeTables,
  rawGitHubUrl,
  readNonEmptyLines,
} from '../_shared.js'

const SUMMARY_UPSTREAM_CACHE_TTL_SEC = 12
const inflightSummary = new Map()

async function sha256Hex(value) {
  const data = new TextEncoder().encode(value)
  const digest = await globalThis.crypto.subtle.digest('SHA-256', data)
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('')
}

export async function onRequestOptions({ env } = {}) {
  return corsPreflightResponse(Boolean((env?.GITHUB_TOKEN || '').trim()))
}

async function buildSummary(env) {
  const owner = getOwner(env)
  const settled = await Promise.allSettled([
    fetchUpstreamText(rawGitHubUrl(owner, 'FreeProxy-sub', 'README.md'), env, SUMMARY_UPSTREAM_CACHE_TTL_SEC),
    fetchUpstreamText(rawGitHubUrl(owner, 'FreeProxy-sub', 'output/manifest.json'), env, SUMMARY_UPSTREAM_CACHE_TTL_SEC),
    fetchUpstreamText(rawGitHubUrl(owner, 'FreeProxy-sub', 'output/sources_health.json'), env, SUMMARY_UPSTREAM_CACHE_TTL_SEC),
    fetchAirportPoolText(owner, 'subscribes.txt', env, 300),
    fetchAirportPoolText(owner, 'valid-domains.txt', env, 300),
    fetchAirportPoolText(owner, 'domains.txt', env, 300),
    fetchAirportPoolText(owner, 'blocked-domains.txt', env, 300),
  ])

  const val = (idx) => (settled[idx].status === 'fulfilled' ? settled[idx].value : '')
  const readme = val(0)
  const readmeOk = Boolean(readme)
  const { manifest, ok: manifestOk } = parseManifestPayload(val(1))
  const { health, ok: healthOk } = parseHealthPayload(val(2))
  const fetchFailed = settled.filter((r) => r.status === 'rejected').length > 0
  const subsRaw = val(3)
  const validRaw = val(4)
  const domRaw = val(5)
  const blockedRaw = val(6)

  if (!readmeOk && !healthOk) {
    return { payload: { error: 'All core upstream sources failed' }, status: 502, maxAge: 10, isPrivate: true }
  }

  const tables = parseReadmeTables(readme)
  const manifestCounts = manifestOk && manifest.counts && typeof manifest.counts === 'object' ? manifest.counts : {}
  const toCount = (v) => {
    if (v === null || v === undefined || v === '') return null
    const n = Number(v)
    return Number.isFinite(n) && n >= 0 ? Math.floor(n) : null
  }
  const pickManifestCount = (...keys) => {
    for (const key of keys) {
      const n = toCount(manifestCounts[key])
      if (n !== null) return n
    }
    return null
  }
  const readmeAllCount = (rows) => (Array.isArray(rows) ? rows.find((r) => r.code === 'ALL')?.count : undefined)
  const manifestResidential = pickManifestCount('residential', 'residential_total', 'residential_uri')
  const manifestSocksHttps = pickManifestCount('socks_https')
  const manifestAirport = pickManifestCount('airport')
  const withManifestAllRow = (rows, count, txtPath, yamlPath, flag, label) => {
    if (!readmeOk || !Array.isArray(rows) || rows.some((r) => r.code === 'ALL') || count === null || count <= 0) return rows
    return [{ flag, label, code: 'ALL', count, txtPath, yamlPath }, ...rows]
  }
  const tablesWithManifest = {
    ...tables,
    residential: withManifestAllRow(tables.residential, manifestResidential, 'residential.txt', 'residential-clash.yaml', '🏠', '全部家宽合计'),
    socksHttps: withManifestAllRow(tables.socksHttps, manifestSocksHttps, 'socks-https.txt', 'socks-https-clash.yaml', '🔌', 'HTTPS / SOCKS5 合计'),
    airport: withManifestAllRow(tables.airport, manifestAirport, 'airport.txt', 'airport-clash.yaml', '🛫', '全部机场合计'),
  }
  const sources = Array.isArray(health.sources)
    ? health.sources
        .filter((s) => s && typeof s === 'object' && !Array.isArray(s))
        .map(normalizeSourceItem)
    : []
  const shownSources = sources.slice(0, MAX_SOURCES)
  const pnh = computePnh(sources, owner)
  const counts = normalizeHealthCounts(health, sources)
  const failedSources = counts.failedSources
  const totalSources = counts.totalSources
  const collectorSources = sources.filter((s) => isCollectorSourceUrl(s.url, owner))
  const collectorDegraded = healthOk && collectorSources.length > 0 && pnh.ok === false
  const sourcesDegraded =
    healthOk && (collectorDegraded || (failedSources > 0 && failedSources >= Math.max(5, Math.ceil(totalSources * 0.1))))
  const degraded = fetchFailed || !readmeOk || !manifestOk || !healthOk || sourcesDegraded

  return {
    payload: {
      mode: 'cloudflare-pages',
      degraded,
      readmeOk,
      healthOk,
      sourcesDegraded,
      updatedAt: health.timestamp_utc || null,
      totals: {
        nodes: manifestOk ? manifest.counts.total : 0,
        residential: manifestResidential ?? readmeAllCount(tables.residential) ?? 0,
        socksHttps: manifestSocksHttps ?? readmeAllCount(tables.socksHttps) ?? 0,
        airport: manifestAirport ?? readmeAllCount(tables.airport) ?? 0,
        rawUnique: counts.rawUnique,
        sourcesOk: counts.okSources,
        sourcesFailed: failedSources,
        sourcesTotal: totalSources,
      },
      aggregator: {
        subscribes: readNonEmptyLines(subsRaw).length,
        validDomains: readNonEmptyLines(validRaw).length,
        domains: readNonEmptyLines(domRaw).length,
        blocked: readNonEmptyLines(blockedRaw).length,
      },
      pnh,
      tables: tablesWithManifest,
      sources: shownSources,
      sourcesTruncated: sources.length > shownSources.length,
      keyProtected: Boolean((env?.SUB_KEY || '').trim()),
    },
    status: 200,
    maxAge: degraded ? 15 : 30,
    isPrivate: Boolean((env?.GITHUB_TOKEN || '').trim()),
  }
}

export async function onRequestGet({ env }) {
  const owner = getOwner(env)
  // S6-04: summary 仅暴露 SUB_KEY 是否存在, 不按凭据原文分桶; GITHUB_TOKEN 使用完整 SHA-256 摘要
  const hasSubKey = Boolean((env?.SUB_KEY || '').trim())
  const ghToken = (env?.GITHUB_TOKEN || '').trim()
  const ghDigest = ghToken ? await sha256Hex(ghToken) : 'none'
  const key = `${owner}|${hasSubKey ? '1' : '0'}|${ghDigest}`
  let pending = inflightSummary.get(key)
  if (!pending) {
    pending = buildSummary(env).finally(() => {
      if (inflightSummary.get(key) === pending) inflightSummary.delete(key)
    })
    inflightSummary.set(key, pending)
  }
  const result = await pending
  const extraHeaders = result.isPrivate
    ? {}
    : { 'Cache-Control': `public, max-age=${result.maxAge}, stale-while-revalidate=60` }
  const allowCors = !Boolean((env?.GITHUB_TOKEN || '').trim())
  return jsonResponse(result.payload, result.status, result.maxAge, result.isPrivate, extraHeaders, allowCors)
}
