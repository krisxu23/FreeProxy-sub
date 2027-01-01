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
  parseReadmeTables,
  rawGitHubUrl,
  readNonEmptyLines,
} from '../_shared.js'

const SUMMARY_UPSTREAM_CACHE_TTL_SEC = 12
const inflightSummary = new Map()

export async function onRequestOptions() {
  return corsPreflightResponse()
}

async function buildSummary(env) {
  const owner = getOwner(env)
  const settled = await Promise.allSettled([
    fetchUpstreamText(rawGitHubUrl(owner, 'FreeProxy-sub', 'README.md'), env, SUMMARY_UPSTREAM_CACHE_TTL_SEC),
    fetchUpstreamText(rawGitHubUrl(owner, 'FreeProxy-sub', 'output/sources_health.json'), env, SUMMARY_UPSTREAM_CACHE_TTL_SEC),
    fetchAirportPoolText(owner, 'subscribes.txt', env, 300),
    fetchAirportPoolText(owner, 'valid-domains.txt', env, 300),
    fetchAirportPoolText(owner, 'domains.txt', env, 300),
    fetchAirportPoolText(owner, 'blocked-domains.txt', env, 300),
  ])

  const val = (idx) => (settled[idx].status === 'fulfilled' ? settled[idx].value : '')
  const readme = val(0)
  const readmeOk = Boolean(readme)
  const { health, ok: healthOk } = parseHealthPayload(val(1))
  const fetchFailed = settled.filter((r) => r.status === 'rejected').length > 0
  const subsRaw = val(2)
  const validRaw = val(3)
  const domRaw = val(4)
  const blockedRaw = val(5)

  if (!readmeOk && !healthOk) {
    return { payload: { error: 'All core upstream sources failed' }, status: 502, maxAge: 10, isPrivate: true }
  }

  const tables = parseReadmeTables(readme)
  const totalMatch = readme.match(/Mihomo \/ Clash \(YAML 格式\)\*\*\s*\|\s*`(\d+)`/)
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
  const degraded = fetchFailed || !readmeOk || !healthOk || sourcesDegraded

  return {
    payload: {
      mode: 'cloudflare-pages',
      degraded,
      readmeOk,
      healthOk,
      sourcesDegraded,
      updatedAt: health.timestamp_utc || null,
      totals: {
        nodes: totalMatch ? Number(totalMatch[1]) : 0,
        residential: tables.residential.find((r) => r.code === 'ALL')?.count ?? 0,
        socksHttps: tables.socksHttps.find((r) => r.code === 'ALL')?.count ?? 0,
        airport: tables.airport.find((r) => r.code === 'ALL')?.count ?? 0,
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
      tables,
      sources: shownSources,
      sourcesTruncated: sources.length > shownSources.length,
      keyProtected: Boolean((env?.SUB_KEY || '').trim()),
    },
    status: 200,
    maxAge: degraded ? 15 : 30,
    isPrivate: false,
  }
}

export async function onRequestGet({ env }) {
  const owner = getOwner(env)
  // R4-11: 分桶键必须纳入完整凭据值, 仅用布尔值会导致不同 SUB_KEY/GITHUB_TOKEN 的请求串数据
  const subKey = (env?.SUB_KEY || '').trim()
  const ghToken = (env?.GITHUB_TOKEN || '').trim()
  const key = `${owner}|${subKey.length}:${subKey.slice(0, 4)}${subKey.length > 4 ? subKey.slice(-4) : ''}|${ghToken.length}:${ghToken.slice(0, 4)}${ghToken.length > 4 ? ghToken.slice(-4) : ''}`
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
  return jsonResponse(result.payload, result.status, result.maxAge, result.isPrivate, extraHeaders)
}
