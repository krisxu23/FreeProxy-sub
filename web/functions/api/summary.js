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

export async function onRequestOptions() {
  return corsPreflightResponse()
}

export async function onRequestGet({ env }) {
  const owner = getOwner(env)
  const settled = await Promise.allSettled([
    fetchUpstreamText(rawGitHubUrl(owner, 'FreeProxy-sub', 'README.md'), env, 120),
    fetchUpstreamText(rawGitHubUrl(owner, 'FreeProxy-sub', 'output/sources_health.json'), env, 120),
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
    return jsonResponse({ error: 'All core upstream sources failed' }, 502, 10, true)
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

  return jsonResponse(
    {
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
    200,
    degraded ? 30 : 120,
  )
}
