import { fetchAirportPoolText, fetchUpstreamText, getOwner, jsonResponse, parseReadmeTables, rawGitHubUrl, readNonEmptyLines } from '../_shared.js'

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
  const degraded = settled.filter((r) => r.status === 'rejected').length > 0
  const readme = val(0)
  let health = {}
  try {
    health = val(1) ? JSON.parse(val(1)) : {}
  } catch {
    health = {}
  }
  const subsRaw = val(2)
  const validRaw = val(3)
  const domRaw = val(4)
  const blockedRaw = val(5)

  const tables = parseReadmeTables(readme)
  const totalMatch = readme.match(/Mihomo \/ Clash \(YAML 格式\)\*\*\s*\|\s*`(\d+)`/)
  const pnhSource = (health.sources || []).find((s) => (s.url || '').includes('ProxyNodeHub'))

  if (!readme && !healthRawOk(settled[1])) {
    return jsonResponse({ error: 'All core upstream sources failed' }, 502, 10, true)
  }

  return jsonResponse(
    {
      mode: 'cloudflare-pages',
      degraded,
      updatedAt: health.timestamp_utc || new Date().toISOString(),
      totals: {
        nodes: totalMatch ? Number(totalMatch[1]) : 0,
        residential: tables.residential.find((r) => r.code === 'ALL')?.count ?? 0,
        airport: tables.airport.find((r) => r.code === 'ALL')?.count ?? 0,
        rawUnique: health.total_raw_unique || 0,
        sourcesOk: health.ok_sources || 0,
        sourcesFailed: health.failed_sources || 0,
        sourcesTotal: health.total_sources || 0,
      },
      aggregator: {
        subscribes: readNonEmptyLines(subsRaw).length,
        validDomains: readNonEmptyLines(validRaw).length,
        domains: readNonEmptyLines(domRaw).length,
        blocked: readNonEmptyLines(blockedRaw).length,
      },
      pnh: {
        rawCount: pnhSource?.raw_count || 0,
        ok: Boolean(pnhSource?.ok ?? true),
        elapsedMs: pnhSource?.elapsed_ms || 0,
      },
      tables,
      sources: (health.sources || []).slice(0, 140),
      keyProtected: Boolean((env?.SUB_KEY || '').trim()),
    },
    200,
    degraded ? 30 : 120,
  )
}

function healthRawOk(item) {
  return item && item.status === 'fulfilled' && Boolean(item.value)
}
