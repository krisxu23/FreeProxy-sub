import { fetchUpstreamText, getOwner, jsonResponse, parseReadmeTables, rawGitHubUrl, readNonEmptyLines } from '../_shared.js'

export async function onRequestGet({ env }) {
  const owner = getOwner(env)
  try {
    const [readme, healthRaw, subsRaw, validRaw, domRaw, blockedRaw] = await Promise.all([
      fetchUpstreamText(rawGitHubUrl(owner, 'FreeProxy-sub', 'README.md'), env, 120),
      fetchUpstreamText(rawGitHubUrl(owner, 'FreeProxy-sub', 'output/sources_health.json'), env, 120),
      fetchUpstreamText(rawGitHubUrl(owner, 'FreeProxy-sub', 'output/airport-pool/subscribes.txt'), env, 300),
      fetchUpstreamText(rawGitHubUrl(owner, 'FreeProxy-sub', 'output/airport-pool/valid-domains.txt'), env, 300),
      fetchUpstreamText(rawGitHubUrl(owner, 'FreeProxy-sub', 'output/airport-pool/domains.txt'), env, 300),
      fetchUpstreamText(rawGitHubUrl(owner, 'FreeProxy-sub', 'output/airport-pool/blocked-domains.txt'), env, 300),
    ])

    const tables = parseReadmeTables(readme)
    const health = JSON.parse(healthRaw)
    const totalMatch = readme.match(/Mihomo \/ Clash \(YAML 格式\)\*\*\s*\|\s*`(\d+)`/)
    const pnhSource = (health.sources || []).find((s) => (s.url || '').includes('ProxyNodeHub'))

    return jsonResponse(
      {
        mode: 'cloudflare-pages',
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
      120,
    )
  } catch (err) {
    return jsonResponse({ error: err?.message || 'Upstream fetch failed' }, 502, 10, true)
  }
}
