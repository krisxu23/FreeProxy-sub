import { fetchUpstreamText, getOwner, isAuthorized, jsonResponse, maskUrl, rawGitHubUrl, readNonEmptyLines } from '../_shared.js'

const FILE_MAP = {
  valid: 'output/airport-pool/valid-domains.txt',
  domains: 'output/airport-pool/domains.txt',
  blocked: 'output/airport-pool/blocked-domains.txt',
  subscribes: 'output/airport-pool/subscribes.txt',
}

export async function onRequestGet({ request, env }) {
  const url = new URL(request.url)
  const tab = url.searchParams.get('tab') || 'valid'
  const filePath = FILE_MAP[tab]
  if (!filePath) return jsonResponse({ error: 'Invalid tab' }, 400, 10)

  const owner = getOwner(env)
  try {
    const raw = await fetchUpstreamText(rawGitHubUrl(owner, 'FreeProxy-sub', filePath), env, 300)
    const lines = readNonEmptyLines(raw)
    const unlocked = tab === 'subscribes' && isAuthorized(request, env, true)

    const items = lines.slice(0, 650).map((line) => {
      if (tab === 'valid') return { value: line, meta: '健康产出' }
      if (tab === 'domains') return { value: line.split('\t')[0].trim(), meta: '待检候选' }
      if (tab === 'blocked') {
        const [dom, dt] = line.split('\t')
        return { value: dom.trim(), meta: dt ? `冷却自 ${dt.trim()} (14d)` : '14d 冷却中' }
      }
      return unlocked
        ? { value: line, meta: '已解锁' }
        : { value: maskUrl(line), meta: '已脱敏 (需 SUB_KEY)', masked: true }
    })

    return jsonResponse(
      { tab, total: lines.length, items, keyProtected: tab === 'subscribes' && !unlocked },
      200,
      unlocked ? 0 : 300,
      unlocked,
    )
  } catch (err) {
    return jsonResponse({ error: err?.message || 'Upstream fetch failed' }, 502, 10, true)
  }
}
