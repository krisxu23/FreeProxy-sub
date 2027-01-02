import {
  corsPreflightResponse,
  fetchAirportPoolText,
  getOwner,
  getPoolFileName,
  isAuthorized,
  jsonResponse,
  maskUrl,
  readNonEmptyLines,
} from '../_shared.js'

export async function onRequestOptions({ env } = {}) {
  return corsPreflightResponse(Boolean((env?.GITHUB_TOKEN || '').trim()))
}

export async function onRequestGet({ request, env }) {
  const url = new URL(request.url)
  const tab = url.searchParams.get('tab') || 'valid'
  const isPrivateRepo = Boolean((env?.GITHUB_TOKEN || '').trim())
  const allowCors = !isPrivateRepo
  const fileName = getPoolFileName(tab)
  if (!fileName) return jsonResponse({ error: 'Invalid tab' }, 400, isPrivateRepo ? 0 : 10, isPrivateRepo, {}, allowCors)

  const owner = getOwner(env)
  const isSubscribes = tab === 'subscribes'
  const isPrivate = isSubscribes || isPrivateRepo
  try {
    const raw = await fetchAirportPoolText(owner, fileName, env, 300)
    const lines = readNonEmptyLines(raw)
    const unlocked = isSubscribes && isAuthorized(request, env, true)

    const MAX_ITEMS = 650
    const items = lines.slice(0, MAX_ITEMS).map((line) => {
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
      {
        tab,
        total: lines.length,
        shown: items.length,
        truncated: lines.length > items.length,
        items,
        masked: isSubscribes && !unlocked,
      },
      200,
      isPrivate ? 0 : 300,
      isPrivate,
      isSubscribes ? { Vary: 'X-Sub-Key' } : undefined,
      allowCors,
    )
  } catch (err) {
    // R4-24: 不把上游异常文本原样返回给客户端
    return jsonResponse(
      { error: 'Upstream fetch failed' },
      502,
      10,
      true,
      isSubscribes ? { Vary: 'X-Sub-Key' } : undefined,
      allowCors,
    )
  }
}
