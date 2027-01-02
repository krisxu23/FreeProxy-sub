import { fetchAirportPoolText, fetchUpstreamText, getOwner, isAuthorized, rawGitHubUrl, resolveSubTarget } from '../_shared.js'

const CORS_HEADERS = { 'Access-Control-Allow-Origin': '*' }

function textResponse(body, status = 200, headers = {}, isPrivate = false) {
  return new Response(body, { status, headers: { ...(isPrivate ? {} : CORS_HEADERS), ...headers } })
}

export async function onRequestOptions({ env } = {}) {
  const isPrivate = Boolean((env?.GITHUB_TOKEN || '').trim())
  return new Response(null, {
    status: 204,
    headers: {
      ...(isPrivate ? {} : CORS_HEADERS),
      'Access-Control-Allow-Methods': 'GET, OPTIONS',
      'Access-Control-Allow-Headers': 'X-Sub-Key, Content-Type',
      'Access-Control-Max-Age': '86400',
    },
  })
}

export async function onRequestGet({ request, env, params }) {
  const rel = Array.isArray(params.path) ? params.path.join('/') : String(params.path || '')
  const owner = getOwner(env)
  const hasKey = Boolean((env?.SUB_KEY || '').trim())
  const isPrivateRepo = Boolean((env?.GITHUB_TOKEN || '').trim())

  if (rel === 'raw/aggregator') {
    if (!isAuthorized(request, env, true)) {
      return textResponse('Unauthorized: configure SUB_KEY and pass X-Sub-Key or ?key=...', 401, {}, isPrivateRepo)
    }
    try {
      const text = await fetchAirportPoolText(owner, 'subscribes.txt', env, 0)
      return textResponse(
        text,
        200,
        { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'private, no-store' },
        isPrivateRepo,
      )
    } catch (err) {
      const st = err?.status === 404 ? 404 : 502
      // R4-24: 不把上游异常文本原样返回给客户端
      return textResponse(st === 404 ? 'Not Found' : 'Bad Gateway', st, { 'Cache-Control': 'no-store' }, isPrivateRepo)
    }
  }

  if (!isAuthorized(request, env, false)) {
    return textResponse('Unauthorized', 401, {}, isPrivateRepo)
  }

  const pair = resolveSubTarget(rel)
  if (!pair) return textResponse('Not Found', 404, {}, isPrivateRepo)

  try {
    const text = await fetchUpstreamText(rawGitHubUrl(owner, pair[0], pair[1]), env, 60)
    return textResponse(
      text,
      200,
      {
        'Content-Type': pair[1].endsWith('.yaml') ? 'text/yaml; charset=utf-8' : 'text/plain; charset=utf-8',
        'Cache-Control': hasKey || isPrivateRepo ? 'private, no-store' : 'public, max-age=60',
      },
      isPrivateRepo,
    )
  } catch (err) {
    const st = err?.status === 404 ? 404 : 502
    // R4-24: 不把上游异常文本原样返回给客户端, 且禁止缓存错误响应
    return textResponse(st === 404 ? 'Not Found' : 'Bad Gateway', st, { 'Cache-Control': 'no-store' }, isPrivateRepo)
  }
}
