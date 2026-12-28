import { fetchAirportPoolText, fetchUpstreamText, getOwner, isAuthorized, rawGitHubUrl, resolveSubTarget } from '../_shared.js'

export async function onRequestOptions() {
  return new Response(null, {
    status: 204,
    headers: {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, OPTIONS',
      'Access-Control-Allow-Headers': 'X-Sub-Key, Content-Type',
      'Access-Control-Max-Age': '86400',
    },
  })
}

export async function onRequestGet({ request, env, params }) {
  const rel = Array.isArray(params.path) ? params.path.join('/') : String(params.path || '')
  const owner = getOwner(env)

  if (rel === 'raw/aggregator') {
    if (!isAuthorized(request, env, true)) {
      return new Response('Unauthorized: configure SUB_KEY and pass X-Sub-Key or ?key=...', { status: 401 })
    }
    try {
      const text = await fetchAirportPoolText(owner, 'subscribes.txt', env, 0)
      return new Response(text, { headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'private, no-store' } })
    } catch (err) {
      const st = err?.status === 404 ? 404 : 502
      return new Response(err?.message || 'Upstream fetch failed', { status: st })
    }
  }

  if (!isAuthorized(request, env, false)) {
    return new Response('Unauthorized', { status: 401 })
  }
  const hasKey = Boolean((env?.SUB_KEY || '').trim())

  const pair = resolveSubTarget(rel)
  if (!pair) return new Response('Not Found', { status: 404 })

  try {
    const text = await fetchUpstreamText(rawGitHubUrl(owner, pair[0], pair[1]), env, 60)
    return new Response(text, {
      headers: {
        'Content-Type': pair[1].endsWith('.yaml') ? 'text/yaml; charset=utf-8' : 'text/plain; charset=utf-8',
        'Cache-Control': hasKey ? 'private, no-store' : 'public, max-age=60',
      },
    })
  } catch (err) {
    const st = err?.status === 404 ? 404 : 502
    return new Response(err?.message || 'Upstream fetch failed', { status: st })
  }
}
