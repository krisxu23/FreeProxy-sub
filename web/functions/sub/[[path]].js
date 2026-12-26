import { fetchAirportPoolText, fetchUpstreamText, getOwner, isAuthorized, rawGitHubUrl } from '../_shared.js'

const STATIC_MAP = {
  'all.yaml': ['FreeProxy-sub', 'output/clash.yaml'],
  'all.concord.yaml': ['FreeProxy-sub', 'output/concord.yaml'],
  'all.txt': ['FreeProxy-sub', 'output/v2ray.txt'],
  'res.yaml': ['FreeProxy-sub', 'output/residential-clash.yaml'],
  'res.concord.yaml': ['FreeProxy-sub', 'output/residential-concord.yaml'],
  'res.txt': ['FreeProxy-sub', 'output/residential.txt'],
  'airport.yaml': ['FreeProxy-sub', 'output/airport-clash.yaml'],
  'airport.concord.yaml': ['FreeProxy-sub', 'output/airport-concord.yaml'],
  'airport.txt': ['FreeProxy-sub', 'output/airport.txt'],
  'raw/pnh': ['ProxyNodeHub', 'output/subscriptions.txt'],
}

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

  let pair = STATIC_MAP[rel]
  if (!pair) {
    const mRes = rel.match(/^res\/([A-Z]{2})\.(txt|yaml)$/)
    const mAir = rel.match(/^airport\/([A-Z]{2})\.(txt|yaml)$/)
    const mCty = rel.match(/^country\/([A-Z]{2})\.(txt|yaml)$/)
    if (mRes) pair = ['FreeProxy-sub', mRes[2] === 'yaml' ? `output/residential-by-country/clash-${mRes[1]}.yaml` : `output/residential-by-country/${mRes[1]}.txt`]
    else if (mAir) pair = ['FreeProxy-sub', mAir[2] === 'yaml' ? `output/airport-by-country/clash-${mAir[1]}.yaml` : `output/airport-by-country/${mAir[1]}.txt`]
    else if (mCty) pair = ['FreeProxy-sub', mCty[2] === 'yaml' ? `output/by-country/clash-${mCty[1]}.yaml` : `output/by-country/${mCty[1]}.txt`]
  }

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
