import { fetchUpstreamText, getOwner, isAuthorized, rawGitHubUrl } from '../_shared.js'

const STATIC_MAP = {
  'all.yaml': ['FreeProxy-sub', 'output/clash.yaml'],
  'all.txt': ['FreeProxy-sub', 'output/v2ray.txt'],
  'res.yaml': ['FreeProxy-sub', 'output/residential-clash.yaml'],
  'res.txt': ['FreeProxy-sub', 'output/residential.txt'],
  'airport.yaml': ['FreeProxy-sub', 'output/airport-clash.yaml'],
  'airport.txt': ['FreeProxy-sub', 'output/airport.txt'],
  'raw/pnh': ['ProxyNodeHub', 'output/subscriptions.txt'],
}

export async function onRequestGet({ request, env, params }) {
  const rel = Array.isArray(params.path) ? params.path.join('/') : String(params.path || '')
  const owner = getOwner(env)

  if (rel === 'raw/aggregator') {
    if (!isAuthorized(request, env, true)) {
      return new Response('Unauthorized: configure SUB_KEY and pass ?key=... or X-Sub-Key', { status: 401 })
    }
    try {
      const text = await fetchUpstreamText(rawGitHubUrl(owner, 'FreeProxy-sub', 'output/airport-pool/subscribes.txt'), env, 0)
      return new Response(text, { headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'private, no-store' } })
    } catch (err) {
      return new Response(err?.message || 'Upstream fetch failed', { status: 502 })
    }
  }

  if (!isAuthorized(request, env, false)) {
    return new Response('Unauthorized', { status: 401 })
  }
  const hasKey = Boolean((env?.SUB_KEY || '').trim())

  let pair = STATIC_MAP[rel]
  if (!pair) {
    const mRes = rel.match(/^res\/([A-Z]+)\.(txt|yaml)$/)
    const mAir = rel.match(/^airport\/([A-Z]+)\.(txt|yaml)$/)
    const mCty = rel.match(/^country\/([A-Z]+)\.(txt|yaml)$/)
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
    return new Response(err?.message || 'Upstream fetch failed', { status: 502 })
  }
}
