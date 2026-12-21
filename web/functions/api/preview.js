import { fetchUpstreamText, getOwner, jsonResponse, rawGitHubUrl } from '../_shared.js'

export async function onRequestGet({ request, env }) {
  const url = new URL(request.url)
  const rel = (url.searchParams.get('file') || '').replace(/^\/+/, '')
  if (!rel || !/^[a-zA-Z0-9._/-]+\.yaml$/.test(rel) || rel.includes('..')) {
    return jsonResponse({ error: 'Invalid preview path' }, 400, 10)
  }
  const owner = getOwner(env)
  try {
    const text = await fetchUpstreamText(rawGitHubUrl(owner, 'FreeProxy-sub', `output/${rel}`), env, 120)
    const nodes = []
    for (const raw of text.slice(0, 65536).split(/\r?\n/)) {
      const m = raw.match(/^\s*-\s*name:\s*(.+)$/)
      if (m) {
        const n = m[1].trim().replace(/^['"]|['"]$/g, '')
        if (n && !n.includes('直连')) nodes.push(n)
        if (nodes.length >= 8) break
      }
    }
    return jsonResponse({ file: rel, nodes }, 200, 120)
  } catch (err) {
    return jsonResponse({ error: err?.message || 'Upstream fetch failed' }, 502, 10, true)
  }
}
