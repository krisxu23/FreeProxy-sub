export const DEFAULT_OWNER = 'krisxu23'

export function getOwner(env) {
  return env?.GH_OWNER || DEFAULT_OWNER
}

export function rawGitHubUrl(owner, repo, filePath, branch = 'main') {
  return `https://raw.githubusercontent.com/${owner}/${repo}/${branch}/${filePath}`
}

export function isAuthorized(request, env, alwaysRequire = false) {
  const configured = (env?.SUB_KEY || '').trim()
  if (!configured) {
    return !alwaysRequire
  }
  const url = new URL(request.url)
  const supplied = url.searchParams.get('key') || request.headers.get('X-Sub-Key') || ''
  return supplied === configured
}

export async function fetchUpstreamText(url, env, ttlSeconds = 120) {
  const cache = caches?.default
  const cacheKey = new Request(url, { method: 'GET' })
  const token = (env?.GITHUB_TOKEN || '').trim()

  if (!token && cache) {
    const hit = await cache.match(cacheKey)
    if (hit) return await hit.text()
  }

  const headers = { 'User-Agent': 'SubHub-Cloudflare-Pages/1.0' }
  if (token) headers.Authorization = `token ${token}`

  const res = await fetch(url, { headers })
  if (!res.ok) {
    throw new Error(`Upstream HTTP ${res.status}: ${url}`)
  }
  const text = await res.text()

  if (!token && cache) {
    const toCache = new Response(text, {
      headers: {
        'Content-Type': 'text/plain; charset=utf-8',
        'Cache-Control': `public, max-age=${ttlSeconds}`,
      },
    })
    await cache.put(cacheKey, toCache)
  }
  return text
}

export function maskUrl(raw) {
  try {
    const u = new URL(raw)
    const maskedPath = u.pathname.length > 14 ? `${u.pathname.slice(0, 12)}•••` : u.pathname
    return `${u.protocol}//${u.host}${maskedPath}${u.search ? '?•••' : ''}`
  } catch {
    return `${String(raw).slice(0, 20)}•••`
  }
}

export function readNonEmptyLines(text) {
  return (text || '')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith('#'))
}

export function parseReadmeTables(md) {
  const sections = { residential: [], airport: [], country: [] }
  let current = null
  const seenCountry = new Set()

  for (const raw of (md || '').split(/\r?\n/)) {
    const line = raw.trim()
    if (line.startsWith('## 🏠')) {
      current = 'residential'
      continue
    }
    if (line.startsWith('## 🛫')) {
      current = 'airport'
      continue
    }
    if (line.startsWith('## 🗺️')) {
      current = 'country'
      continue
    }
    if (line.startsWith('## ')) {
      current = null
      continue
    }
    if (!current || !line.startsWith('|') || line.includes(':---') || line.includes('节点数')) continue
    const cols = line.split('|').map((c) => c.trim()).filter(Boolean)
    if (cols.length < 4) continue
    const rawName = cols[0].replace(/\*\*/g, '').trim()
    const countMatch = cols[1].match(/\d+/)
    const count = countMatch ? Number(countMatch[0]) : 0
    const txtMatch = cols[2].match(/output\/([^)\s]+\.txt)/)
    const yamlMatch = cols[3].match(/output\/([^)\s]+\.yaml)/)
    const txtPath = txtMatch ? txtMatch[1] : ''
    const yamlPath = yamlMatch ? yamlMatch[1] : ''
    const codeMatch = txtPath.match(/([A-Z]+)\.txt$/)
    const code = rawName.includes('合计') ? 'ALL' : codeMatch ? codeMatch[1] : 'OTHER'
    const firstSpace = rawName.indexOf(' ')
    const flag = firstSpace > 0 ? rawName.slice(0, firstSpace) : '🌐'
    const label = firstSpace > 0 ? rawName.slice(firstSpace + 1).trim() : rawName
    if (current === 'country') {
      if (seenCountry.has(code)) continue
      seenCountry.add(code)
    }
    sections[current].push({ flag, label, code, count, txtPath, yamlPath })
  }
  return sections
}

export function jsonResponse(payload, status = 200, maxAge = 60) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': `public, max-age=${maxAge}`,
      'Access-Control-Allow-Origin': '*',
    },
  })
}
