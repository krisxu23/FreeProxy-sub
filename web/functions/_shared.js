export const DEFAULT_OWNER = 'krisxu23'

export function getOwner(env) {
  return env?.GH_OWNER || DEFAULT_OWNER
}

export function rawGitHubUrl(owner, repo, filePath, branch = 'main') {
  return `https://raw.githubusercontent.com/${owner}/${repo}/${branch}/${filePath}`
}

export function releaseAssetUrl(owner, repo, tag, fileName) {
  return `https://github.com/${owner}/${repo}/releases/download/${tag}/${fileName}`
}

export async function fetchAirportPoolText(owner, fileName, env, ttlSeconds = 300) {
  try {
    return await fetchUpstreamText(releaseAssetUrl(owner, 'FreeProxy-sub', 'airport-pool', fileName), env, ttlSeconds)
  } catch {
    return await fetchUpstreamText(rawGitHubUrl(owner, 'FreeProxy-sub', `output/airport-pool/${fileName}`), env, ttlSeconds)
  }
}

function timingSafeEqualStr(a, b) {
  const enc = new TextEncoder()
  const ab = enc.encode(String(a))
  const bb = enc.encode(String(b))
  const fixedLen = Math.max(64, ab.length, bb.length)
  let diff = ab.length ^ bb.length
  for (let i = 0; i < fixedLen; i += 1) {
    diff |= (ab[i] ?? 0) ^ (bb[i] ?? 0)
  }
  return diff === 0
}

export function isAuthorized(request, env, alwaysRequire = false) {
  const configured = (env?.SUB_KEY || '').trim()
  if (!configured) {
    return !alwaysRequire
  }
  const url = new URL(request.url)
  const supplied = request.headers.get('X-Sub-Key') || url.searchParams.get('key') || ''
  return timingSafeEqualStr(supplied, configured)
}

export const UPSTREAM_TIMEOUT_MS = 8000

export async function fetchUpstreamText(url, env, ttlSeconds = 120) {
  const cache = caches?.default
  const cacheKey = new Request(url, { method: 'GET' })
  const token = (env?.GITHUB_TOKEN || '').trim()
  const useCache = Boolean(cache && !token && ttlSeconds > 0)

  if (useCache) {
    const hit = await cache.match(cacheKey)
    if (hit) {
      const cachedAt = Number(hit.headers.get('X-Cached-At') || 0)
      if (cachedAt > 0 && Date.now() - cachedAt <= ttlSeconds * 1000) {
        return await hit.text()
      }
      await cache.delete(cacheKey)
    }
  }

  const headers = { 'User-Agent': 'SubHub-Cloudflare-Pages/1.0' }
  if (token) headers.Authorization = `token ${token}`

  // B3: 上游挂起时 8s 内中止, 避免 Pages Function 整体超时返回 52x/1102 而不是单源降级
  const res = await fetch(url, { headers, signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS) })
  if (!res.ok) {
    const err = new Error(`Upstream HTTP ${res.status}`)
    err.status = res.status
    throw err
  }
  const text = await res.text()

  if (useCache) {
    const toCache = new Response(text, {
      headers: {
        'Content-Type': 'text/plain; charset=utf-8',
        'Cache-Control': `public, max-age=${ttlSeconds}`,
        'X-Cached-At': String(Date.now()),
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

export function jsonResponse(payload, status = 200, maxAge = 60, isPrivate = false) {
  const headers = {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': isPrivate ? 'private, no-store' : `public, max-age=${maxAge}`,
  }
  if (!isPrivate) {
    headers['Access-Control-Allow-Origin'] = '*'
  }
  return new Response(JSON.stringify(payload), { status, headers })
}
