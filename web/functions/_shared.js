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

export const UPSTREAM_TIMEOUT_MS = 8000
export const AIRPORT_POOL_BUDGET_MS = 10000
export const AIRPORT_POOL_RELEASE_TIMEOUT_MS = 5000
export const MAX_SOURCES = 140

async function fetchPrivateReleaseAssetText(owner, fileName, token, timeoutMs) {
  const deadline = Date.now() + timeoutMs
  const headers = {
    Accept: 'application/vnd.github+json',
    Authorization: `token ${token}`,
    'User-Agent': 'SubHub-Cloudflare-Pages/1.0',
  }
  const relRes = await fetch(
    `https://api.github.com/repos/${owner}/FreeProxy-sub/releases/tags/airport-pool`,
    { headers, signal: AbortSignal.timeout(Math.max(1000, timeoutMs)) },
  )
  if (!relRes.ok) {
    try {
      await relRes.body?.cancel()
    } catch {
      // ignore body cancel errors
    }
    const err = new Error(`Upstream HTTP ${relRes.status}`)
    err.status = relRes.status
    throw err
  }
  const release = await relRes.json()
  const assets = Array.isArray(release?.assets) ? release.assets : []
  const asset = assets.find((a) => a && a.name === fileName && typeof a.url === 'string')
  if (!asset) {
    const err = new Error('Release asset not found')
    err.status = 404
    throw err
  }
  const parsedUrl = new URL(asset.url)
  if (parsedUrl.protocol !== 'https:' || parsedUrl.hostname.toLowerCase() !== 'api.github.com') {
    throw new Error('Unexpected release asset URL')
  }
  const remaining = Math.max(1000, deadline - Date.now())
  const assetRes = await fetch(asset.url, {
    headers: {
      Accept: 'application/octet-stream',
      Authorization: `token ${token}`,
      'User-Agent': 'SubHub-Cloudflare-Pages/1.0',
    },
    signal: AbortSignal.timeout(remaining),
  })
  if (!assetRes.ok) {
    try {
      await assetRes.body?.cancel()
    } catch {
      // ignore body cancel errors
    }
    const err = new Error(`Upstream HTTP ${assetRes.status}`)
    err.status = assetRes.status
    throw err
  }
  return await assetRes.text()
}

export async function fetchAirportPoolText(owner, fileName, env, ttlSeconds = 300) {
  const deadline = Date.now() + AIRPORT_POOL_BUDGET_MS
  const token = (env?.GITHUB_TOKEN || '').trim()
  try {
    if (token) {
      return await fetchPrivateReleaseAssetText(owner, fileName, token, AIRPORT_POOL_RELEASE_TIMEOUT_MS)
    }
    return await fetchUpstreamText(
      releaseAssetUrl(owner, 'FreeProxy-sub', 'airport-pool', fileName),
      env,
      ttlSeconds,
      { timeoutMs: AIRPORT_POOL_RELEASE_TIMEOUT_MS },
    )
  } catch {
    const remaining = Math.max(1000, deadline - Date.now())
    return await fetchUpstreamText(
      rawGitHubUrl(owner, 'FreeProxy-sub', `output/airport-pool/${fileName}`),
      env,
      ttlSeconds,
      { timeoutMs: remaining },
    )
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

export async function fetchUpstreamText(url, env, ttlSeconds = 120, options = {}) {
  const timeoutMs = options.timeoutMs > 0 ? options.timeoutMs : UPSTREAM_TIMEOUT_MS
  const maxBytes = options.maxBytes > 0 ? options.maxBytes : 0
  let cache = null
  try {
    cache = globalThis.caches?.default || null
  } catch {
    cache = null
  }
  const cacheKey = new Request(url, { method: 'GET' })
  const token = (env?.GITHUB_TOKEN || '').trim()
  const useCache = Boolean(cache && !token && ttlSeconds > 0 && !maxBytes)

  if (useCache) {
    try {
      const hit = await cache.match(cacheKey)
      if (hit) {
        const cachedAt = Number(hit.headers.get('X-Cached-At') || 0)
        if (cachedAt > 0 && Date.now() - cachedAt <= ttlSeconds * 1000) {
          return await hit.text()
        }
        await cache.delete(cacheKey)
      }
    } catch {
      // cache failures degrade to direct fetch
    }
  }

  const headers = { 'User-Agent': 'SubHub-Cloudflare-Pages/1.0' }
  if (token) headers.Authorization = `token ${token}`
  if (maxBytes) headers.Range = `bytes=0-${maxBytes - 1}`

  // B3: 上游挂起时 8s 内中止, 避免 Pages Function 整体超时返回 52x/1102 而不是单源降级
  const res = await fetch(url, { headers, signal: AbortSignal.timeout(timeoutMs) })
  if (!res.ok) {
    try {
      await res.body?.cancel()
    } catch {
      // ignore body cancel errors
    }
    const err = new Error(`Upstream HTTP ${res.status}`)
    err.status = res.status
    throw err
  }
  const text = maxBytes ? await readResponsePrefix(res, maxBytes) : await res.text()

  if (useCache) {
    try {
      const toCache = new Response(text, {
        headers: {
          'Content-Type': 'text/plain; charset=utf-8',
          'Cache-Control': `public, max-age=${ttlSeconds}`,
          'X-Cached-At': String(Date.now()),
        },
      })
      await cache.put(cacheKey, toCache)
    } catch {
      // cache write failures must not fail the request
    }
  }
  return text
}

async function readResponsePrefix(res, maxBytes) {
  if (!res.body) {
    const text = await res.text()
    return text.slice(0, maxBytes)
  }
  const reader = res.body.getReader()
  const decoder = new TextDecoder()
  let out = ''
  let total = 0
  try {
    while (total < maxBytes) {
      const { done, value } = await reader.read()
      if (done) break
      if (!value || value.byteLength === 0) continue
      const remaining = maxBytes - total
      const chunk = value.byteLength > remaining ? value.subarray(0, remaining) : value
      out += decoder.decode(chunk, { stream: true })
      total += chunk.byteLength
      if (chunk.byteLength < value.byteLength) break
    }
    out += decoder.decode()
  } finally {
    try {
      await reader.cancel()
    } catch {
      // ignore cancel errors
    }
  }
  return out
}

export function maskUrl(raw) {
  try {
    const u = new URL(raw)
    const path = u.pathname && u.pathname !== '/' ? '/•••' : '/'
    return `${u.protocol}//${u.host}${path}${u.search ? '?•••' : ''}`
  } catch {
    return '•••'
  }
}

export function readNonEmptyLines(text) {
  return (text || '')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith('#'))
}

export function parseReadmeTables(md) {
  const sections = { residential: [], socksHttps: [], airport: [], country: [] }
  let current = null
  const seenCountry = new Set()

  for (const raw of (md || '').split(/\r?\n/)) {
    const line = raw.trim()
    if (line.startsWith('## 🏠')) {
      current = 'residential'
      continue
    }
    if (line.startsWith('## 🔌')) {
      current = 'socksHttps'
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
    const cells = line.replace(/^\|/, '').replace(/\|$/, '').split('|').map((c) => c.trim())
    if (cells.length < 4) continue
    // 统一 5 列格式（地区/总池: 名称 | 节点数 | Mihomo YAML | Concord YAML | Base64 TXT）
    if (cells.length >= 5 && cells.length < 8) {
      const rawName = cells[0].replace(/\*\*/g, '').trim()
      if (!rawName || rawName === '—') continue
      const countMatch = cells[1].match(/[\d,]+/)
      const count = countMatch ? Number(countMatch[0].replace(/,/g, '')) : 0
      const yamlPath = cells[2].match(/output\/([^)\s]+\.yaml)/)?.[1] || ''
      const concordYamlPath = cells[3].match(/output\/([^)\s]+\.yaml)/)?.[1] || ''
      const txtPath = cells[4].match(/output\/([^)\s]+\.txt)/)?.[1] || ''
      const codeMatch = txtPath.match(/([A-Z]+)\.txt$/) || yamlPath.match(/([A-Z]+)\.yaml$/) || concordYamlPath.match(/([A-Z]+)\.yaml$/)
      const code = rawName.includes('合计') ? 'ALL' : codeMatch ? codeMatch[1] : 'OTHER'
      const firstSpace = rawName.indexOf(' ')
      const hasPlainPrefix = current === 'socksHttps' && /^[A-Za-z0-9]/.test(rawName)
      const flag = hasPlainPrefix ? '🔌' : firstSpace > 0 ? rawName.slice(0, firstSpace) : '🌐'
      const label = hasPlainPrefix ? rawName : firstSpace > 0 ? rawName.slice(firstSpace + 1).trim() : rawName
      if (current === 'country') {
        if (seenCountry.has(code)) continue
        seenCountry.add(code)
      }
      const item = { flag, label, code, count, txtPath, yamlPath }
      if (concordYamlPath) item.concordYamlPath = concordYamlPath
      sections[current].push(item)
      continue
    }
    // 支持 4 列单栏表与 8 列双栏表（每 4 列一组，跳过空白占位）
    const groupCount = cells.length >= 8 ? Math.floor(cells.length / 4) : 1
    for (let g = 0; g < groupCount; g += 1) {
      const offset = g * 4
      const rawName = cells[offset].replace(/\*\*/g, '').trim()
      if (!rawName || rawName === '—') continue
      const countMatch = cells[offset + 1].match(/[\d,]+/)
      const count = countMatch ? Number(countMatch[0].replace(/,/g, '')) : 0
      const txtMatch = cells[offset + 2].match(/output\/([^)\s]+\.txt)/)
      const yamlMatch = cells[offset + 3].match(/output\/([^)\s]+\.yaml)/)
      const txtPath = txtMatch ? txtMatch[1] : ''
      const yamlPath = yamlMatch ? yamlMatch[1] : ''
      const codeMatch = txtPath.match(/([A-Z]+)\.txt$/) || yamlPath.match(/([A-Z]+)\.yaml$/)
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
  }
  return sections
}

export function extractNodeNamesFromYaml(text, limit = 8) {
  const names = []
  let inProxies = false
  for (const raw of (text || '').split(/\r?\n/)) {
    if (/^proxies:\s*(?:#.*)?$/.test(raw)) {
      inProxies = true
      continue
    }
    if (/^[^\s#-]/.test(raw)) {
      inProxies = false
      continue
    }
    if (!inProxies) continue
    const m = raw.match(/^\s*-\s*name:\s*(.+)$/)
    if (!m) continue
    let n = m[1].trim()
    if ((n.startsWith("'") && n.endsWith("'")) || (n.startsWith('"') && n.endsWith('"'))) {
      const quote = n[0]
      n = n.slice(1, -1)
      if (quote === "'") n = n.replace(/''/g, "'")
    }
    if (n && !n.includes('直连')) names.push(n)
    if (names.length >= limit) break
  }
  return names
}

const COLLECTOR_STATE_FILES = new Set(['tg-fresh.txt.gz', 'hot.txt.gz', 'delta-added.txt.gz', 'clean-high-signal.txt.gz'])

export function isCollectorSourceUrl(url, owner = 'krisxu23') {
  if (typeof url !== 'string') return false
  if (url.startsWith('collector://')) return COLLECTOR_STATE_FILES.has(url.slice('collector://'.length))
  let parsed
  try {
    parsed = new URL(url)
  } catch {
    return false
  }
  if (parsed.protocol !== 'https:' || parsed.hostname.toLowerCase() !== 'github.com') return false
  const prefix = `/${owner}/FreeProxy-sub/releases/download/collector-state/`
  if (!parsed.pathname.startsWith(prefix)) return false
  return COLLECTOR_STATE_FILES.has(parsed.pathname.slice(prefix.length))
}

export function computePnh(sources, owner = 'krisxu23') {
  const list = Array.isArray(sources) ? sources : []
  const collector = list.filter((s) => s && isCollectorSourceUrl(s.url, owner))
  if (collector.length === 0) {
    return { rawCount: 0, ok: false, elapsedMs: 0 }
  }
  let rawCount = 0
  let elapsedMs = 0
  let allOk = true
  for (const s of collector) {
    const rc = Number(s.raw_count)
    if (Number.isFinite(rc) && rc > 0) rawCount += rc
    const em = Number(s.elapsed_ms)
    if (Number.isFinite(em) && em > elapsedMs) elapsedMs = em
    if (s.ok !== true) allOk = false
  }
  return { rawCount, ok: allOk, elapsedMs }
}

export function parseHealthPayload(raw) {
  if (!raw) return { health: {}, ok: false }
  try {
    const parsed = JSON.parse(raw)
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed) || !Array.isArray(parsed.sources)) {
      return { health: {}, ok: false }
    }
    if (!parsed.sources.every((s) => s && typeof s === 'object' && !Array.isArray(s))) {
      return { health: {}, ok: false }
    }
    return { health: parsed, ok: true }
  } catch {
    return { health: {}, ok: false }
  }
}

// Web 总数以 output/manifest.json 的 counts.total 为权威来源, 不再解析 README 的 HTML 注释
export function parseManifestPayload(raw) {
  if (!raw) return { manifest: {}, ok: false }
  try {
    const parsed = JSON.parse(raw)
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { manifest: {}, ok: false }
    }
    const counts = parsed.counts
    if (!counts || typeof counts !== 'object' || Array.isArray(counts)) {
      return { manifest: {}, ok: false }
    }
    const total = Number(counts.total)
    if (!Number.isFinite(total) || total < 0) {
      return { manifest: {}, ok: false }
    }
    return { manifest: { ...parsed, counts: { ...counts, total: Math.floor(total) } }, ok: true }
  } catch {
    return { manifest: {}, ok: false }
  }
}

// FREE-73-N01: health 源条目字段类型归一化, 前端搜索/渲染始终拿到字符串与布尔
export function normalizeSourceItem(source) {
  const s = source && typeof source === 'object' ? source : {}
  const url = typeof s.url === 'string' ? s.url : s.url === null || s.url === undefined ? '' : String(s.url)
  const error = s.error === null || s.error === undefined ? '' : typeof s.error === 'string' ? s.error : String(s.error)
  const rawCount = Number(s.raw_count)
  const elapsedMs = Number(s.elapsed_ms)
  const statusCode = s.status_code === null || s.status_code === undefined ? null : Number(s.status_code)
  return {
    ...s,
    url,
    ok: s.ok === true,
    error: error || null,
    raw_count: Number.isFinite(rawCount) && rawCount >= 0 ? rawCount : 0,
    elapsed_ms: Number.isFinite(elapsedMs) && elapsedMs >= 0 ? elapsedMs : 0,
    status_code: Number.isFinite(statusCode) ? statusCode : null,
  }
}

// FREE-73-N05: health 顶层计数字段统一归一化为有限非负整数;
// 字段缺失或非有限值(如 1e999 -> Infinity)时按 sources 列表回退, 避免序列化成 null 或降级阈值失效
export function normalizeHealthCounts(health, sources) {
  const list = Array.isArray(sources) ? sources : []
  const nonNegInt = (value, fallback) => {
    if (value === null || value === undefined || value === '') return fallback
    const n = Number(value)
    return Number.isFinite(n) && n >= 0 ? Math.floor(n) : fallback
  }
  const failedFromList = list.filter((s) => s && s.ok !== true).length
  const okFromList = list.filter((s) => s && s.ok === true).length
  const rawFromList = list.reduce((sum, s) => {
    const n = Number(s && s.raw_count)
    return sum + (Number.isFinite(n) && n > 0 ? n : 0)
  }, 0)
  return {
    failedSources: nonNegInt(health?.failed_sources, failedFromList),
    totalSources: nonNegInt(health?.total_sources, list.length),
    okSources: nonNegInt(health?.ok_sources, okFromList),
    rawUnique: nonNegInt(health?.total_raw_unique, rawFromList),
  }
}

export const POOL_FILE_MAP = Object.freeze({
  valid: 'valid-domains.txt',
  domains: 'domains.txt',
  blocked: 'blocked-domains.txt',
  subscribes: 'subscribes.txt',
})

export function getPoolFileName(tab) {
  return typeof tab === 'string' && Object.hasOwn(POOL_FILE_MAP, tab) ? POOL_FILE_MAP[tab] : null
}

export const STATIC_SUB_MAP = Object.freeze({
  'all.yaml': ['FreeProxy-sub', 'output/clash.yaml'],
  'all.concord.yaml': ['FreeProxy-sub', 'output/concord.yaml'],
  'all.txt': ['FreeProxy-sub', 'output/v2ray.txt'],
  'res.yaml': ['FreeProxy-sub', 'output/residential-clash.yaml'],
  'res.concord.yaml': ['FreeProxy-sub', 'output/residential-concord.yaml'],
  'res.txt': ['FreeProxy-sub', 'output/residential.txt'],
  'socks-https.yaml': ['FreeProxy-sub', 'output/socks-https-clash.yaml'],
  'socks-https.concord.yaml': ['FreeProxy-sub', 'output/socks-https-concord.yaml'],
  'socks-https.txt': ['FreeProxy-sub', 'output/socks-https.txt'],
  'airport.yaml': ['FreeProxy-sub', 'output/airport-clash.yaml'],
  'airport.concord.yaml': ['FreeProxy-sub', 'output/airport-concord.yaml'],
  'airport.txt': ['FreeProxy-sub', 'output/airport.txt'],
  'cn.yaml': ['FreeProxy-sub', 'output/cn-clash.yaml'],
  'cn.concord.yaml': ['FreeProxy-sub', 'output/cn-concord.yaml'],
  'cn.txt': ['FreeProxy-sub', 'output/cn-v2ray.txt'],
})

export function resolveSubTarget(rel) {
  if (typeof rel !== 'string' || !rel) return null
  if (Object.hasOwn(STATIC_SUB_MAP, rel)) return STATIC_SUB_MAP[rel]
  const mRes = rel.match(/^res\/([A-Z]+)\.(txt|yaml|concord\.yaml)$/)
  const mAir = rel.match(/^airport\/([A-Z]+)\.(txt|yaml|concord\.yaml)$/)
  const mCty = rel.match(/^country\/([A-Z]+)\.(txt|yaml|concord\.yaml)$/)
  if (mRes) {
    if (mRes[2] === 'concord.yaml') return ['FreeProxy-sub', `output/residential-by-country/concord-${mRes[1]}.yaml`]
    return ['FreeProxy-sub', mRes[2] === 'yaml' ? `output/residential-by-country/clash-${mRes[1]}.yaml` : `output/residential-by-country/${mRes[1]}.txt`]
  }
  if (mAir) {
    if (mAir[2] === 'concord.yaml') return ['FreeProxy-sub', `output/airport-by-country/concord-${mAir[1]}.yaml`]
    return ['FreeProxy-sub', mAir[2] === 'yaml' ? `output/airport-by-country/clash-${mAir[1]}.yaml` : `output/airport-by-country/${mAir[1]}.txt`]
  }
  if (mCty) {
    if (mCty[2] === 'concord.yaml') return ['FreeProxy-sub', `output/by-country/concord-${mCty[1]}.yaml`]
    return ['FreeProxy-sub', mCty[2] === 'yaml' ? `output/by-country/clash-${mCty[1]}.yaml` : `output/by-country/${mCty[1]}.txt`]
  }
  return null
}

export function isValidPreviewPath(rel) {
  return typeof rel === 'string' && Boolean(rel) && /^[a-zA-Z0-9._/-]+\.yaml$/.test(rel) && !rel.includes('..')
}

export function jsonResponse(payload, status = 200, maxAge = 60, isPrivate = false, extraHeaders = {}, allowCors = true) {
  const headers = {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': isPrivate ? 'private, no-store' : `public, max-age=${maxAge}`,
    ...(allowCors ? { 'Access-Control-Allow-Origin': '*' } : {}),
    ...extraHeaders,
  }
  return new Response(JSON.stringify(payload), { status, headers })
}

// FREE-73-N03: /api/* 统一暴露 ACAO, 但带 X-Sub-Key 头的跨域请求会触发预检,
// 需要显式 OPTIONS 处理, 否则浏览器在预检阶段就会拦下请求
// 私有仓模式收紧 CORS: 不下发 ACAO, 仅允许同源访问
export function corsPreflightResponse(isPrivate = false) {
  return new Response(null, {
    status: 204,
    headers: {
      ...(isPrivate ? {} : { 'Access-Control-Allow-Origin': '*' }),
      'Access-Control-Allow-Methods': 'GET, OPTIONS',
      'Access-Control-Allow-Headers': 'X-Sub-Key, Content-Type',
      'Access-Control-Max-Age': '86400',
    },
  })
}
