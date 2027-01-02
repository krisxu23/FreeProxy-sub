import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'
import { defineConfig, type Plugin } from 'vite'
import {
  computePnh,
  corsPreflightResponse,
  extractNodeNamesFromYaml,
  getPoolFileName,
  isAuthorized,
  isCollectorSourceUrl,
  isValidPreviewPath,
  maskUrl,
  MAX_SOURCES,
  normalizeHealthCounts,
  normalizeSourceItem,
  parseHealthPayload,
  parseManifestPayload,
  parseReadmeTables,
  resolveSubTarget,
} from './functions/_shared.js'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const FREESUB_ROOT = path.resolve(__dirname, '..')
const AGG_POOL_DIR = path.resolve(__dirname, '..', 'output', 'airport-pool')
const PREVIEW_MAX_BYTES = 65536

function readLines(filePath: string): string[] {
  if (!fs.existsSync(filePath)) return []
  return fs
    .readFileSync(filePath, 'utf-8')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith('#'))
}

function readFilePrefix(filePath: string, maxBytes: number): string {
  const fd = fs.openSync(filePath, 'r')
  try {
    const buf = Buffer.alloc(maxBytes)
    const bytesRead = fs.readSync(fd, buf, 0, maxBytes, 0)
    return buf.subarray(0, bytesRead).toString('utf-8')
  } finally {
    fs.closeSync(fd)
  }
}

function devRequest(reqUrl: string, headers: Record<string, string | string[] | undefined>): Request {
  const headerValue = headers['x-sub-key']
  return new Request(`http://127.0.0.1${reqUrl}`, {
    headers: { 'X-Sub-Key': Array.isArray(headerValue) ? headerValue[0] || '' : String(headerValue || '') },
  })
}

function localDataPlugin(): Plugin {
  return {
    name: 'local-subhub-api',
    configureServer(server) {
      server.middlewares.use((req, res, next) => {
        const reqUrl = new URL(req.url || '/', 'http://127.0.0.1')
        const pathname = reqUrl.pathname
        const subKey = (process.env.SUB_KEY || '').trim()
        const isPrivateRepo = Boolean((process.env.GITHUB_TOKEN || '').trim())
        const setCors = () => {
          if (!isPrivateRepo) setCors()
        }

        if (req.method === 'OPTIONS' && pathname.startsWith('/api/')) {
          const preflight = corsPreflightResponse(isPrivateRepo)
          res.statusCode = preflight.status
          preflight.headers.forEach((value, key) => res.setHeader(key, value))
          res.end()
          return
        }

        if (pathname === '/api/summary') {
          try {
            const readmePath = path.join(FREESUB_ROOT, 'README.md')
            const readme = fs.existsSync(readmePath) ? fs.readFileSync(readmePath, 'utf-8') : ''
            const manifestPath = path.join(FREESUB_ROOT, 'output', 'manifest.json')
            const manifestRaw = fs.existsSync(manifestPath) ? fs.readFileSync(manifestPath, 'utf-8') : ''
            const { manifest, ok: manifestOk } = parseManifestPayload(manifestRaw)
            const healthPath = path.join(FREESUB_ROOT, 'output', 'sources_health.json')
            const healthRaw = fs.existsSync(healthPath) ? fs.readFileSync(healthPath, 'utf-8') : ''
            const { health, ok: healthOk } = parseHealthPayload(healthRaw)
            const readmeOk = Boolean(readme)

            if (!readmeOk && !healthOk) {
              res.statusCode = 502
              res.setHeader('Content-Type', 'application/json; charset=utf-8')
              res.setHeader('Cache-Control', 'private, no-store')
              setCors()
              res.end(JSON.stringify({ error: 'All core upstream sources failed' }))
              return
            }

            const tables = parseReadmeTables(readme)
            const resTotal = tables.residential.find((r) => r.code === 'ALL')?.count ?? 0
            const socksHttpsTotal = tables.socksHttps.find((r) => r.code === 'ALL')?.count ?? 0
            const airportTotal = tables.airport.find((r) => r.code === 'ALL')?.count ?? 0
            const totalNodes = manifestOk ? manifest.counts.total : 0

            const aggDir = AGG_POOL_DIR
            const aggFiles = ['subscribes.txt', 'valid-domains.txt', 'domains.txt', 'blocked-domains.txt']
            const aggMissing = aggFiles.some((f) => !fs.existsSync(path.join(aggDir, f)))
            const aggCounts = {
              subscribes: readLines(path.join(aggDir, 'subscribes.txt')).length,
              validDomains: readLines(path.join(aggDir, 'valid-domains.txt')).length,
              domains: readLines(path.join(aggDir, 'domains.txt')).length,
              blocked: readLines(path.join(aggDir, 'blocked-domains.txt')).length,
            }
            const sources = Array.isArray(health.sources)
              ? health.sources
                  .filter((s) => s && typeof s === 'object' && !Array.isArray(s))
                  .map(normalizeSourceItem)
              : []
            const shownSources = sources.slice(0, MAX_SOURCES)
            const pnh = computePnh(sources)
            const counts = normalizeHealthCounts(health, sources)
            const failedSources = counts.failedSources
            const totalSources = counts.totalSources
            const collectorSources = sources.filter((s) => isCollectorSourceUrl(s.url))
            const collectorDegraded = healthOk && collectorSources.length > 0 && pnh.ok === false
            const sourcesDegraded =
              healthOk && (collectorDegraded || (failedSources > 0 && failedSources >= Math.max(5, Math.ceil(totalSources * 0.1))))
            const degraded = !readmeOk || !manifestOk || !healthOk || aggMissing || sourcesDegraded
            res.setHeader('Content-Type', 'application/json; charset=utf-8')
            res.setHeader(
              'Cache-Control',
              isPrivateRepo ? 'private, no-store' : `public, max-age=${degraded ? 15 : 30}, stale-while-revalidate=60`,
            )
            setCors()
            res.end(
              JSON.stringify({
                mode: 'local-preview',
                degraded,
                readmeOk,
                healthOk,
                sourcesDegraded,
                updatedAt: health.timestamp_utc || null,
                totals: {
                  nodes: totalNodes,
                  residential: resTotal,
                  socksHttps: socksHttpsTotal,
                  airport: airportTotal,
                  rawUnique: counts.rawUnique,
                  sourcesOk: counts.okSources,
                  sourcesFailed: failedSources,
                  sourcesTotal: totalSources,
                },
                aggregator: aggCounts,
                pnh,
                tables,
                sources: shownSources,
                sourcesTruncated: sources.length > shownSources.length,
                keyProtected: Boolean(subKey),
              }),
            )
            return
          } catch (err) {
            console.error('[local-subhub-api] /api/summary error:', err)
            res.statusCode = 500
            res.setHeader('Content-Type', 'application/json; charset=utf-8')
            res.setHeader('Cache-Control', 'private, no-store')
            setCors()
            res.end(JSON.stringify({ error: 'Internal server error' }))
            return
          }
        }

        if (pathname === '/api/pool') {
          const tab = reqUrl.searchParams.get('tab') || 'valid'
          const fileName = getPoolFileName(tab)
          if (!fileName) {
            res.statusCode = 400
            res.setHeader('Content-Type', 'application/json; charset=utf-8')
            res.setHeader('Cache-Control', 'public, max-age=10')
            setCors()
            res.end(JSON.stringify({ error: 'Invalid tab' }))
            return
          }
          const aggDir = AGG_POOL_DIR
          const filePath = path.join(aggDir, fileName)
          if (!fs.existsSync(filePath)) {
            res.statusCode = 404
            res.setHeader('Content-Type', 'application/json; charset=utf-8')
            res.setHeader('Cache-Control', 'private, no-store')
            setCors()
            if (tab === 'subscribes') res.setHeader('Vary', 'X-Sub-Key')
            res.end(JSON.stringify({ error: 'Not Found' }))
            return
          }
          const lines = readLines(filePath)
          const unlocked = tab === 'subscribes' && isAuthorized(devRequest(req.url || '/', req.headers), { SUB_KEY: subKey }, true)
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
          const isSubscribes = tab === 'subscribes'
          res.setHeader('Content-Type', 'application/json; charset=utf-8')
          if (isSubscribes || isPrivateRepo) {
            res.setHeader('Cache-Control', 'private, no-store')
            if (isSubscribes) res.setHeader('Vary', 'X-Sub-Key')
            setCors()
          } else {
            res.setHeader('Cache-Control', 'public, max-age=300')
            setCors()
          }
          res.end(
            JSON.stringify({
              tab,
              total: lines.length,
              shown: items.length,
              truncated: lines.length > items.length,
              items,
              masked: isSubscribes && !unlocked,
            }),
          )
          return
        }

        if (pathname === '/api/preview') {
          if (req.method !== 'GET') {
            res.statusCode = 405
            res.setHeader('Allow', 'GET, OPTIONS')
            res.setHeader('Content-Type', 'application/json; charset=utf-8')
            res.setHeader('Cache-Control', 'private, no-store')
            setCors()
            res.end(JSON.stringify({ error: 'Method Not Allowed' }))
            return
          }
          const rel = (reqUrl.searchParams.get('file') || '').replace(/^\/+/, '')
          if (!isValidPreviewPath(rel)) {
            res.statusCode = 400
            res.setHeader('Content-Type', 'application/json; charset=utf-8')
            res.setHeader('Cache-Control', isPrivateRepo ? 'private, no-store' : 'public, max-age=10')
            setCors()
            res.end(JSON.stringify({ error: 'Invalid preview path' }))
            return
          }
          const outRoot = path.resolve(FREESUB_ROOT, 'output')
          const full = path.resolve(outRoot, rel)
          if (!full.startsWith(outRoot + path.sep)) {
            res.statusCode = 400
            res.setHeader('Content-Type', 'application/json; charset=utf-8')
            res.setHeader('Cache-Control', isPrivateRepo ? 'private, no-store' : 'public, max-age=10')
            setCors()
            res.end(JSON.stringify({ error: 'Invalid preview path' }))
            return
          }
          if (!fs.existsSync(full)) {
            res.statusCode = 404
            res.setHeader('Content-Type', 'application/json; charset=utf-8')
            res.setHeader('Cache-Control', 'private, no-store')
            setCors()
            res.end(JSON.stringify({ error: 'Not Found' }))
            return
          }
          const chunk = readFilePrefix(full, PREVIEW_MAX_BYTES)
          res.setHeader('Content-Type', 'application/json; charset=utf-8')
          res.setHeader('Cache-Control', isPrivateRepo ? 'private, no-store' : 'public, max-age=120')
          setCors()
          res.end(JSON.stringify({ file: rel, nodes: extractNodeNamesFromYaml(chunk, 8) }))
          return
        }

        if (pathname.startsWith('/sub/')) {
          setCors()
          if (req.method === 'OPTIONS') {
            res.statusCode = 204
            res.setHeader('Access-Control-Allow-Methods', 'GET, OPTIONS')
            res.setHeader('Access-Control-Allow-Headers', 'X-Sub-Key, Content-Type')
            res.setHeader('Access-Control-Max-Age', '86400')
            res.end()
            return
          }
          const rel = pathname.slice('/sub/'.length)
          const request = devRequest(req.url || '/', req.headers)
          if (rel === 'raw/aggregator') {
            if (!isAuthorized(request, { SUB_KEY: subKey }, true)) {
              res.statusCode = 401
              res.end('Unauthorized: configure SUB_KEY and pass X-Sub-Key or ?key=...')
              return
            }
            const full = path.join(AGG_POOL_DIR, 'subscribes.txt')
            if (fs.existsSync(full)) {
              res.setHeader('Content-Type', 'text/plain; charset=utf-8')
              res.setHeader('Cache-Control', 'private, no-store')
              res.end(fs.readFileSync(full, 'utf-8'))
              return
            }
            res.statusCode = 404
            res.end('Not Found')
            return
          }
          if (!isAuthorized(request, { SUB_KEY: subKey }, false)) {
            res.statusCode = 401
            res.end('Unauthorized')
            return
          }
          const target = resolveSubTarget(rel)
          if (target && target[0] === 'FreeProxy-sub') {
            const full = path.join(FREESUB_ROOT, target[1])
            if (fs.existsSync(full)) {
              res.setHeader('Content-Type', target[1].endsWith('.yaml') ? 'text/yaml; charset=utf-8' : 'text/plain; charset=utf-8')
              res.setHeader('Cache-Control', subKey || isPrivateRepo ? 'private, no-store' : 'public, max-age=60')
              res.end(fs.readFileSync(full, 'utf-8'))
              return
            }
          }
          res.statusCode = 404
          res.end('Not Found')
          return
        }

        next()
      })
    },
  }
}

export default defineConfig({
  plugins: [react(), tailwindcss(), localDataPlugin()],
  build: {
    target: 'esnext',
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (!id.includes('node_modules')) return
          if (id.includes('react-dom') || id.includes('node_modules/react/')) return 'react-vendor'
          if (id.includes('recharts')) return 'recharts'
          if (id.includes('d3-') || id.includes('victory-vendor')) return 'd3-vendor'
          if (id.includes('lucide-react') || id.includes('qrcode.react') || id.includes('sonner')) return 'ui-vendor'
        },
      },
    },
  },
  server: {
    port: 4173,
    host: '127.0.0.1',
  },
})
