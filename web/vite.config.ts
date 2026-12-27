import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'
import { defineConfig, type Plugin } from 'vite'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const FREESUB_ROOT = path.resolve(__dirname, '..')
const AGG_POOL_DIR = path.resolve(__dirname, '..', 'output', 'airport-pool')

function parseReadmeTables(md: string) {
  const sections: Record<string, Array<{ flag: string; label: string; code: string; count: number; txtPath: string; yamlPath: string }>> = {
    residential: [],
    airport: [],
    country: [],
  }
  let current: 'residential' | 'airport' | 'country' | null = null
  const seenCountry = new Set<string>()
  for (const raw of md.split(/\r?\n/)) {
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

function readLines(filePath: string): string[] {
  if (!fs.existsSync(filePath)) return []
  return fs
    .readFileSync(filePath, 'utf-8')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith('#'))
}

function maskUrl(raw: string): string {
  try {
    const u = new URL(raw)
    const maskedPath = u.pathname.length > 14 ? `${u.pathname.slice(0, 12)}•••` : u.pathname
    return `${u.protocol}//${u.host}${maskedPath}${u.search ? '?•••' : ''}`
  } catch {
    return raw.slice(0, 20) + '•••'
  }
}

function extractNodeNamesFromYaml(text: string, limit = 5): string[] {
  const names: string[] = []
  for (const raw of text.split(/\r?\n/)) {
    const m = raw.match(/^\s*-\s*name:\s*(.+)$/)
    if (m) {
      const n = m[1].trim().replace(/^['"]|['"]$/g, '')
      if (n && !n.includes('直连')) names.push(n)
      if (names.length >= limit) break
    }
  }
  return names
}

// B5: 本地 dev 插件在响应形状与文案上镜像 web/functions/api/*（summary/pool/preview）;
// 生产环境不经过这里, 改动其中任一字段时请同步修改 functions 侧。
function localDataPlugin(): Plugin {
  return {
    name: 'local-subhub-api',
    configureServer(server) {
      server.middlewares.use((req, res, next) => {
        const reqUrl = new URL(req.url || '/', 'http://127.0.0.1')
        const pathname = reqUrl.pathname

        if (pathname === '/api/summary') {
          try {
            const readme = fs.readFileSync(path.join(FREESUB_ROOT, 'README.md'), 'utf-8')
            const tables = parseReadmeTables(readme)
            const healthPath = path.join(FREESUB_ROOT, 'output', 'sources_health.json')
            const health = fs.existsSync(healthPath)
              ? JSON.parse(fs.readFileSync(healthPath, 'utf-8'))
              : { timestamp_utc: null, total_sources: 0, ok_sources: 0, failed_sources: 0, total_raw_unique: 0, sources: [] }

            const totalMatch = readme.match(/Mihomo \/ Clash \(YAML 格式\)\*\*\s*\|\s*`(\d+)`/)
            const resTotal = tables.residential.find((r) => r.code === 'ALL')?.count ?? 0
            const airportTotal = tables.airport.find((r) => r.code === 'ALL')?.count ?? 0
            const totalNodes = totalMatch ? Number(totalMatch[1]) : 0

            const aggDir = AGG_POOL_DIR
            const aggCounts = {
              subscribes: readLines(path.join(aggDir, 'subscribes.txt')).length,
              validDomains: readLines(path.join(aggDir, 'valid-domains.txt')).length,
              domains: readLines(path.join(aggDir, 'domains.txt')).length,
              blocked: readLines(path.join(aggDir, 'blocked-domains.txt')).length,
            }
            const pnhSource = (health.sources || []).find((s: { url?: string }) => (s.url || '').includes('ProxyNodeHub'))
            res.setHeader('Content-Type', 'application/json; charset=utf-8')
            res.end(
              JSON.stringify({
                mode: 'local-preview',
                degraded: false,
                updatedAt: health.timestamp_utc || null,
                totals: {
                  nodes: totalNodes,
                  residential: resTotal,
                  airport: airportTotal,
                  rawUnique: health.total_raw_unique || 0,
                  sourcesOk: health.ok_sources || 0,
                  sourcesFailed: health.failed_sources || 0,
                  sourcesTotal: health.total_sources || 0,
                },
                aggregator: aggCounts,
                pnh: {
                  rawCount: pnhSource?.raw_count || 0,
                  ok: Boolean(pnhSource?.ok ?? true),
                  elapsedMs: pnhSource?.elapsed_ms || 0,
                },
                tables,
                sources: (health.sources || []).slice(0, 140),
                keyProtected: false,
              }),
            )
            return
          } catch (err) {
            res.statusCode = 500
            res.setHeader('Content-Type', 'application/json; charset=utf-8')
            res.end(JSON.stringify({ error: String(err) }))
            return
          }
        }

        if (pathname === '/api/pool') {
          const tab = reqUrl.searchParams.get('tab') || 'valid'
          const aggDir = AGG_POOL_DIR
          let items: Array<{ value: string; meta?: string; masked?: boolean }> = []
          if (tab === 'valid') {
            items = readLines(path.join(aggDir, 'valid-domains.txt')).map((v) => ({ value: v, meta: '健康产出' }))
          } else if (tab === 'domains') {
            items = readLines(path.join(aggDir, 'domains.txt')).map((line) => {
              const [dom] = line.split('\t')
              return { value: dom.trim(), meta: '待检候选' }
            })
          } else if (tab === 'blocked') {
            items = readLines(path.join(aggDir, 'blocked-domains.txt')).map((line) => {
              const [dom, dt] = line.split('\t')
              return { value: dom.trim(), meta: dt ? `冷却自 ${dt.trim()} (14d)` : '14d 冷却中' }
            })
          } else if (tab === 'subscribes') {
            items = readLines(path.join(aggDir, 'subscribes.txt')).map((u) => ({
              value: maskUrl(u),
              meta: '已脱敏 (需 SUB_KEY)',
              masked: true,
            }))
          }
          const MAX_ITEMS = 650
          const shownItems = items.slice(0, MAX_ITEMS)
          res.setHeader('Content-Type', 'application/json; charset=utf-8')
          res.end(JSON.stringify({
            tab,
            total: items.length,
            shown: shownItems.length,
            truncated: items.length > shownItems.length,
            items: shownItems,
            keyProtected: tab === 'subscribes',
          }))
          return
        }

        if (pathname === '/api/preview') {
          const rel = (reqUrl.searchParams.get('file') || '').replace(/^\/+/, '')
          if (!rel || !/^[a-zA-Z0-9._/-]+\.yaml$/.test(rel) || rel.includes('..')) {
            res.statusCode = 400
            res.setHeader('Content-Type', 'application/json; charset=utf-8')
            res.end(JSON.stringify({ error: 'Invalid preview path' }))
            return
          }
          const outRoot = path.resolve(FREESUB_ROOT, 'output')
          const full = path.resolve(outRoot, rel)
          if (!full.startsWith(outRoot + path.sep) || !fs.existsSync(full)) {
            res.statusCode = 404
            res.setHeader('Content-Type', 'application/json; charset=utf-8')
            res.end(JSON.stringify({ error: 'File not found' }))
            return
          }
          const chunk = fs.readFileSync(full, 'utf-8').slice(0, 65536)
          res.setHeader('Content-Type', 'application/json; charset=utf-8')
          res.end(JSON.stringify({ file: rel, nodes: extractNodeNamesFromYaml(chunk, 8) }))
          return
        }

        if (pathname.startsWith('/sub/')) {
          const subMap: Record<string, string> = {
            '/sub/all.yaml': 'clash.yaml',
            '/sub/all.txt': 'v2ray.txt',
            '/sub/res.yaml': 'residential-clash.yaml',
            '/sub/res.txt': 'residential.txt',
            '/sub/airport.yaml': 'airport-clash.yaml',
            '/sub/airport.txt': 'airport.txt',
          }
          let target = subMap[pathname]
          if (!target) {
            const mRes = pathname.match(/^\/sub\/res\/([A-Z]+)\.(txt|yaml)$/)
            const mAir = pathname.match(/^\/sub\/airport\/([A-Z]+)\.(txt|yaml)$/)
            const mCty = pathname.match(/^\/sub\/country\/([A-Z]+)\.(txt|yaml)$/)
            if (mRes) target = mRes[2] === 'yaml' ? `residential-by-country/clash-${mRes[1]}.yaml` : `residential-by-country/${mRes[1]}.txt`
            else if (mAir) target = mAir[2] === 'yaml' ? `airport-by-country/clash-${mAir[1]}.yaml` : `airport-by-country/${mAir[1]}.txt`
            else if (mCty) target = mCty[2] === 'yaml' ? `by-country/clash-${mCty[1]}.yaml` : `by-country/${mCty[1]}.txt`
          }
          if (target) {
            const full = path.join(FREESUB_ROOT, 'output', target)
            if (fs.existsSync(full)) {
              res.setHeader('Content-Type', target.endsWith('.yaml') ? 'text/yaml; charset=utf-8' : 'text/plain; charset=utf-8')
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
