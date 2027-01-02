import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  AIRPORT_POOL_BUDGET_MS,
  computePnh,
  extractNodeNamesFromYaml,
  fetchAirportPoolText,
  fetchUpstreamText,
  getPoolFileName,
  isCollectorSourceUrl,
  isValidPreviewPath,
  maskUrl,
  MAX_SOURCES,
  parseHealthPayload,
  parseManifestPayload,
  parseReadmeTables,
  resolveSubTarget,
} from '../functions/_shared.js'
import { onRequestGet as summaryGet, onRequestOptions as summaryOptions } from '../functions/api/summary.js'
import { onRequestGet as poolGet, onRequestOptions as poolOptions } from '../functions/api/pool.js'
import { onRequestGet as previewGet, onRequestOptions as previewOptions } from '../functions/api/preview.js'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const REPO_ROOT = path.resolve(__dirname, '..', '..')
const subModule = await import(pathToFileURL(path.resolve(__dirname, '..', 'functions', 'sub', '[[path]].js')).href)
const subGet = subModule.onRequestGet
const subOptions = subModule.onRequestOptions
const constants = await import(pathToFileURL(path.resolve(__dirname, '..', 'src', 'lib', 'constants.ts')).href)

const realReadme = fs.readFileSync(path.join(REPO_ROOT, 'README.md'), 'utf-8')
const realManifest = fs.readFileSync(path.join(REPO_ROOT, 'output', 'manifest.json'), 'utf-8')
const realManifestTotal = JSON.parse(realManifest).counts.total
const realHealthRaw = fs.readFileSync(path.join(REPO_ROOT, 'output', 'sources_health.json'), 'utf-8')

function withFetch(handler, fn) {
  const original = globalThis.fetch
  globalThis.fetch = handler
  return Promise.resolve()
    .then(fn)
    .finally(() => {
      globalThis.fetch = original
    })
}

function summaryFetch({ readme, health, manifest = realManifest, pool = 'a\nb\n' } = {}) {
  return async (url) => {
    const u = String(url)
    if (u.endsWith('/README.md')) {
      if (readme === undefined) throw new Error('readme fail')
      return new Response(readme, { status: 200 })
    }
    if (u.endsWith('/output/manifest.json')) {
      if (manifest === null) throw new Error('manifest fail')
      return new Response(manifest, { status: 200 })
    }
    if (u.endsWith('/output/sources_health.json')) {
      if (health === undefined) throw new Error('health fail')
      return new Response(health, { status: 200 })
    }
    if (u.includes('/airport-pool/')) {
      if (pool === undefined) throw new Error('pool fail')
      return new Response(pool, { status: 200 })
    }
    throw new Error(`unexpected url ${u}`)
  }
}

test('parseReadmeTables keeps rows with empty cells and parses comma counts', () => {
  const md = [
    '## 🏠 家宽',
    '| 名称 | 节点数 | TXT | YAML |',
    '| :--- | :--- | :--- | :--- |',
    '| 🇺🇸 美国 | **1,234** | [TXT](output/residential-by-country/US.txt) | |',
    '| 🇯🇵 日本 | 12 | | [YAML](output/residential-by-country/clash-JP.yaml) |',
  ].join('\n')
  const tables = parseReadmeTables(md)
  assert.equal(tables.residential.length, 2)
  assert.equal(tables.residential[0].count, 1234)
  assert.equal(tables.residential[0].yamlPath, '')
  assert.equal(tables.residential[1].count, 12)
  assert.equal(tables.residential[1].yamlPath, 'residential-by-country/clash-JP.yaml')
  assert.equal(tables.residential[1].code, 'JP')
})

test('parseReadmeTables parses 8-column double region rows and skips empty odd slot', () => {
  const md = [
    '## 🗺️ 国家与地区订阅',
    '| 地区 | 节点数 | TXT | YAML | 地区 | 节点数 | TXT | YAML |',
    '| :--- | :---: | :---: | :---: | :--- | :---: | :---: | :---: |',
    '| 🇭🇰 香港 | **12** | [CDN](output/by-country/HK.txt) | [CDN](output/by-country/clash-HK.yaml) | 🇯🇵 日本 | **34** | [CDN](output/by-country/JP.txt) | [CDN](output/by-country/clash-JP.yaml) |',
    '| 🇺🇸 美国 | **1035** | [CDN](output/by-country/US.txt) | [CDN](output/by-country/clash-US.yaml) |  |  |  |  |',
  ].join('\n')
  const tables = parseReadmeTables(md)
  assert.deepEqual(tables.country.map((r) => [r.code, r.count]), [['HK', 12], ['JP', 34], ['US', 1035]])
})

test('parseReadmeTables parses all four pools on current README structure', () => {
  const tables = parseReadmeTables(realReadme)
  assert.equal(tables.residential.length, 21)
  assert.ok(tables.residential[0].concordYamlPath?.endsWith('.yaml'))
  assert.equal(tables.socksHttps.length, 1)
  assert.equal(tables.socksHttps[0].code, 'ALL')
  assert.equal(tables.socksHttps[0].yamlPath, 'socks-https-clash.yaml')
  assert.equal(tables.socksHttps[0].concordYamlPath, 'socks-https-concord.yaml')
  assert.equal(tables.socksHttps[0].txtPath, 'socks-https.txt')
  assert.equal(tables.airport.length, 12)
  assert.ok(tables.airport[0].concordYamlPath?.endsWith('.yaml'))
  assert.equal(tables.country.length, 42)
  assert.ok(tables.country[0].concordYamlPath?.endsWith('.yaml'))
})

test('README v7 uses hero.svg, footer.svg, copy drawer, and full tables', () => {
  assert.ok(realReadme.includes('<img src="./assets/hero.svg"'))
  assert.ok(realReadme.includes('<img src="./assets/footer.svg"'))
  assert.ok(realReadme.includes('## 📌 全部节点总订阅'))
  assert.ok(realReadme.includes('## 🏠 住宅 IP 家宽订阅'))
  assert.ok(realReadme.includes('## 🔌 HTTPS / SOCKS5 代理订阅'))
  assert.ok(realReadme.includes('## 🛫 机场独立线路订阅'))
  assert.ok(realReadme.includes('## 🗺️ 国家与地区订阅'))
  assert.ok(!realReadme.includes('## 🏗️ 工作原理'))
  assert.ok(!realReadme.includes('## 🗺️ 路线图'))
  assert.ok(realReadme.includes('## 📄 许可协议（MITNC-1.1）'))
  for (const pool of ['全量总池', '家宽专区', 'HTTPS/SOCKS5', '机场专线', '大陆复测']) {
    assert.ok(realReadme.includes(`| ${pool} |`) || realReadme.includes(`${pool} |`), pool)
  }
  assert.ok(realReadme.includes('📋 一键复制订阅直链'))
  assert.ok(realReadme.replace(/\r\n/g, '\n').includes('```text\nhttps://cdn.jsdelivr.net/gh/'))
  assert.ok(!realReadme.includes('复制订阅地址'))
  assert.ok(!realReadme.includes('./assets/stats.svg'))
  assert.ok(!realReadme.includes('./assets/subscribe.svg'))
  assert.ok(!realReadme.includes('./assets/banner.svg'))
})

test('parseReadmeTables parses synthetic OTHER country row', () => {
  const md = [
    '## 🗺️ 全部国家',
    '| 名称 | 节点数 | TXT | YAML |',
    '| :--- | :--- | :--- | :--- |',
    '| 🌐 其他地区 (Other) | **2** | [TXT](output/by-country/OTHER.txt) | [YAML](output/by-country/clash-OTHER.yaml) |',
  ].join('\n')
  const tables = parseReadmeTables(md)
  assert.equal(tables.country.length, 1)
  assert.equal(tables.country[0].code, 'OTHER')
  assert.equal(tables.country[0].txtPath, 'by-country/OTHER.txt')
  assert.equal(tables.country[0].yamlPath, 'by-country/clash-OTHER.yaml')
})

test('maskUrl masks short and long paths and query strings', () => {
  assert.equal(maskUrl('https://example.com/abcdef123456'), 'https://example.com/•••')
  assert.equal(maskUrl('https://example.com/sub/abcdef123456789?token=abc'), 'https://example.com/•••?•••')
  assert.equal(maskUrl('https://example.com/'), 'https://example.com/')
  assert.equal(maskUrl('not a url'), '•••')
})

test('extractNodeNamesFromYaml only reads proxies section', () => {
  const yaml = [
    'proxies:',
    "  - name: 'US 01'",
    '  - name: "JP 02"',
    "  - name: 'It''s node'",
    'proxy-groups:',
    '  - name: 自动选择',
    '  - name: 直连',
  ].join('\n')
  assert.deepEqual(extractNodeNamesFromYaml(yaml, 8), ['US 01', 'JP 02', "It's node"])
  assert.deepEqual(extractNodeNamesFromYaml('proxies: []\nproxy-groups:\n  - name: 自动选择\n', 8), [])
})

test('resolveSubTarget accepts OTHER and rejects prototype keys', () => {
  assert.deepEqual(resolveSubTarget('country/OTHER.txt'), ['FreeProxy-sub', 'output/by-country/OTHER.txt'])
  assert.deepEqual(resolveSubTarget('country/OTHER.yaml'), ['FreeProxy-sub', 'output/by-country/clash-OTHER.yaml'])
  assert.deepEqual(resolveSubTarget('country/OTHER.concord.yaml'), ['FreeProxy-sub', 'output/by-country/concord-OTHER.yaml'])
  assert.deepEqual(resolveSubTarget('res/TW.yaml'), ['FreeProxy-sub', 'output/residential-by-country/clash-TW.yaml'])
  assert.deepEqual(resolveSubTarget('res/TW.concord.yaml'), ['FreeProxy-sub', 'output/residential-by-country/concord-TW.yaml'])
  assert.deepEqual(resolveSubTarget('airport/JP.txt'), ['FreeProxy-sub', 'output/airport-by-country/JP.txt'])
  assert.deepEqual(resolveSubTarget('airport/JP.concord.yaml'), ['FreeProxy-sub', 'output/airport-by-country/concord-JP.yaml'])
  assert.deepEqual(resolveSubTarget('all.yaml'), ['FreeProxy-sub', 'output/clash.yaml'])
  assert.equal(resolveSubTarget('constructor'), null)
  assert.equal(resolveSubTarget('__proto__'), null)
  assert.equal(resolveSubTarget('country/other.txt'), null)
  assert.equal(resolveSubTarget('country/OTHER.exe'), null)
  assert.equal(resolveSubTarget('raw/pnh'), null)
})

test('getPoolFileName rejects prototype keys', () => {
  assert.equal(getPoolFileName('valid'), 'valid-domains.txt')
  assert.equal(getPoolFileName('subscribes'), 'subscribes.txt')
  assert.equal(getPoolFileName('constructor'), null)
  assert.equal(getPoolFileName('toString'), null)
  assert.equal(getPoolFileName('unknown'), null)
})

test('computePnh aggregates collector sources including collector-state https', () => {
  assert.deepEqual(computePnh([]), { rawCount: 0, ok: false, elapsedMs: 0 })
  assert.equal(isCollectorSourceUrl('collector://hot.txt.gz'), true)
  assert.equal(isCollectorSourceUrl('collector://evil'), false)
  assert.equal(isCollectorSourceUrl('collector://'), false)
  assert.equal(
    isCollectorSourceUrl('https://github.com/krisxu23/FreeProxy-sub/releases/download/collector-state/clean-high-signal.txt.gz'),
    true,
  )
  assert.equal(isCollectorSourceUrl('https://example.com/x'), false)
  assert.equal(isCollectorSourceUrl('https://example.com/x/releases/download/collector-state/foo.txt.gz'), false)
  assert.equal(isCollectorSourceUrl('https://github.com/other/repo/releases/download/collector-state/clean-high-signal.txt.gz'), false)
  assert.equal(isCollectorSourceUrl('https://github.com/krisxu23/FreeProxy-sub/releases/download/collector-state/evil.txt.gz'), false)
  assert.equal(isCollectorSourceUrl('http://github.com/krisxu23/FreeProxy-sub/releases/download/collector-state/hot.txt.gz'), false)
  assert.equal(isCollectorSourceUrl('not a url'), false)
  assert.deepEqual(
    computePnh([
      { url: 'collector://hot.txt.gz', raw_count: 100, ok: true, elapsed_ms: 50 },
      { url: 'collector://tg-fresh.txt.gz', raw_count: 200, ok: true, elapsed_ms: 80 },
      { url: 'https://example.com/x', raw_count: 999, ok: true, elapsed_ms: 10 },
      { url: 'collector://evil', raw_count: 999, ok: true, elapsed_ms: 10 },
    ]),
    { rawCount: 300, ok: true, elapsedMs: 80 },
  )
  assert.deepEqual(
    computePnh([
      { url: 'collector://hot.txt.gz', raw_count: 100, ok: true, elapsed_ms: 10 },
      {
        url: 'https://github.com/krisxu23/FreeProxy-sub/releases/download/collector-state/clean-high-signal.txt.gz',
        raw_count: 584204,
        ok: true,
        elapsed_ms: 200,
      },
    ]),
    { rawCount: 584304, ok: true, elapsedMs: 200 },
  )
  assert.equal(
    computePnh([
      { url: 'collector://hot.txt.gz', raw_count: 100, ok: true, elapsed_ms: 50 },
      { url: 'collector://tg-fresh.txt.gz', raw_count: 200, ok: false, elapsed_ms: 80 },
    ]).ok,
    false,
  )
  assert.equal(
    computePnh([
      {
        url: 'https://github.com/krisxu23/FreeProxy-sub/releases/download/collector-state/clean-high-signal.txt.gz',
        raw_count: 584204,
        ok: false,
        elapsed_ms: 200,
      },
    ]).ok,
    false,
  )
  const health = JSON.parse(realHealthRaw)
  const collector = health.sources.filter((s) => isCollectorSourceUrl(s.url))
  const expectedRaw = collector.reduce((sum, s) => {
    const n = Number(s.raw_count)
    return sum + (Number.isFinite(n) && n > 0 ? n : 0)
  }, 0)
  const expectedOk = collector.length > 0 && collector.every((s) => s.ok === true)
  const pnh = computePnh(health.sources)
  assert.equal(pnh.rawCount, expectedRaw)
  assert.equal(pnh.ok, expectedOk)
})

test('parseHealthPayload validates structure and elements', () => {
  assert.equal(parseHealthPayload('').ok, false)
  assert.equal(parseHealthPayload('null').ok, false)
  assert.equal(parseHealthPayload('[]').ok, false)
  assert.equal(parseHealthPayload('{"sources":"x"}').ok, false)
  assert.equal(parseHealthPayload('not json').ok, false)
  assert.equal(parseHealthPayload('{"sources":[null]}').ok, false)
  assert.equal(parseHealthPayload('{"sources":[[]]}').ok, false)
  assert.equal(parseHealthPayload('{"sources":["x"]}').ok, false)
  assert.equal(parseHealthPayload('{"sources":[]}').ok, true)
  assert.equal(parseHealthPayload('{"sources":[{"url":"x"}]}').ok, true)
})

test('fetchUpstreamText works without caches global and tolerates cache failures', async () => {
  await withFetch(
    async () => new Response('hello', { status: 200 }),
    async () => {
      assert.equal(await fetchUpstreamText('https://example.com/a', {}, 0), 'hello')
    },
  )
  const originalCaches = globalThis.caches
  globalThis.caches = {
    default: {
      match: async () => {
        throw new Error('match fail')
      },
      delete: async () => {},
      put: async () => {
        throw new Error('quota')
      },
    },
  }
  try {
    await withFetch(
      async () => new Response('cached-fail-ok', { status: 200 }),
      async () => {
        assert.equal(await fetchUpstreamText('https://example.com/b', {}, 60), 'cached-fail-ok')
      },
    )
  } finally {
    if (originalCaches === undefined) delete globalThis.caches
    else globalThis.caches = originalCaches
  }
})

test('fetchUpstreamText maxBytes sends Range and truncates body', async () => {
  let seenRange = ''
  await withFetch(
    async (_url, init) => {
      seenRange = init.headers.Range
      return new Response('0123456789abcdef', { status: 200 })
    },
    async () => {
      const text = await fetchUpstreamText('https://example.com/c', {}, 0, { maxBytes: 10 })
      assert.equal(text, '0123456789')
    },
  )
  assert.equal(seenRange, 'bytes=0-9')
})

test('fetchUpstreamText throws upstream status on non-2xx', async () => {
  await withFetch(
    async () => new Response('', { status: 404 }),
    async () => {
      await assert.rejects(() => fetchUpstreamText('https://example.com/d', {}, 0), (err) => err.status === 404)
    },
  )
})

test('fetchAirportPoolText stays within frontend timeout budget and falls back to raw', async () => {
  assert.ok(AIRPORT_POOL_BUDGET_MS < 15000)
  const calls = []
  await withFetch(
    async (url) => {
      calls.push(String(url))
      if (calls.length === 1) throw new Error('release fail')
      return new Response('raw-data', { status: 200 })
    },
    async () => {
      assert.equal(await fetchAirportPoolText('krisxu23', 'subscribes.txt', {}, 0), 'raw-data')
    },
  )
  assert.equal(calls.length, 2)
  assert.ok(calls[0].includes('/releases/download/airport-pool/subscribes.txt'))
  assert.ok(calls[1].endsWith('/output/airport-pool/subscribes.txt'))
})

test('summary handler returns collector pnh metric and contract fields', async () => {
  const health = JSON.parse(realHealthRaw)
  const collector = health.sources.filter((s) => isCollectorSourceUrl(s.url))
  const expectedRaw = collector.reduce((sum, s) => {
    const n = Number(s.raw_count)
    return sum + (Number.isFinite(n) && n > 0 ? n : 0)
  }, 0)
  const expectedPnhOk = collector.length > 0 && collector.every((s) => s.ok === true)
  const failed = Number(health.failed_sources) || 0
  const total = Number(health.total_sources) || 0
  const expectedSourcesDegraded =
    (collector.length > 0 && expectedPnhOk === false) ||
    (failed > 0 && failed >= Math.max(5, Math.ceil(total * 0.1)))
  await withFetch(summaryFetch({ readme: realReadme, health: realHealthRaw }), async () => {
    const res = await summaryGet({ env: {} })
    assert.equal(res.status, 200)
    const body = await res.json()
    assert.equal(body.readmeOk, true)
    assert.equal(body.healthOk, true)
    assert.equal(body.sourcesDegraded, expectedSourcesDegraded)
    assert.equal(body.degraded, expectedSourcesDegraded)
    assert.equal(body.pnh.rawCount, expectedRaw)
    assert.equal(body.pnh.ok, expectedPnhOk)
    assert.ok(Array.isArray(body.tables.country))
    assert.ok(body.tables.country.length > 0)
    assert.ok(body.tables.residential.some((r) => r.code === 'ALL'))
    assert.ok(body.tables.airport.some((r) => r.code === 'ALL'))
    assert.equal(body.sourcesTruncated, health.sources.length > MAX_SOURCES)
    assert.equal(body.totals.nodes, realManifestTotal)
    const realCounts = JSON.parse(realManifest).counts
    assert.equal(body.totals.residential, realCounts.residential)
    assert.equal(body.totals.socksHttps, realCounts.socks_https)
    assert.equal(body.totals.airport, realCounts.airport)
  })
})

test('summary handler does not mark degraded when health has no collector sources', async () => {
  const noSources = { total_sources: 0, ok_sources: 0, failed_sources: 0, total_raw_unique: 0, sources: [] }
  await withFetch(summaryFetch({ readme: realReadme, health: JSON.stringify(noSources) }), async () => {
    const body = await (await summaryGet({ env: {} })).json()
    assert.equal(body.pnh.ok, false)
    assert.equal(body.sourcesDegraded, false)
    assert.equal(body.degraded, false)
  })
  const nonCollector = {
    total_sources: 2,
    ok_sources: 2,
    failed_sources: 0,
    total_raw_unique: 2,
    sources: [
      { url: 'https://example.com/a', ok: true, raw_count: 1, elapsed_ms: 1 },
      { url: 'https://example.com/b', ok: true, raw_count: 1, elapsed_ms: 1 },
    ],
  }
  await withFetch(summaryFetch({ readme: realReadme, health: JSON.stringify(nonCollector) }), async () => {
    const body = await (await summaryGet({ env: {} })).json()
    assert.equal(body.sourcesDegraded, false)
    assert.equal(body.degraded, false)
  })
})

test('summary handler marks degraded on collector failure or many failed sources', async () => {
  const base = {
    total_sources: 10,
    ok_sources: 9,
    failed_sources: 1,
    total_raw_unique: 10,
    sources: [
      { url: 'collector://hot.txt.gz', ok: true, raw_count: 10, elapsed_ms: 1 },
      { url: 'https://example.com/a', ok: false, raw_count: 0, elapsed_ms: 1 },
    ],
  }
  await withFetch(summaryFetch({ readme: realReadme, health: JSON.stringify(base) }), async () => {
    const body = await (await summaryGet({ env: {} })).json()
    assert.equal(body.sourcesDegraded, false)
    assert.equal(body.degraded, false)
  })
  const collectorFail = {
    ...base,
    sources: [
      {
        url: 'https://github.com/krisxu23/FreeProxy-sub/releases/download/collector-state/clean-high-signal.txt.gz',
        ok: false,
        raw_count: 0,
        elapsed_ms: 1,
      },
    ],
  }
  await withFetch(summaryFetch({ readme: realReadme, health: JSON.stringify(collectorFail) }), async () => {
    const body = await (await summaryGet({ env: {} })).json()
    assert.equal(body.pnh.ok, false)
    assert.equal(body.sourcesDegraded, true)
    assert.equal(body.degraded, true)
  })
  const manyFail = {
    ...base,
    total_sources: 10,
    failed_sources: 5,
    sources: [{ url: 'collector://hot.txt.gz', ok: true, raw_count: 10, elapsed_ms: 1 }],
  }
  await withFetch(summaryFetch({ readme: realReadme, health: JSON.stringify(manyFail) }), async () => {
    const body = await (await summaryGet({ env: {} })).json()
    assert.equal(body.sourcesDegraded, true)
    assert.equal(body.degraded, true)
  })
})

test('summary handler marks degraded when README fails but health succeeds', async () => {
  await withFetch(summaryFetch({ readme: undefined, health: realHealthRaw }), async () => {
    const res = await summaryGet({ env: {} })
    assert.equal(res.status, 200)
    const body = await res.json()
    assert.equal(body.degraded, true)
    assert.equal(body.readmeOk, false)
    assert.equal(body.healthOk, true)
    assert.equal(body.tables.residential.length, 0)
  })
})

test('summary handler returns 502 when both core sources fail or health is malformed', async () => {
  await withFetch(summaryFetch({ readme: undefined, health: undefined }), async () => {
    const res = await summaryGet({ env: {} })
    assert.equal(res.status, 502)
    assert.equal(res.headers.get('access-control-allow-origin'), '*')
  })
  await withFetch(summaryFetch({ readme: undefined, health: 'null' }), async () => {
    const res = await summaryGet({ env: {} })
    assert.equal(res.status, 502)
  })
  await withFetch(summaryFetch({ readme: realReadme, health: '{"sources":{}}' }), async () => {
    const res = await summaryGet({ env: {} })
    assert.equal(res.status, 200)
    const body = await res.json()
    assert.equal(body.healthOk, false)
    assert.equal(body.degraded, true)
    assert.deepEqual(body.sources, [])
  })
  await withFetch(summaryFetch({ readme: realReadme, health: '{"sources":[null]}' }), async () => {
    const res = await summaryGet({ env: {} })
    assert.equal(res.status, 200)
    const body = await res.json()
    assert.equal(body.healthOk, false)
    assert.equal(body.degraded, true)
    assert.deepEqual(body.sources, [])
  })
  await withFetch(summaryFetch({ readme: undefined, health: '{"sources":[null]}' }), async () => {
    const res = await summaryGet({ env: {} })
    assert.equal(res.status, 502)
  })
})

test('summary handler flags truncated sources', async () => {
  const count = MAX_SOURCES + 10
  const health = JSON.stringify({
    total_sources: count,
    ok_sources: count,
    failed_sources: 0,
    total_raw_unique: count,
    sources: Array.from({ length: count }, (_, i) => ({
      url: `https://example.com/${i}`,
      ok: true,
      raw_count: 1,
      elapsed_ms: 1,
    })),
  })
  await withFetch(summaryFetch({ readme: realReadme, health }), async () => {
    const res = await summaryGet({ env: {} })
    const body = await res.json()
    assert.equal(body.sources.length, MAX_SOURCES)
    assert.equal(body.sourcesTruncated, true)
    assert.equal(body.totals.sourcesTotal, count)
  })
})

test('summary handler normalizes numeric health fields', async () => {
  const health = JSON.stringify({
    total_sources: '80',
    ok_sources: '77',
    failed_sources: '3',
    total_raw_unique: '123',
    sources: [{ url: 'collector://hot.txt.gz', ok: true, raw_count: 10, elapsed_ms: 1 }],
  })
  await withFetch(summaryFetch({ readme: realReadme, health }), async () => {
    const res = await summaryGet({ env: {} })
    const body = await res.json()
    assert.equal(typeof body.totals.rawUnique, 'number')
    assert.equal(body.totals.rawUnique, 123)
    assert.equal(typeof body.totals.sourcesOk, 'number')
    assert.equal(body.totals.sourcesOk, 77)
    assert.equal(body.totals.sourcesFailed, 3)
    assert.equal(body.totals.sourcesTotal, 80)
  })
})

test('summary handler normalizes non-string source fields for frontend rendering', async () => {
  const health = JSON.stringify({
    failed_sources: 1,
    total_sources: 1,
    sources: [{ url: 123, error: 500, ok: false, raw_count: 'x', elapsed_ms: 'y', status_code: 'oops' }],
  })
  await withFetch(summaryFetch({ readme: realReadme, health }), async () => {
    const res = await summaryGet({ env: {} })
    assert.equal(res.status, 200)
    const body = await res.json()
    assert.equal(typeof body.sources[0].url, 'string')
    assert.equal(body.sources[0].url, '123')
    assert.equal(typeof body.sources[0].error, 'string')
    assert.equal(body.sources[0].error, '500')
    assert.equal(body.sources[0].raw_count, 0)
    assert.equal(body.sources[0].elapsed_ms, 0)
    assert.equal(body.sources[0].status_code, null)
  })
})

test('summary handler falls back to source list when count fields are missing or non-finite', async () => {
  const missing = JSON.stringify({
    sources: Array.from({ length: 5 }, (_, i) => ({
      url: `https://example.com/${i}`,
      ok: false,
      raw_count: 1,
      elapsed_ms: 1,
    })),
  })
  await withFetch(summaryFetch({ readme: realReadme, health: missing }), async () => {
    const body = await (await summaryGet({ env: {} })).json()
    assert.equal(body.totals.sourcesFailed, 5)
    assert.equal(body.totals.sourcesTotal, 5)
    assert.equal(body.totals.sourcesOk, 0)
    assert.equal(body.sourcesDegraded, true)
    assert.equal(body.degraded, true)
  })
  const infinite =
    '{"total_sources":1e999,"ok_sources":1e999,"failed_sources":1e999,"total_raw_unique":1e999,' +
    '"sources":[{"url":"collector://hot.txt.gz","ok":true,"raw_count":10,"elapsed_ms":1}]}'
  await withFetch(summaryFetch({ readme: realReadme, health: infinite }), async () => {
    const body = await (await summaryGet({ env: {} })).json()
    assert.equal(Number.isFinite(body.totals.rawUnique), true)
    assert.equal(Number.isFinite(body.totals.sourcesOk), true)
    assert.equal(Number.isFinite(body.totals.sourcesTotal), true)
    assert.equal(Number.isFinite(body.totals.sourcesFailed), true)
    assert.equal(body.totals.rawUnique, 10)
    assert.equal(body.totals.sourcesOk, 1)
    assert.equal(body.totals.sourcesTotal, 1)
    assert.equal(body.totals.sourcesFailed, 0)
  })
})

test('api handlers answer CORS preflight for X-Sub-Key requests', async () => {
  for (const options of [summaryOptions, poolOptions, previewOptions]) {
    const res = await options()
    assert.equal(res.status, 204)
    assert.equal(res.headers.get('access-control-allow-origin'), '*')
    assert.equal(res.headers.get('access-control-allow-methods'), 'GET, OPTIONS')
    assert.ok((res.headers.get('access-control-allow-headers') || '').includes('X-Sub-Key'))
  }
})

test('pool handler rejects prototype tab and masks/unlocks subscribes', async () => {
  await withFetch(
    async () => new Response('a.com\nb.com\n', { status: 200 }),
    async () => {
      const bad = await poolGet({ request: new Request('https://example.com/api/pool?tab=constructor'), env: {} })
      assert.equal(bad.status, 400)
      assert.equal(bad.headers.get('cache-control'), 'public, max-age=10')
      assert.equal(bad.headers.get('access-control-allow-origin'), '*')
      const valid = await poolGet({ request: new Request('https://example.com/api/pool?tab=valid'), env: {} })
      assert.equal(valid.status, 200)
      assert.equal(valid.headers.get('cache-control'), 'public, max-age=300')
      assert.equal(valid.headers.get('access-control-allow-origin'), '*')
      assert.equal(valid.headers.get('vary'), null)
      const validBody = await valid.json()
      assert.equal(validBody.items.length, 2)
      assert.equal(validBody.masked, false)
      assert.equal('keyProtected' in validBody, false)
    },
  )
  await withFetch(
    async () => new Response('https://example.com/sub/abcdef123456\n', { status: 200 }),
    async () => {
      const masked = await poolGet({ request: new Request('https://example.com/api/pool?tab=subscribes'), env: {} })
      assert.equal(masked.headers.get('cache-control'), 'private, no-store')
      assert.equal(masked.headers.get('vary'), 'X-Sub-Key')
      assert.equal(masked.headers.get('access-control-allow-origin'), '*')
      const maskedBody = await masked.json()
      assert.equal(maskedBody.masked, true)
      assert.equal('keyProtected' in maskedBody, false)
      assert.equal(maskedBody.items[0].masked, true)
      assert.equal(maskedBody.items[0].value, 'https://example.com/•••')

      const unlocked = await poolGet({
        request: new Request('https://example.com/api/pool?tab=subscribes', { headers: { 'X-Sub-Key': 'secret' } }),
        env: { SUB_KEY: 'secret' },
      })
      assert.equal(unlocked.headers.get('cache-control'), 'private, no-store')
      assert.equal(unlocked.headers.get('vary'), 'X-Sub-Key')
      assert.equal(unlocked.headers.get('access-control-allow-origin'), '*')
      const unlockedBody = await unlocked.json()
      assert.equal(unlockedBody.masked, false)
      assert.equal(unlockedBody.items[0].value, 'https://example.com/sub/abcdef123456')

      const queryUnlocked = await poolGet({
        request: new Request('https://example.com/api/pool?tab=subscribes&key=secret'),
        env: { SUB_KEY: 'secret' },
      })
      assert.equal((await queryUnlocked.json()).masked, false)

      const wrong = await poolGet({
        request: new Request('https://example.com/api/pool?tab=subscribes', { headers: { 'X-Sub-Key': 'wrong' } }),
        env: { SUB_KEY: 'secret' },
      })
      assert.equal((await wrong.json()).masked, true)
    },
  )
})

test('pool handler reports truncation metadata', async () => {
  const lines = Array.from({ length: 700 }, (_, i) => `domain-${i}.example.com`).join('\n')
  await withFetch(
    async () => new Response(lines, { status: 200 }),
    async () => {
      const res = await poolGet({ request: new Request('https://example.com/api/pool?tab=blocked'), env: {} })
      const body = await res.json()
      assert.equal(body.total, 700)
      assert.equal(body.shown, 650)
      assert.equal(body.items.length, 650)
      assert.equal(body.truncated, true)
    },
  )
})

test('pool handler returns CORS and Vary headers on subscribes 502', async () => {
  await withFetch(
    async () => {
      throw new Error('upstream fail')
    },
    async () => {
      const res = await poolGet({ request: new Request('https://example.com/api/pool?tab=subscribes'), env: {} })
      assert.equal(res.status, 502)
      assert.equal(res.headers.get('cache-control'), 'private, no-store')
      assert.equal(res.headers.get('access-control-allow-origin'), '*')
      assert.equal(res.headers.get('vary'), 'X-Sub-Key')
    },
  )
})

test('sub handler serves country/OTHER and rejects prototype keys', async () => {
  const calls = []
  await withFetch(
    async (url) => {
      calls.push(String(url))
      return new Response('other-nodes', { status: 200 })
    },
    async () => {
      const res = await subGet({
        request: new Request('https://example.com/sub/country/OTHER.txt'),
        env: {},
        params: { path: ['country', 'OTHER.txt'] },
      })
      assert.equal(res.status, 200)
      assert.equal(res.headers.get('access-control-allow-origin'), '*')
      assert.equal(await res.text(), 'other-nodes')
      assert.ok(calls[0].endsWith('/output/by-country/OTHER.txt'))

      const bad = await subGet({
        request: new Request('https://example.com/sub/constructor'),
        env: {},
        params: { path: ['constructor'] },
      })
      assert.equal(bad.status, 404)
      assert.equal(bad.headers.get('access-control-allow-origin'), '*')
      assert.equal(calls.length, 1)

      const pnh = await subGet({
        request: new Request('https://example.com/sub/raw/pnh'),
        env: {},
        params: { path: ['raw', 'pnh'] },
      })
      assert.equal(pnh.status, 404)
      assert.equal(pnh.headers.get('access-control-allow-origin'), '*')
      assert.equal(calls.length, 1)

      const all = await subGet({
        request: new Request('https://example.com/sub/all.yaml'),
        env: {},
        params: { path: ['all.yaml'] },
      })
      assert.equal(all.status, 200)
      assert.equal(all.headers.get('access-control-allow-origin'), '*')
      assert.ok(calls[1].endsWith('/output/clash.yaml'))
    },
  )
})

test('sub OPTIONS advertises CORS', async () => {
  const res = await subOptions()
  assert.equal(res.status, 204)
  assert.equal(res.headers.get('access-control-allow-origin'), '*')
  assert.equal(res.headers.get('access-control-allow-methods'), 'GET, OPTIONS')
})

test('sub handler enforces SUB_KEY and raw/aggregator', async () => {
  await withFetch(
    async () => new Response('subs', { status: 200 }),
    async () => {
      const denied = await subGet({
        request: new Request('https://example.com/sub/all.yaml'),
        env: { SUB_KEY: 'secret' },
        params: { path: ['all.yaml'] },
      })
      assert.equal(denied.status, 401)
      assert.equal(denied.headers.get('access-control-allow-origin'), '*')

      const aggDenied = await subGet({
        request: new Request('https://example.com/sub/raw/aggregator'),
        env: {},
        params: { path: ['raw', 'aggregator'] },
      })
      assert.equal(aggDenied.status, 401)
      assert.equal(aggDenied.headers.get('access-control-allow-origin'), '*')

      const aggOk = await subGet({
        request: new Request('https://example.com/sub/raw/aggregator', { headers: { 'X-Sub-Key': 'secret' } }),
        env: { SUB_KEY: 'secret' },
        params: { path: ['raw', 'aggregator'] },
      })
      assert.equal(aggOk.status, 200)
      assert.equal(aggOk.headers.get('access-control-allow-origin'), '*')
      assert.equal(await aggOk.text(), 'subs')
    },
  )
  await withFetch(
    async () => {
      throw new Error('boom')
    },
    async () => {
      const aggErr = await subGet({
        request: new Request('https://example.com/sub/raw/aggregator', { headers: { 'X-Sub-Key': 'secret' } }),
        env: { SUB_KEY: 'secret' },
        params: { path: ['raw', 'aggregator'] },
      })
      assert.equal(aggErr.status, 502)
      assert.equal(aggErr.headers.get('access-control-allow-origin'), '*')
    },
  )
})

test('preview handler validates path, sends Range, and only reads proxies section', async () => {
  let seenRange = ''
  const yaml = 'proxies:\n  - name: A\nproxy-groups:\n  - name: G\n'
  await withFetch(
    async (_url, init) => {
      seenRange = init.headers.Range
      return new Response(yaml, { status: 200 })
    },
    async () => {
      const bad = await previewGet({ request: new Request('https://example.com/api/preview?file=../x.yaml'), env: {} })
      assert.equal(bad.status, 400)
      const res = await previewGet({ request: new Request('https://example.com/api/preview?file=clash.yaml'), env: {} })
      assert.equal(res.status, 200)
      const body = await res.json()
      assert.deepEqual(body.nodes, ['A'])
    },
  )
  assert.equal(seenRange, 'bytes=0-65535')
  await withFetch(
    async () => new Response('', { status: 404 }),
    async () => {
      const res = await previewGet({ request: new Request('https://example.com/api/preview?file=clash.yaml'), env: {} })
      assert.equal(res.status, 404)
      assert.equal(res.headers.get('access-control-allow-origin'), '*')
    },
  )
  await withFetch(
    async () => new Response('', { status: 500 }),
    async () => {
      const res = await previewGet({ request: new Request('https://example.com/api/preview?file=clash.yaml'), env: {} })
      assert.equal(res.status, 502)
      assert.equal((await res.json()).error, 'Upstream fetch failed')
    },
  )
})

test('preview handler ignores nodes beyond 64KB', async () => {
  const yaml = `proxies:\n  - name: A\n${'x'.repeat(70000)}\n  - name: B\n`
  await withFetch(
    async () => new Response(yaml, { status: 200 }),
    async () => {
      const res = await previewGet({ request: new Request('https://example.com/api/preview?file=clash.yaml'), env: {} })
      const body = await res.json()
      assert.deepEqual(body.nodes, ['A'])
    },
  )
})

test('isValidPreviewPath rejects traversal and non-yaml', () => {
  assert.equal(isValidPreviewPath('clash.yaml'), true)
  assert.equal(isValidPreviewPath('by-country/clash-US.yaml'), true)
  assert.equal(isValidPreviewPath('../x.yaml'), false)
  assert.equal(isValidPreviewPath('x.txt'), false)
  assert.equal(isValidPreviewPath(''), false)
})

test('buildSubUrl handles null rows and country ALL without airport fallback', () => {
  globalThis.window = { location: { origin: 'https://sub.example.com' } }
  const allRow = { flag: '🏠', label: '全部家宽', code: 'ALL', count: 1, txtPath: 'residential.txt', yamlPath: 'residential-clash.yaml' }
  const airportAllRow = { flag: '🛫', label: '全部机场', code: 'ALL', count: 1, txtPath: 'airport.txt', yamlPath: 'airport-clash.yaml' }
  const countryAllRow = { flag: '🌐', label: '全部国家', code: 'ALL', count: 1, txtPath: 'by-country/ALL.txt', yamlPath: 'by-country/clash-ALL.yaml' }
  const otherRow = { flag: '🌐', label: '其他地区', code: 'OTHER', count: 2, txtPath: 'by-country/OTHER.txt', yamlPath: 'by-country/clash-OTHER.yaml' }

  assert.equal(constants.buildSubUrl('all', null, 'yaml', 'gateway', ''), 'https://sub.example.com/sub/all.yaml')
  assert.equal(constants.buildSubUrl('all', null, 'txt', 'gateway', 'secret'), 'https://sub.example.com/sub/all.txt?key=secret')
  assert.equal(constants.buildSubUrl('residential', null, 'yaml', 'gateway', ''), '')
  assert.equal(constants.buildSubUrl('country', null, 'yaml', 'cdn'), '')
  assert.equal(constants.buildSubUrl('residential', allRow, 'yaml', 'gateway', ''), 'https://sub.example.com/sub/res.yaml')
  assert.equal(constants.buildSubUrl('airport', airportAllRow, 'txt', 'gateway', ''), 'https://sub.example.com/sub/airport.txt')
  assert.equal(constants.buildSubUrl('country', countryAllRow, 'yaml', 'gateway', ''), 'https://sub.example.com/sub/country/ALL.yaml')
  assert.equal(constants.buildSubUrl('country', otherRow, 'yaml', 'gateway', ''), 'https://sub.example.com/sub/country/OTHER.yaml')
  assert.equal(constants.buildSubUrl('country', otherRow, 'txt', 'cdn'), 'https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/by-country/OTHER.txt')
  assert.equal(constants.buildSubUrl('all', null, 'yaml', 'raw'), 'https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/clash.yaml')
  const shAllRow = {
    flag: '🔌',
    label: 'HTTPS / SOCKS5 合计',
    code: 'ALL',
    count: 6,
    txtPath: 'socks-https.txt',
    yamlPath: 'socks-https-clash.yaml',
    concordYamlPath: 'socks-https-concord.yaml',
  }
  assert.equal(constants.buildSubUrl('socks-https', null, 'yaml', 'gateway', ''), '')
  assert.equal(constants.buildSubUrl('socks-https', shAllRow, 'yaml', 'gateway', ''), 'https://sub.example.com/sub/socks-https.yaml')
  assert.equal(constants.buildSubUrl('socks-https', shAllRow, 'txt', 'gateway', 'secret'), 'https://sub.example.com/sub/socks-https.txt?key=secret')
  assert.equal(constants.buildSubUrl('socks-https', shAllRow, 'yaml', 'cdn'), 'https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/socks-https-clash.yaml')
  assert.equal(constants.buildSubUrl('socks-https', shAllRow, 'txt', 'raw'), 'https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/socks-https.txt')
  assert.equal(
    constants.buildSubUrl('residential', { ...allRow, txtPath: '', yamlPath: '' }, 'yaml', 'gateway', ''),
    '',
  )
})

test('parseReadmeTables, resolveSubTarget, summaryGet, and subGet support 5-column HTTPS / SOCKS5 section', async () => {
  const mdWithSocksHttps = [
    '<!-- summary-compat: Mihomo / Clash (YAML 格式)** | `1088` -->',
    '## 🏠 住宅 IP 家宽订阅',
    '| 家宽地区 | 节点数 | Base64 (TXT) | Clash (YAML) |',
    '| :--- | :---: | :---: | :---: |',
    '| 🌍 **全部家宽合计** | **`43`** | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/residential-clash.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-clash.yaml) |',
    '## 🔌 HTTPS / SOCKS5 代理订阅',
    '| 订阅类型 | 节点数 | Mihomo YAML | Concord YAML | Base64 (TXT) |',
    '| :--- | :---: | :---: | :---: | :---: |',
    '| **HTTPS / SOCKS5 合计** | **`6`** | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/socks-https-clash.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/socks-https-clash.yaml) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/socks-https-concord.yaml) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/socks-https-concord.yaml) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/socks-https.txt) · [Raw](https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/socks-https.txt) |',
    '## 🛫 机场独立线路订阅',
    '| 机场地区 | 节点数 | Base64 (TXT) | Clash (YAML) |',
    '| :--- | :---: | :---: | :---: |',
    '| 🌍 **全部机场合计** | **`24`** | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport.txt) | [CDN](https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output/airport-clash.yaml) |',
  ].join('\n')

  const parsed = parseReadmeTables(mdWithSocksHttps)
  assert.equal(parsed.socksHttps.length, 1)
  assert.deepEqual(parsed.socksHttps[0], {
    flag: '🔌',
    label: 'HTTPS / SOCKS5 合计',
    code: 'ALL',
    count: 6,
    txtPath: 'socks-https.txt',
    yamlPath: 'socks-https-clash.yaml',
    concordYamlPath: 'socks-https-concord.yaml',
  })

  assert.deepEqual(resolveSubTarget('socks-https.yaml'), ['FreeProxy-sub', 'output/socks-https-clash.yaml'])
  assert.deepEqual(resolveSubTarget('socks-https.concord.yaml'), ['FreeProxy-sub', 'output/socks-https-concord.yaml'])
  assert.deepEqual(resolveSubTarget('socks-https.txt'), ['FreeProxy-sub', 'output/socks-https.txt'])

  const manifestForSocks = JSON.stringify({
    schema_version: 1,
    counts: { total: 1088, residential: 43, socks_https: 6, airport: 24, cn: 0 },
  })
  await withFetch(summaryFetch({ readme: mdWithSocksHttps, health: realHealthRaw, manifest: manifestForSocks }), async () => {
    const res = await summaryGet({ env: {} })
    assert.equal(res.status, 200)
    const body = await res.json()
    assert.equal(body.totals.socksHttps, 6)
    assert.equal(body.tables.socksHttps.length, 1)
    assert.equal(body.tables.socksHttps[0].yamlPath, 'socks-https-clash.yaml')
  })

  await withFetch(
    summaryFetch({ readme: '## 🏠 住宅 IP 家宽订阅\n| 家宽地区 | 节点数 | TXT | YAML |\n| :--- | :---: | :---: | :---: |\n| 🌍 **全部家宽合计** | **`1`** | [T](output/residential.txt) | [Y](output/residential-clash.yaml) |', health: realHealthRaw, manifest: JSON.stringify({ schema_version: 1, counts: { total: 1 } }) }),
    async () => {
      const res = await summaryGet({ env: {} })
      assert.equal(res.status, 200)
      const body = await res.json()
      assert.equal(body.totals.socksHttps, 0)
      assert.deepEqual(body.tables.socksHttps, [])
    },
  )

  const requested = []
  await withFetch(
    async (url) => {
      requested.push(String(url))
      return new Response('proxies: []\n', { status: 200 })
    },
    async () => {
      const rYaml = await subGet({
        request: new Request('https://example.com/sub/socks-https.yaml'),
        env: {},
        params: { path: ['socks-https.yaml'] },
      })
      assert.equal(rYaml.status, 200)
      const rTxt = await subGet({
        request: new Request('https://example.com/sub/socks-https.txt'),
        env: {},
        params: { path: ['socks-https.txt'] },
      })
      assert.equal(rTxt.status, 200)
      const rConcord = await subGet({
        request: new Request('https://example.com/sub/socks-https.concord.yaml'),
        env: {},
        params: { path: ['socks-https.concord.yaml'] },
      })
      assert.equal(rConcord.status, 200)
    },
  )
  assert.ok(requested[0].endsWith('/output/socks-https-clash.yaml'))
  assert.ok(requested[1].endsWith('/output/socks-https.txt'))
  assert.ok(requested[2].endsWith('/output/socks-https-concord.yaml'))
})

test('summary handler coalesces concurrent in-flight requests', async () => {
  let readmeCalls = 0
  const handler = async (url) => {
    const u = String(url)
    if (u.endsWith('/README.md')) {
      readmeCalls += 1
      await new Promise((resolve) => setTimeout(resolve, 20))
      return new Response(realReadme, { status: 200 })
    }
    if (u.endsWith('/output/manifest.json')) return new Response(realManifest, { status: 200 })
    if (u.endsWith('/output/sources_health.json')) return new Response(realHealthRaw, { status: 200 })
    if (u.includes('/airport-pool/')) return new Response('a\nb\n', { status: 200 })
    throw new Error(`unexpected url ${u}`)
  }
  await withFetch(handler, async () => {
    const [resA, resB] = await Promise.all([summaryGet({ env: {} }), summaryGet({ env: {} })])
    assert.equal(resA.status, 200)
    assert.equal(resB.status, 200)
    assert.ok(resA.headers.get('cache-control').includes('stale-while-revalidate=60'))
    const [bodyA, bodyB] = await Promise.all([resA.json(), resB.json()])
    assert.equal(bodyA.totals.nodes, bodyB.totals.nodes)
    assert.equal(bodyA.totals.socksHttps, bodyB.totals.socksHttps)
  })
  assert.equal(readmeCalls, 1)
})

test('pipeline copy reflects 14 shards and merge stages', () => {
  const step1 = constants.RESIDENTIAL_SIGNALS.find((s) => s.step === '01')
  const step2 = constants.RESIDENTIAL_SIGNALS.find((s) => s.step === '02')
  assert.ok(step1.title.includes('14 分片'))
  assert.ok(step1.desc.includes('14 台 Runner'))
  assert.ok(step2.desc.includes('IPPure'))
  assert.ok(step2.desc.includes('全量测速'))
})

test('REPO_LINKS no longer exposes ProxyNodeHub and uses readable labels', () => {
  assert.equal('pnh' in constants.REPO_LINKS, false)
  assert.ok(constants.REPO_LINKS.collector.includes('/tree/main/collector'))
  assert.equal(constants.REPO_LINK_LABELS.collector, 'collector/ 采集器')
  assert.equal(constants.REPO_LINK_LABELS.freesub, 'FreeProxy-sub 主仓')
})

test('package.json declares Node engine for type-stripping tests', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'package.json'), 'utf-8'))
  assert.ok(pkg.engines && pkg.engines.node)
})

test('copyText removes fallback textarea even when execCommand throws', async () => {
  const clipboard = await import(pathToFileURL(path.resolve(__dirname, '..', 'src', 'lib', 'clipboard.ts')).href)
  let removed = 0
  const fakeTa = {
    value: '',
    style: {},
    setAttribute() {},
    select() {},
    remove() {
      removed += 1
    },
  }
  const originalDocument = globalThis.document
  globalThis.document = {
    createElement: () => fakeTa,
    body: { appendChild() {} },
    execCommand: () => {
      throw new Error('denied')
    },
  }
  try {
    const ok = await clipboard.copyText('hello')
    assert.equal(ok, false)
    assert.equal(removed, 1)
  } finally {
    if (originalDocument === undefined) delete globalThis.document
    else globalThis.document = originalDocument
  }
})

test('private repo mode (GITHUB_TOKEN) emits private, no-store on all 4 endpoints (S6-03)', async () => {
  const env = { GITHUB_TOKEN: 'ghp_private_token_123456' }
  const handler = async (url) => {
    const u = String(url)
    if (u.endsWith('/README.md')) return new Response(realReadme, { status: 200 })
    if (u.endsWith('/output/manifest.json')) return new Response(realManifest, { status: 200 })
    if (u.endsWith('/output/sources_health.json')) return new Response(realHealthRaw, { status: 200 })
    if (u.includes('/releases/tags/airport-pool')) {
      return new Response(
        JSON.stringify({
          assets: [
            { name: 'subscribes.txt', url: 'https://api.github.com/repos/krisxu23/FreeProxy-sub/releases/assets/1' },
            { name: 'valid-domains.txt', url: 'https://api.github.com/repos/krisxu23/FreeProxy-sub/releases/assets/2' },
            { name: 'domains.txt', url: 'https://api.github.com/repos/krisxu23/FreeProxy-sub/releases/assets/3' },
            { name: 'blocked-domains.txt', url: 'https://api.github.com/repos/krisxu23/FreeProxy-sub/releases/assets/4' },
          ],
        }),
        { status: 200 },
      )
    }
    if (u.includes('/releases/assets/')) return new Response('a.com\nb.com\n', { status: 200 })
    if (u.endsWith('/output/clash.yaml')) return new Response('proxies:\n  - name: N1\n', { status: 200 })
    throw new Error(`unexpected url ${u}`)
  }
  await withFetch(handler, async () => {
    const summaryRes = await summaryGet({ env })
    assert.equal(summaryRes.status, 200)
    assert.equal(summaryRes.headers.get('cache-control'), 'private, no-store')
    assert.equal(summaryRes.headers.get('access-control-allow-origin'), null)

    const poolRes = await poolGet({ request: new Request('https://example.com/api/pool?tab=valid'), env })
    assert.equal(poolRes.status, 200)
    assert.equal(poolRes.headers.get('cache-control'), 'private, no-store')
    assert.equal(poolRes.headers.get('access-control-allow-origin'), null)

    const previewRes = await previewGet({ request: new Request('https://example.com/api/preview?file=clash.yaml'), env })
    assert.equal(previewRes.status, 200)
    assert.equal(previewRes.headers.get('cache-control'), 'private, no-store')
    assert.equal(previewRes.headers.get('access-control-allow-origin'), null)

    const subRes = await subGet({
      request: new Request('https://example.com/sub/all.yaml'),
      env,
      params: { path: ['all.yaml'] },
    })
    assert.equal(subRes.status, 200)
    assert.equal(subRes.headers.get('cache-control'), 'private, no-store')
    assert.equal(subRes.headers.get('access-control-allow-origin'), null)

    for (const options of [summaryOptions, poolOptions, previewOptions, subOptions]) {
      const res = await options({ env })
      assert.equal(res.status, 204)
      assert.equal(res.headers.get('access-control-allow-origin'), null)
    }
  })
})

test('summary coalescing buckets by SUB_KEY presence and SHA-256 of GITHUB_TOKEN (S6-04)', async () => {
  let readmeCalls = 0
  const handler = async (url) => {
    const u = String(url)
    if (u.endsWith('/README.md')) {
      readmeCalls += 1
      await new Promise((resolve) => setTimeout(resolve, 25))
      return new Response(realReadme, { status: 200 })
    }
    if (u.endsWith('/output/manifest.json')) return new Response(realManifest, { status: 200 })
    if (u.endsWith('/output/sources_health.json')) return new Response(realHealthRaw, { status: 200 })
    if (u.includes('/releases/tags/airport-pool')) {
      return new Response(JSON.stringify({ assets: [] }), { status: 200 })
    }
    if (u.includes('/airport-pool/')) return new Response('a\nb\n', { status: 200 })
    throw new Error(`unexpected url ${u}`)
  }
  await withFetch(handler, async () => {
    const [r1, r2, r3] = await Promise.all([
      summaryGet({ env: { SUB_KEY: 'key-alpha', GITHUB_TOKEN: 'tok_same_1234' } }),
      summaryGet({ env: { SUB_KEY: 'key-beta', GITHUB_TOKEN: 'tok_same_1234' } }),
      summaryGet({ env: { SUB_KEY: 'key-alpha', GITHUB_TOKEN: 'tok_diff_1234' } }),
    ])
    assert.equal(r1.status, 200)
    assert.equal(r2.status, 200)
    assert.equal(r3.status, 200)
    assert.equal(r1.headers.get('cache-control'), 'private, no-store')
    assert.equal((await r1.json()).keyProtected, true)
    assert.equal((await r2.json()).keyProtected, true)
    assert.equal((await r3.json()).keyProtected, true)
  })
  assert.equal(readmeCalls, 2)
})

test('fetchAirportPoolText uses GitHub Releases API when GITHUB_TOKEN is set and falls back to raw (S6-08)', async () => {
  const calls = []
  await withFetch(
    async (url, init) => {
      calls.push({ url: String(url), accept: init?.headers?.Accept || '', auth: init?.headers?.Authorization || '' })
      if (calls.length === 1) {
        return new Response(
          JSON.stringify({
            assets: [
              { name: 'other.txt', url: 'https://api.github.com/repos/krisxu23/FreeProxy-sub/releases/assets/99' },
              { name: 'subscribes.txt', url: 'https://api.github.com/repos/krisxu23/FreeProxy-sub/releases/assets/42' },
            ],
          }),
          { status: 200 },
        )
      }
      return new Response('https://example.com/private-sub\n', { status: 200 })
    },
    async () => {
      const text = await fetchAirportPoolText('krisxu23', 'subscribes.txt', { GITHUB_TOKEN: 'ghp_test_tok' }, 0)
      assert.equal(text, 'https://example.com/private-sub\n')
    },
  )
  assert.equal(calls.length, 2)
  assert.equal(calls[0].url, 'https://api.github.com/repos/krisxu23/FreeProxy-sub/releases/tags/airport-pool')
  assert.equal(calls[0].accept, 'application/vnd.github+json')
  assert.equal(calls[0].auth, 'token ghp_test_tok')
  assert.equal(calls[1].url, 'https://api.github.com/repos/krisxu23/FreeProxy-sub/releases/assets/42')
  assert.equal(calls[1].accept, 'application/octet-stream')
  assert.equal(calls[1].auth, 'token ghp_test_tok')

  const fallbackCalls = []
  await withFetch(
    async (url) => {
      fallbackCalls.push(String(url))
      if (fallbackCalls.length === 1) return new Response('', { status: 404 })
      return new Response('raw-private-fallback', { status: 200 })
    },
    async () => {
      const text = await fetchAirportPoolText('krisxu23', 'subscribes.txt', { GITHUB_TOKEN: 'ghp_test_tok' }, 0)
      assert.equal(text, 'raw-private-fallback')
    },
  )
  assert.equal(fallbackCalls.length, 2)
  assert.ok(fallbackCalls[1].endsWith('/output/airport-pool/subscribes.txt'))
})

test('resolveSubTarget and subGet support cn.* routes (S6-11)', async () => {
  assert.deepEqual(resolveSubTarget('cn.yaml'), ['FreeProxy-sub', 'output/cn-clash.yaml'])
  assert.deepEqual(resolveSubTarget('cn.concord.yaml'), ['FreeProxy-sub', 'output/cn-concord.yaml'])
  assert.deepEqual(resolveSubTarget('cn.txt'), ['FreeProxy-sub', 'output/cn-v2ray.txt'])
  const requested = []
  await withFetch(
    async (url) => {
      requested.push(String(url))
      return new Response('cn-ok', { status: 200 })
    },
    async () => {
      for (const route of ['cn.yaml', 'cn.concord.yaml', 'cn.txt']) {
        const res = await subGet({
          request: new Request(`https://example.com/sub/${route}`),
          env: {},
          params: { path: [route] },
        })
        assert.equal(res.status, 200)
      }
    },
  )
  assert.ok(requested[0].endsWith('/output/cn-clash.yaml'))
  assert.ok(requested[1].endsWith('/output/cn-concord.yaml'))
  assert.ok(requested[2].endsWith('/output/cn-v2ray.txt'))
})

test('redactUrlSecrets masks key query param in toast descriptions (S6-14)', () => {
  assert.equal(
    constants.redactUrlSecrets('https://sub.example.com/sub/all.yaml?key=my-secret&foo=1'),
    'https://sub.example.com/sub/all.yaml?key=•••&foo=1',
  )
  assert.equal(
    constants.redactUrlSecrets('https://sub.example.com/sub/all.yaml?key=abc#frag'),
    'https://sub.example.com/sub/all.yaml?key=•••#frag',
  )
  assert.equal(
    constants.redactUrlSecrets('https://sub.example.com/sub/all.yaml'),
    'https://sub.example.com/sub/all.yaml',
  )
})

test('parseManifestPayload validates counts.total', () => {
  assert.equal(parseManifestPayload('').ok, false)
  assert.equal(parseManifestPayload('null').ok, false)
  assert.equal(parseManifestPayload('[]').ok, false)
  assert.equal(parseManifestPayload('{"counts":null}').ok, false)
  assert.equal(parseManifestPayload('{"counts":[]}').ok, false)
  assert.equal(parseManifestPayload('{"counts":{"total":"oops"}}').ok, false)
  assert.equal(parseManifestPayload('{"counts":{"total":-1}}').ok, false)
  const floored = parseManifestPayload('{"counts":{"total":12.9}}')
  assert.equal(floored.ok, true)
  assert.equal(floored.manifest.counts.total, 12)
  const real = parseManifestPayload(realManifest)
  assert.equal(real.ok, true)
  assert.equal(real.manifest.counts.total, realManifestTotal)
})

test('summary totals.nodes comes from output/manifest.json instead of README HTML comment', async () => {
  const readmeWithComment = `${realReadme}\n<!-- summary-compat: Mihomo / Clash (YAML 格式)** | \`1088\` -->\n`
  const manifest = JSON.stringify({
    schema_version: 1,
    counts: { total: 4242, residential: 1, socks_https: 2, airport: 3, cn: 4 },
  })
  await withFetch(summaryFetch({ readme: readmeWithComment, health: realHealthRaw, manifest }), async () => {
    const res = await summaryGet({ env: {} })
    assert.equal(res.status, 200)
    const body = await res.json()
    assert.equal(body.totals.nodes, 4242)
    assert.equal(body.degraded, false)
  })
})

test('summary totals residential/socksHttps/airport prefer manifest.counts and fall back to README tables', async () => {
  const manifest = JSON.stringify({ schema_version: 1, counts: { total: 100, residential: 11, socks_https: 7, airport: 5, cn: 3 } })
  await withFetch(summaryFetch({ readme: realReadme, health: realHealthRaw, manifest }), async () => {
    const body = await (await summaryGet({ env: {} })).json()
    assert.equal(body.totals.nodes, 100)
    assert.equal(body.totals.residential, 11)
    assert.equal(body.totals.socksHttps, 7)
    assert.equal(body.totals.airport, 5)
  })
  const manifestTotal = JSON.stringify({ schema_version: 1, counts: { total: 10, residential_total: 9, residential_uri: 8, socks_https: 2, airport: 1 } })
  await withFetch(summaryFetch({ readme: realReadme, health: realHealthRaw, manifest: manifestTotal }), async () => {
    const body = await (await summaryGet({ env: {} })).json()
    assert.equal(body.totals.residential, 9)
  })
  const manifestUri = JSON.stringify({ schema_version: 1, counts: { total: 10, residential_uri: 8, socks_https: 2, airport: 1 } })
  await withFetch(summaryFetch({ readme: realReadme, health: realHealthRaw, manifest: manifestUri }), async () => {
    const body = await (await summaryGet({ env: {} })).json()
    assert.equal(body.totals.residential, 8)
  })
  const readmeTable = '## 🏠 住宅 IP 家宽订阅\n| 家宽地区 | 节点数 | TXT | YAML |\n| :--- | :---: | :---: | :---: |\n| 🌍 **全部家宽合计** | **`4`** | [T](output/residential.txt) | [Y](output/residential-clash.yaml) |'
  await withFetch(summaryFetch({ readme: readmeTable, health: realHealthRaw, manifest: JSON.stringify({ schema_version: 1, counts: { total: 10 } }) }), async () => {
    const body = await (await summaryGet({ env: {} })).json()
    assert.equal(body.totals.residential, 4)
  })
})

test('summary marks degraded and zeroes nodes when manifest is missing or malformed', async () => {
  for (const manifest of [null, 'not json', '{"counts":{}}']) {
    await withFetch(summaryFetch({ readme: realReadme, health: realHealthRaw, manifest }), async () => {
      const res = await summaryGet({ env: {} })
      assert.equal(res.status, 200)
      const body = await res.json()
      assert.equal(body.totals.nodes, 0)
      assert.equal(body.degraded, true)
    })
  }
})
