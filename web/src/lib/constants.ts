import type { LinkMode, RegionRow, SubFormat } from '../types'

export const REPO_OWNER = 'krisxu23'

export const REPO_LINKS = {
  freesub: `https://github.com/${REPO_OWNER}/FreeProxy-sub`,
  aggregator: `https://github.com/${REPO_OWNER}/FreeProxy-sub/tree/main/airport`,
  pnh: `https://github.com/${REPO_OWNER}/ProxyNodeHub`,
}

export function buildSubUrl(
  category: 'all' | 'residential' | 'airport' | 'country',
  row: RegionRow | null,
  format: SubFormat,
  mode: LinkMode,
): string {
  let outputFile = ''
  let gatewayPath = ''

  if (category === 'all') {
    outputFile = format === 'yaml' ? 'clash.yaml' : 'v2ray.txt'
    gatewayPath = format === 'yaml' ? '/sub/all.yaml' : '/sub/all.txt'
  } else if (row) {
    outputFile = format === 'yaml' ? row.yamlPath : row.txtPath
    if (row.code === 'ALL') {
      gatewayPath =
        category === 'residential'
          ? format === 'yaml'
            ? '/sub/res.yaml'
            : '/sub/res.txt'
          : format === 'yaml'
            ? '/sub/airport.yaml'
            : '/sub/airport.txt'
    } else if (category === 'residential') {
      gatewayPath = `/sub/res/${row.code}.${format}`
    } else if (category === 'airport') {
      gatewayPath = `/sub/airport/${row.code}.${format}`
    } else {
      gatewayPath = `/sub/country/${row.code}.${format}`
    }
  }

  if (mode === 'gateway') {
    return `${window.location.origin}${gatewayPath}`
  }
  if (mode === 'cdn') {
    return `https://cdn.jsdelivr.net/gh/${REPO_OWNER}/FreeProxy-sub@main/output/${outputFile}`
  }
  return `https://raw.githubusercontent.com/${REPO_OWNER}/FreeProxy-sub/main/output/${outputFile}`
}

export function formatRelativeTime(iso: string): string {
  const ts = Date.parse(iso)
  if (Number.isNaN(ts)) return iso
  const diffMin = Math.floor((Date.now() - ts) / 60000)
  if (diffMin < 1) return '刚刚'
  if (diffMin < 60) return `${diffMin} 分钟前`
  const diffHr = Math.floor(diffMin / 60)
  if (diffHr < 24) return `${diffHr} 小时前`
  return `${Math.floor(diffHr / 24)} 天前`
}

export const RESIDENTIAL_SIGNALS = [
  { step: '01', title: 'ip-api 在线标志', desc: '优先核验 hosting / proxy / mobile 字段，硬排除云主机与代理池。' },
  { step: '02', title: 'CDN 任播网段', desc: '比对 Cloudflare、Google、Fastly、Akamai 等 Anycast 段，命中即排除。' },
  { step: '03', title: 'GeoLite2 ASN 名单', desc: '结合主流民用宽带 ASN 白名单与数据中心黑名单双重裁决。' },
  { step: '04', title: 'ISP / rDNS 特征', desc: '复核运营商名称与 PTR 反向解析，过滤商宽静态段并防止法定名误杀。' },
  { step: '05', title: 'ipapi.is 交叉核验', desc: '独立数据源二次排查云边网络伪装（如收购旧 DSL 段的机房）。' },
  { step: '06', title: 'Scamalytics 风控分', desc: '欺诈分 ≥75 降级为普通节点，≥90 直接剔除，不入任何订阅区。' },
]

export const CLIENT_GUIDES = [
  {
    name: 'Clash Verge Rev / FlClash',
    format: 'Mihomo / Clash (YAML)',
    steps: [
      '打开「订阅」→「新建」，粘贴下方 /sub/all.yaml 或分地区 YAML 链接。',
      '推荐开启每 2–6 小时自动更新；如需使用机场专线或家宽，单独导入对应 YAML 即可。',
    ],
  },
  {
    name: 'v2rayN / Shadowrocket',
    format: 'Base64 通用格式 (TXT)',
    steps: [
      '复制 /sub/all.txt（或 /sub/res/TW.txt 等单地区 Base64 链接）。',
      '在客户端「订阅分组」新建订阅并粘贴链接，手动执行一次「更新订阅」。',
    ],
  },
]
