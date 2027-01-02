import type { LinkMode, RegionRow, SubCategory, SubFormat } from '../types'

export const REPO_OWNER = ((import.meta as { env?: Record<string, string | undefined> }).env?.VITE_GH_OWNER) || 'krisxu23'

const SUB_KEY_STORAGE = 'subhub-sub-key'

export function getStoredSubKey(): string {
  try {
    return sessionStorage.getItem(SUB_KEY_STORAGE) || ''
  } catch {
    return ''
  }
}

export function setStoredSubKey(value: string): void {
  try {
    const v = value.trim()
    if (v) sessionStorage.setItem(SUB_KEY_STORAGE, v)
    else sessionStorage.removeItem(SUB_KEY_STORAGE)
  } catch {
    // ignore storage errors
  }
}

export const REPO_LINKS = {
  freesub: `https://github.com/${REPO_OWNER}/FreeProxy-sub`,
  aggregator: `https://github.com/${REPO_OWNER}/FreeProxy-sub/tree/main/airport`,
  collector: `https://github.com/${REPO_OWNER}/FreeProxy-sub/tree/main/collector`,
}

export const REPO_LINK_LABELS: Record<keyof typeof REPO_LINKS, string> = {
  freesub: 'FreeProxy-sub 主仓',
  aggregator: 'airport/ 机场池',
  collector: 'collector/ 采集器',
}

export function buildSubUrl(
  category: SubCategory,
  row: RegionRow | null,
  format: SubFormat,
  mode: LinkMode,
  subKey?: string,
): string {
  let outputFile = ''
  let gatewayPath = ''

  if (category === 'all') {
    outputFile = format === 'yaml' ? 'clash.yaml' : 'v2ray.txt'
    gatewayPath = format === 'yaml' ? '/sub/all.yaml' : '/sub/all.txt'
  } else if (row) {
    outputFile = format === 'yaml' ? row.yamlPath : row.txtPath
    if (row.code === 'ALL') {
      if (category === 'residential') {
        gatewayPath = format === 'yaml' ? '/sub/res.yaml' : '/sub/res.txt'
      } else if (category === 'socks-https') {
        gatewayPath = format === 'yaml' ? '/sub/socks-https.yaml' : '/sub/socks-https.txt'
      } else if (category === 'airport') {
        gatewayPath = format === 'yaml' ? '/sub/airport.yaml' : '/sub/airport.txt'
      } else {
        gatewayPath = `/sub/country/${row.code}.${format}`
      }
    } else if (category === 'residential') {
      gatewayPath = `/sub/res/${row.code}.${format}`
    } else if (category === 'socks-https') {
      gatewayPath = format === 'yaml' ? '/sub/socks-https.yaml' : '/sub/socks-https.txt'
    } else if (category === 'airport') {
      gatewayPath = `/sub/airport/${row.code}.${format}`
    } else {
      gatewayPath = `/sub/country/${row.code}.${format}`
    }
  }

  if (!outputFile || !gatewayPath) return ''

  if (mode === 'gateway') {
    const k = (subKey !== undefined ? subKey : getStoredSubKey()).trim()
    const qs = k ? `?key=${encodeURIComponent(k)}` : ''
    return `${window.location.origin}${gatewayPath}${qs}`
  }
  if (mode === 'cdn') {
    return `https://cdn.jsdelivr.net/gh/${REPO_OWNER}/FreeProxy-sub@main/output/${outputFile}`
  }
  return `https://raw.githubusercontent.com/${REPO_OWNER}/FreeProxy-sub/main/output/${outputFile}`
}

export function redactUrlSecrets(url: string): string {
  return url.replace(/([?&]key=)[^&#]*/gi, '$1•••')
}

export function formatRelativeTime(iso: string | null | undefined): string {
  if (!iso) return '未知'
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
  { step: '01', title: '14 分片并发全流程', desc: '14 台 Runner 并行完成 Concord (Rust) 256 批测活（7 目标探测池，累计 2 次不同目标 HTTPS 成功才判存活，失败原因按本轮聚合分类）、全量无盲区 IPPure 复核与独占网卡 30 MB 实测速；整轮耗时随候选规模与总预算动态变化。' },
  { step: '02', title: '轻量汇总与家宽多源重试', desc: '无 Top N 截断，普通 3.5s / 家宽 6.0s 多源重试；探测前经批内入池闸门（同端点上限 3、低产出协议配额 2000，仅约束新增/普通层，高优先层豁免）；merge 阶段执行回填、链式复测、IPPure 复核、全量测速、AI 解锁与导出。' },
  { step: '03', title: 'IPPure 主权威复核', desc: '经代理调用 my.ippure.com/v1/info（最多 3 次重试），以 countryCode / isResidential / isBroadcast / fraudScore 为准。' },
  { step: '04', title: '分池严筛门槛', desc: '普通/机场 ≥20 Mbps、≤800ms、fraud<70 且禁 ⚠TLS；稀缺家宽 ≥0.5 Mbps、≤2000ms、fraud<90（防 MITM 的 ⚠TLS 后排）；HTTPS/SOCKS5 专区 7 个专项源、候选池 40000 条、专区测速 6000 节点 / 360s 预算，额外保留防 MITM 的 ⚠TLS（≥5 Mbps，同样后排）。' },
  { step: '05', title: '离线与风险兜底', desc: '仅在 IPPure 连续 3 次失败时，回退本地 MaxMind GeoLite2（Country/ASN.mmdb）与 Scamalytics 风险分。' },
  { step: '06', title: '原生优先与 AI 解锁', desc: '家宽测速后按 exit_ip 择优去重并分批全量探测 GPT⁺ / Gemini / Claude，排序以可信 TLS、低风控与原生 IP 优先，并将 jitter 抖动纳入评分（超出免罚阈值按 ms 线性扣分并封顶，无抖动数据按中性处理）。' },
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
