import {
  corsPreflightResponse,
  extractNodeNamesFromYaml,
  fetchUpstreamText,
  getOwner,
  isValidPreviewPath,
  jsonResponse,
  rawGitHubUrl,
} from '../_shared.js'

const PREVIEW_MAX_BYTES = 65536

export async function onRequestOptions({ env } = {}) {
  return corsPreflightResponse(Boolean((env?.GITHUB_TOKEN || '').trim()))
}

export async function onRequestGet({ request, env }) {
  const isPrivateRepo = Boolean((env?.GITHUB_TOKEN || '').trim())
  const allowCors = !isPrivateRepo
  const url = new URL(request.url)
  const rel = (url.searchParams.get('file') || '').replace(/^\/+/, '')
  if (!isValidPreviewPath(rel)) {
    return jsonResponse({ error: 'Invalid preview path' }, 400, isPrivateRepo ? 0 : 10, isPrivateRepo, {}, allowCors)
  }
  const owner = getOwner(env)
  try {
    const text = await fetchUpstreamText(rawGitHubUrl(owner, 'FreeProxy-sub', `output/${rel}`), env, 120, {
      maxBytes: PREVIEW_MAX_BYTES,
    })
    const nodes = extractNodeNamesFromYaml(text, 8)
    return jsonResponse({ file: rel, nodes }, 200, isPrivateRepo ? 0 : 120, isPrivateRepo, {}, allowCors)
  } catch (err) {
    // R4-24: 不把上游异常文本原样返回给客户端; W4: 保留上游 404 语义
    const st = err?.status === 404 ? 404 : 502
    return jsonResponse(
      { error: st === 404 ? 'Not Found' : 'Upstream fetch failed' },
      st,
      10,
      true,
      {},
      allowCors,
    )
  }
}
