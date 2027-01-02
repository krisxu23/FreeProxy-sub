using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace ProxyNodeHub;

public sealed record ConditionalFetchResult(string? Content, string? ETag, string? LastModified, bool NotModified);

/// <summary>R4-22: 携带 Retry-After 的限流异常, 供调用方做有界退避。</summary>
public sealed class GitHubRateLimitException : HttpRequestException
{
    public TimeSpan RetryAfter { get; }
    public GitHubRateLimitException(System.Net.HttpStatusCode status, TimeSpan retryAfter)
        : base($"GitHub API rate limited ({(int)status})", null, status)
    {
        RetryAfter = retryAfter;
    }
}

// ── 加速代理信息 ──
public class ProxyMirror
{
    public string Name = "";
    public string Prefix = "";       // 代理前缀 (raw.githubusercontent.com/owner/repo/... → {prefix}https://raw.githubusercontent.com/owner/repo/...)
    public string Type = "";         // "直连" / "代理" / "CDN"
    public bool IsJsDelivr;          // jsDelivr 需要路径转换
    public long LatencyMs = -1;      // -1 = 未测速, -2 = 连接超时/失败
    public bool IsDefault;           // 是否为默认(直连)
}

public class GitHubService : IDisposable
{
    private readonly HttpClient _httpApi;
    private readonly HttpClient _httpRaw;
    private readonly string? _token;
    private readonly bool restrictPublicSources;
    private int failedDownloads;
    public int FailedDownloads => Volatile.Read(ref failedDownloads);

    private const string ApiBase = "https://api.github.com";
    private const string RawBaseLen = "https://raw.githubusercontent.com/";

    /// <summary>
    /// 统一 UA。历史上有两处硬编码 "4.9"/"4.5" 各写各的，导致不一致；
    /// 收口到这里，与 csproj 的版本号一致。
    /// </summary>
    private const string UserAgent = "ProxyNodeHub/0.0.1";

    public bool HasToken => !string.IsNullOrEmpty(_token);

    // 当前选中的代理 (null = 直连)
    public ProxyMirror? CurrentProxy { get; set; }

    // 仅保留直连与官方 jsDelivr CDN，移除第三方代理镜像降低投毒风险
    public static readonly List<ProxyMirror> AllProxies = new()
    {
        new ProxyMirror { Name = "直连 (无代理)", Prefix = "", Type = "直连", IsDefault = true },
        new ProxyMirror { Name = "jsDelivr (cdn)", Prefix = "https://cdn.jsdelivr.net/", Type = "CDN", IsJsDelivr = true },
        new ProxyMirror { Name = "jsDelivr (fastly)", Prefix = "https://fastly.jsdelivr.net/", Type = "CDN", IsJsDelivr = true },
        new ProxyMirror { Name = "jsDelivr (testing)", Prefix = "https://testingcf.jsdelivr.net/", Type = "CDN", IsJsDelivr = true },
    };

    // Freeze the permitted destinations before desktop latency tests mutate their records.
    private static readonly (string Name, string Prefix, string Type, bool IsDefault, bool IsJsDelivr)[] PublicMirrorDefinitions =
        AllProxies.Select(p => (p.Name, p.Prefix, p.Type, p.IsDefault, p.IsJsDelivr)).ToArray();
    public static IReadOnlyList<ProxyMirror> PublicMirrors => PublicMirrorDefinitions.Select(p => new ProxyMirror
    { Name = p.Name, Prefix = p.Prefix, Type = p.Type, IsDefault = p.IsDefault, IsJsDelivr = p.IsJsDelivr }).ToArray();

    public async Task ConfigurePublicMirrorAsync(string name, CancellationToken ct = default)
    {
        if (name == "auto")
        {
            var results = await TestPublicMirrorsAsync(ct);
            CurrentProxy = results.FirstOrDefault(p => p.LatencyMs >= 0)
                ?? throw new HttpRequestException("直连和固定镜像均未通过测试。");
        }
        else
        {
            if (string.IsNullOrEmpty(name)) CurrentProxy = null;
            else CurrentProxy = PublicMirrors.FirstOrDefault(p => p.Name == name)
                ?? throw new ArgumentException("不支持该下载镜像。");
        }
    }

    public static async Task<List<ProxyMirror>> TestPublicMirrorsAsync(CancellationToken ct = default,
        HttpMessageHandler? handler = null)
    {
        using var http = new HttpClient(handler ?? new SocketsHttpHandler { AllowAutoRedirect = false })
        { Timeout = TimeSpan.FromSeconds(10), MaxResponseContentBufferSize = 1024 * 1024 };
        http.DefaultRequestHeaders.Add("User-Agent", UserAgent);
        using var limit = new SemaphoreSlim(4, 4);
        const string sample = "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub";
        var results = await Task.WhenAll(PublicMirrors.Select(async mirror =>
        {
            await limit.WaitAsync(ct);
            try
            {
                var timer = Stopwatch.StartNew();
                using var response = await http.GetAsync(mirror.IsDefault ? sample : BuildProxiedUrl(sample, mirror)!, ct);
                var content = response.IsSuccessStatusCode ? await response.Content.ReadAsStringAsync(ct) : "";
                mirror.LatencyMs = NodeParser.CountNodes(content) > 0 ? timer.ElapsedMilliseconds : -2;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException or IOException) { mirror.LatencyMs = -2; }
            finally { limit.Release(); }
            return mirror;
        }));
        // R4-10: 测速结果回写 AllProxies, 否则 GetUrlAsync 的按延迟回退分支 (LatencyMs > 0) 永远不触发
        foreach (var mirror in results)
        {
            var target = AllProxies.FirstOrDefault(p => p.Name == mirror.Name);
            if (target != null) target.LatencyMs = mirror.LatencyMs;
        }
        return results.OrderBy(p => p.LatencyMs < 0 ? long.MaxValue : p.LatencyMs).ThenBy(p => !p.IsDefault).ToList();
    }

    public GitHubService(string? token = null, bool restrictPublicSources = false,
        HttpMessageHandler? apiHandler = null, HttpMessageHandler? rawHandler = null)
    {
        _token = token;
        this.restrictPublicSources = restrictPublicSources;
        _httpApi = CreateClient(apiHandler, false, 15, 16L * 1024 * 1024);
        _httpRaw = CreateClient(rawHandler, !restrictPublicSources, 12, 26L * 1024 * 1024);
        foreach (var h in new[] { _httpApi, _httpRaw })
        {
            h.DefaultRequestHeaders.Add("User-Agent", UserAgent);
            h.DefaultRequestHeaders.Add("Accept", "application/vnd.github.v3+json");
        }
        if (!string.IsNullOrEmpty(token))
            _httpApi.DefaultRequestHeaders.Add("Authorization", $"Bearer {token}");
    }

    private static HttpClient CreateClient(HttpMessageHandler? handler, bool redirects, int timeout, long maxBufferBytes) =>
        new(handler ?? new SocketsHttpHandler
        {
            AllowAutoRedirect = redirects,
            PooledConnectionLifetime = TimeSpan.FromMinutes(5)
        }) { Timeout = TimeSpan.FromSeconds(timeout), MaxResponseContentBufferSize = maxBufferBytes };

    public void Dispose() { _httpApi.Dispose(); _httpRaw.Dispose(); }

    // R4-22: 从响应头读取 Retry-After / X-RateLimit-Reset
    private static TimeSpan RetryAfterFromHeaders(HttpResponseMessage resp)
    {
        if (resp.Headers.RetryAfter is { } ra)
        {
            if (ra.Delta is { } delta) return delta;
            if (ra.Date is { } date)
            {
                var d = date - DateTimeOffset.UtcNow;
                return d > TimeSpan.Zero ? d : TimeSpan.Zero;
            }
        }
        if (resp.Headers.TryGetValues("X-RateLimit-Reset", out var values))
        {
            var raw = values.FirstOrDefault();
            // R5: 校验 Unix 时间戳范围, 畸形 X-RateLimit-Reset 不应抛 ArgumentOutOfRangeException 中断搜索
            if (long.TryParse(raw, out var reset) && reset >= 0 && reset <= 253402300799L)
            {
                var d = DateTimeOffset.FromUnixTimeSeconds(reset) - DateTimeOffset.UtcNow;
                return d > TimeSpan.Zero ? d : TimeSpan.Zero;
            }
        }
        return TimeSpan.FromSeconds(30);
    }

    // ── REST: 搜索 ──
    public async Task<List<GitHubRepo>> SearchReposAsync(string query, int perPage, CancellationToken ct = default, int page = 1)
    {
        ct.ThrowIfCancellationRequested();
            var url = $"{ApiBase}/search/repositories?q={Uri.EscapeDataString(query)}&sort=updated&order=desc&per_page={perPage}&page={page}";
            using var resp = await _httpApi.GetAsync(url, ct);
            if (resp.StatusCode is System.Net.HttpStatusCode.Forbidden or System.Net.HttpStatusCode.TooManyRequests)
            {
                throw new GitHubRateLimitException(resp.StatusCode, RetryAfterFromHeaders(resp));
            }
            resp.EnsureSuccessStatusCode();
            var json = await resp.Content.ReadAsStringAsync(ct);
            using var doc = JsonDocument.Parse(json);
            if (!doc.RootElement.TryGetProperty("items", out var items) || items.ValueKind != JsonValueKind.Array)
                return new();
            return items.EnumerateArray()
                .Select(i => JsonSerializer.Deserialize(i.GetRawText(), CoreJsonContext.Default.GitHubRepo)
                    ?? throw new JsonException("Missing repository object."))
                .ToList();
    }

    // ── REST: 最近提交 ──
    private static string SafeFullName(string fullName)
    {
        // R4-13: fullName 必须形如 owner/repo, 防止把 ../ 或 query 注入带 PAT 的 API URL
        if (string.IsNullOrWhiteSpace(fullName)) return "";
        var parts = fullName.Split('/');
        if (parts.Length != 2) return "";
        foreach (var part in parts)
        {
            if (part.Length == 0 || part is "." or "..") return "";
            if (part.Any(c => !(char.IsLetterOrDigit(c) || c is '_' or '.' or '-'))) return "";
        }
        return Uri.EscapeDataString(parts[0]) + "/" + Uri.EscapeDataString(parts[1]);
    }

    public async Task<List<GitHubCommit>> GetRecentCommitsAsync(string fullName, int days = 7, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
            var safeFullName = SafeFullName(fullName);
            if (safeFullName.Length == 0) return new();
            var since = DateTime.UtcNow.AddDays(-days).ToString("yyyy-MM-ddTHH:mm:ssZ");
            using var resp = await _httpApi.GetAsync($"{ApiBase}/repos/{safeFullName}/commits?since={since}&per_page=100", ct);
            if (resp.StatusCode is System.Net.HttpStatusCode.Forbidden or System.Net.HttpStatusCode.TooManyRequests)
                throw new GitHubRateLimitException(resp.StatusCode, RetryAfterFromHeaders(resp));
            resp.EnsureSuccessStatusCode();
            var json = await resp.Content.ReadAsStringAsync(ct);
            return JsonSerializer.Deserialize(json, CoreJsonContext.Default.ListGitHubCommit) ?? throw new JsonException("Missing commit array.");
    }

    // ── REST: 获取仓库文件树 ──
    public async Task<List<string>> GetFileTreeAsync(string fullName, CancellationToken ct = default, string branch = "main")
    {
        ct.ThrowIfCancellationRequested();
            var safeFullName = SafeFullName(fullName);
            if (safeFullName.Length == 0) return new();
            using var resp = await _httpApi.GetAsync($"{ApiBase}/repos/{safeFullName}/git/trees/{Uri.EscapeDataString(branch)}?recursive=1", ct);
            if (resp.StatusCode is System.Net.HttpStatusCode.Forbidden or System.Net.HttpStatusCode.TooManyRequests)
                throw new GitHubRateLimitException(resp.StatusCode, RetryAfterFromHeaders(resp));
            if (resp.StatusCode == System.Net.HttpStatusCode.NotFound) return new();
            resp.EnsureSuccessStatusCode();
            var json = await resp.Content.ReadAsStringAsync(ct);
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.TryGetProperty("truncated", out var truncEl) && truncEl.ValueKind == JsonValueKind.True)
                Trace.TraceWarning("GitHub file tree truncated for {0}@{1}", fullName, branch);
            if (!doc.RootElement.TryGetProperty("tree", out var tree) || tree.ValueKind != JsonValueKind.Array)
                return new();
            var files = new List<string>();
            foreach (var item in tree.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.Object) continue;
                if (item.TryGetProperty("type", out var tEl) && tEl.ValueKind == JsonValueKind.String && tEl.GetString() == "blob" &&
                    item.TryGetProperty("path", out var pEl) && pEl.ValueKind == JsonValueKind.String)
                {
                    var path = pEl.GetString();
                    if (!string.IsNullOrEmpty(path) && path.Length < 512)
                        files.Add(path);
                }
            }
            return files;
    }

    // ── REST: 获取 README.md 内容 ──
    public async Task<string?> GetReadmeAsync(string fullName, string branch = "main", CancellationToken ct = default)
    {
        return await GetRawFileAsync(fullName, "README.md", branch, ct);
    }

    // ── 代理测速 ──
    public static async Task<ProxyMirror> TestProxyLatencyAsync(ProxyMirror proxy, CancellationToken ct = default)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            using var http = new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false })
            { Timeout = TimeSpan.FromSeconds(10), MaxResponseContentBufferSize = 1024 * 1024 };
            http.DefaultRequestHeaders.Add("User-Agent", UserAgent);

            string testUrl;
            if (proxy.IsDefault)
                testUrl = "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub";
            else if (proxy.IsJsDelivr)
                testUrl = proxy.Prefix + "gh/Pawdroid/Free-servers@main/sub";
            else
                testUrl = proxy.Prefix + "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub";

            using var resp = await http.GetAsync(testUrl, ct);
            if (resp.IsSuccessStatusCode)
            {
                await resp.Content.ReadAsStringAsync(ct);
                proxy.LatencyMs = sw.ElapsedMilliseconds;
            }
            else
            {
                proxy.LatencyMs = -2;  // HTTP 错误
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            proxy.LatencyMs = -1;  // 取消
        }
        catch
        {
            proxy.LatencyMs = -2;  // 超时/连接失败
        }
        sw.Stop();
        return proxy;
    }

    // ── 批量测速所有代理 ──
    public static async Task<List<ProxyMirror>> TestAllProxiesAsync(CancellationToken ct = default)
    {
        var tasks = AllProxies.Select(p => TestProxyLatencyAsync(p, ct));
        await Task.WhenAll(tasks);
        // 按延迟排序: 可用的在前 (延迟升序), 超时的在后
        return AllProxies
            .OrderBy(p => p.LatencyMs < 0 ? int.MaxValue : p.LatencyMs)
            .ThenBy(p => p.IsDefault ? 0 : 1)
            .ToList();
    }

    // ── 下载 raw 文件 (使用当前选中的代理) ──
    public async Task<string?> GetUrlAsync(string url, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        // Desktop keeps its mirror selection; an unattended Web host only fetches
        // supported public sources and cannot follow redirects into the LAN.
        if (restrictPublicSources)
        {
            if (!IsAllowedSubscription(url))
                throw new InvalidDataException("Subscription URL is outside supported public sources.");
            if (CurrentProxy is { IsDefault: false })
            {
                // Resolve by fixed name, never trust a caller-supplied prefix or follow mirror redirects.
                var mirror = PublicMirrors.FirstOrDefault(p => p.Name == CurrentProxy.Name)
                    ?? throw new InvalidDataException("Unsupported public download mirror.");
                var proxied = BuildProxiedUrl(url, mirror);
                if (proxied is not null)
                {
                    var content = await TryGetAsync(proxied, ct);
                    if (content is not null) return content;
                }
            }
            return await TryGetAsync(url, ct);
        }
        // 1. 如果选了代理, 优先用代理
        if (CurrentProxy != null && !CurrentProxy.IsDefault)
        {
            var proxiedUrl = BuildProxiedUrl(url, CurrentProxy);
            if (proxiedUrl != null)
            {
                var content = await TryGetAsync(proxiedUrl, ct);
                if (content != null) return content;
            }
        }

        // 2. 直连
        var direct = await TryGetAsync(url, ct);
        if (direct != null) return direct;

        // 3. 直连失败 → 自动尝试所有代理 (按延迟排序)
        if (url.StartsWith(RawBaseLen, StringComparison.OrdinalIgnoreCase))
        {
            var sortedProxies = AllProxies
                .Where(p => !p.IsDefault && p.LatencyMs > 0)
                .OrderBy(p => p.LatencyMs);

            foreach (var proxy in sortedProxies)
            {
                var proxiedUrl = BuildProxiedUrl(url, proxy);
                if (proxiedUrl == null) continue;
                var content = await TryGetAsync(proxiedUrl, ct);
                if (content != null) return content;
            }
        }

        return null;
    }

    private static string? BuildProxiedUrl(string rawUrl, ProxyMirror proxy)
    {
        if (!rawUrl.StartsWith(RawBaseLen, StringComparison.OrdinalIgnoreCase))
            return null;

        if (proxy.IsJsDelivr)
        {
            // raw.githubusercontent.com/{owner}/{repo}/{branch}/{path} → {prefix}gh/{owner}/{repo}@{branch}/{path}
            var rest = rawUrl[RawBaseLen.Length..];
            var parts = rest.Split(new[] { '/' }, 4);
            if (parts.Length == 4 && !parts[2].Contains("%2F", StringComparison.OrdinalIgnoreCase))
                return $"{proxy.Prefix}gh/{parts[0]}/{parts[1]}@{parts[2]}/{parts[3]}";
            return null;
        }

        // 代理型: {prefix}{原始URL}
        return proxy.Prefix + rawUrl;
    }

    /// <summary>支持 ETag / If-Modified-Since 条件 GET 的公共订阅拉取（304 零正文零重复解析）。</summary>
    public async Task<ConditionalFetchResult> GetUrlConditionalAsync(
        string url, string? etag, string? lastModified, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        if (restrictPublicSources && !IsAllowedSubscription(url))
            throw new InvalidDataException("Subscription URL is outside supported public sources.");
        var fetchUrl = url;
        if (CurrentProxy is { IsDefault: false })
        {
            var mirror = restrictPublicSources
                ? PublicMirrors.FirstOrDefault(p => p.Name == CurrentProxy.Name)
                    ?? throw new InvalidDataException("Unsupported public download mirror.")
                : CurrentProxy;
            var proxied = BuildProxiedUrl(url, mirror);
            if (proxied is not null) fetchUrl = proxied;
        }

        async Task<ConditionalFetchResult?> TryFetchConditionalAsync(string target)
        {
            try
            {
                using var req = new HttpRequestMessage(HttpMethod.Get, target);
                var isOrigin = string.Equals(target, url, StringComparison.Ordinal);
                if (isOrigin && !string.IsNullOrWhiteSpace(etag))
                    req.Headers.TryAddWithoutValidation("If-None-Match", etag);
                if (isOrigin && !string.IsNullOrWhiteSpace(lastModified))
                    req.Headers.TryAddWithoutValidation("If-Modified-Since", lastModified);
                using var resp = await _httpRaw.SendAsync(req, ct);
                if (resp.StatusCode == System.Net.HttpStatusCode.NotModified)
                    return new(null, etag, lastModified, true);
                if (resp.StatusCode == System.Net.HttpStatusCode.NotFound)
                    return new(null, null, null, false);
                resp.EnsureSuccessStatusCode();
                var content = await resp.Content.ReadAsStringAsync(ct);
                var newEtag = isOrigin ? resp.Headers.ETag?.ToString() : null;
                var newMod = isOrigin ? resp.Content.Headers.LastModified?.ToString("R") : null;
                return new(content, newEtag, newMod, false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException or InvalidOperationException or UriFormatException or IOException)
            {
                Interlocked.Increment(ref failedDownloads);
                Trace.TraceWarning("Conditional subscription download failed: {0}", ex.GetType().Name);
                return null;
            }
        }

        if (!string.Equals(fetchUrl, url, StringComparison.Ordinal))
        {
            var mirrorResult = await TryFetchConditionalAsync(fetchUrl);
            if (mirrorResult is not null && (mirrorResult.NotModified || mirrorResult.Content is not null))
                return mirrorResult;
        }
        return await TryFetchConditionalAsync(url) ?? new(null, null, null, false);
    }

    private async Task<string?> TryGetAsync(string url, CancellationToken ct)
    {
        try
        {
            using var resp = await _httpRaw.GetAsync(url, ct);
            if (resp.StatusCode == System.Net.HttpStatusCode.NotFound) return null;
            resp.EnsureSuccessStatusCode();
            return await resp.Content.ReadAsStringAsync(ct);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;  // 真正的用户取消
        }
        catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException or InvalidOperationException or UriFormatException or IOException)
        {
            Interlocked.Increment(ref failedDownloads);
            Trace.TraceWarning("Subscription download failed: {0}", ex.GetType().Name);
            return null;
        }
    }

    private static readonly Regex RawGithubPathRegex = new(
        @"^/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/[^/]+/.+$",
        RegexOptions.Compiled, TimeSpan.FromSeconds(1));
    private static readonly Regex UdptoosPathRegex = new(
        @"^/subscriptions/[A-Za-z0-9_./-]+$",
        RegexOptions.Compiled, TimeSpan.FromSeconds(1));
    private static readonly Regex GistPathRegex = new(
        @"^/[A-Za-z0-9_.-]+/[A-Za-z0-9_-]+/raw(?:/.*)?$",
        RegexOptions.Compiled, TimeSpan.FromSeconds(1));
    private static readonly Regex JsDelivrPathRegex = new(
        @"^/gh/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[A-Za-z0-9_.-]+/[^/].*$",
        RegexOptions.Compiled, TimeSpan.FromSeconds(1));
    private static readonly Regex GitLabPathRegex = new(
        @"^/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/-/raw/[A-Za-z0-9_.-]+/[^/].*$",
        RegexOptions.Compiled, TimeSpan.FromSeconds(1));
    private static readonly Regex CodebergPathRegex = new(
        @"^/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/raw/branch/[A-Za-z0-9_.-]+/[^/].*$",
        RegexOptions.Compiled, TimeSpan.FromSeconds(1));

    private static bool HasSafeDecodedPath(string absolutePath)
    {
        if (string.IsNullOrEmpty(absolutePath) || absolutePath.Contains('\\')) return false;
        var current = absolutePath;
        for (var pass = 0; pass < 2; pass++)
        {
            string decoded;
            try { decoded = Uri.UnescapeDataString(current); }
            catch (UriFormatException) { return false; }
            if (decoded.Contains('\\')) return false;
            var segments = decoded.Split('/');
            for (var i = 1; i < segments.Length; i++)
            {
                if (segments[i] is "." or "..") return false;
            }
            if (string.Equals(decoded, current, StringComparison.Ordinal)) break;
            current = decoded;
        }
        return true;
    }

    public static bool IsAllowedSubscription(string value) =>
        Uri.TryCreate(value, UriKind.Absolute, out var uri) && uri.Scheme == "https" &&
        uri.IsDefaultPort && uri.UserInfo.Length == 0 && uri.Query.Length == 0 &&
        HasSafeDecodedPath(uri.AbsolutePath) &&
        ((uri.Host == "raw.githubusercontent.com" && RawGithubPathRegex.IsMatch(uri.AbsolutePath)) ||
         (uri.Host == "nodes.udptoos.com" && UdptoosPathRegex.IsMatch(uri.AbsolutePath)) ||
         (uri.Host == "gist.githubusercontent.com" && GistPathRegex.IsMatch(uri.AbsolutePath)) ||
         (uri.Host is "cdn.jsdelivr.net" or "fastly.jsdelivr.net" or "testingcf.jsdelivr.net" && JsDelivrPathRegex.IsMatch(uri.AbsolutePath)) ||
         (uri.Host == "gitlab.com" && GitLabPathRegex.IsMatch(uri.AbsolutePath)) ||
         (uri.Host == "codeberg.org" && CodebergPathRegex.IsMatch(uri.AbsolutePath)));

    public static string RawUrl(string fullName, string path, string branch)
    {
        // R4-13: fullName 未通过形状校验时返回空串, 由调用方按无结果处理
        var safeFullName = SafeFullName(fullName);
        if (safeFullName.Length == 0 || string.IsNullOrEmpty(path) || path.Contains('\\')) return "";
        var segments = path.Split('/');
        foreach (var seg in segments)
        {
            if (seg.Length == 0 || seg is "." or "..") return "";
        }
        return $"https://raw.githubusercontent.com/{safeFullName}/{Uri.EscapeDataString(branch)}/{string.Join('/', segments.Select(Uri.EscapeDataString))}";
    }

    public Task<string?> GetRawFileAsync(string fullName, string path, string branch = "main", CancellationToken ct = default)
    {
        var url = RawUrl(fullName, path, branch);
        return url.Length == 0 ? Task.FromResult<string?>(null) : GetUrlAsync(url, ct);
    }
}
