using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace ProxyNodeHub;

public static partial class SubscriptionFinder
{
    // 常见订阅文件路径 (Layer 4: 快速探测)
    private static readonly string[] CommonPaths =
    {
        "sub", "sub.txt", "base64.txt", "v2ray.txt", "nodes.txt", "all.txt", "mixed.txt",
        "nodes_base64.txt", "clash.yaml", "clash.yml", "singbox.json", "sing-box.json",
        "output/v2ray-base64.txt", "output/clash.yaml", "output/singbox.json", "result/sub"
    };

    /// <summary>
    /// 六层探测机制:
    /// Layer 1: 特征库已知映射 (持久化学习)
    /// Layer 2: 硬编码已知仓库
    /// Layer 3: 仓库分类 + 文件树探测
    /// Layer 4: 常见路径快速探测 (并发执行)
    /// Layer 5: README 订阅链接解析
    /// Layer 6: 兜底候选
    /// </summary>
    private const int ContentCacheMaxEntries = 4000;
    private const long ContentCacheMaxBytes = 512L * 1024 * 1024;

    private sealed class ContentCacheQuota
    {
        public int Entries;
        public long Bytes;
    }

    private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<
        System.Collections.Concurrent.ConcurrentDictionary<string, string>, ContentCacheQuota> CacheQuotas = new();

    private static ContentCacheQuota GetQuota(System.Collections.Concurrent.ConcurrentDictionary<string, string> cache) =>
        CacheQuotas.GetValue(cache, static _ => new ContentCacheQuota());

    private static readonly Regex ReadmeSubUrlRegex = new(
        @"https://(?:raw\.githubusercontent\.com|gist\.githubusercontent\.com|(?:cdn|fastly|testingcf)\.jsdelivr\.net|gitlab\.com|codeberg\.org)/[^\s\)\]""'<>,;]+",
        RegexOptions.IgnoreCase | RegexOptions.Compiled,
        TimeSpan.FromSeconds(2));

    public static bool TryTakeCachedContent(
        System.Collections.Concurrent.ConcurrentDictionary<string, string> cache, string url, out string content)
    {
        if (cache.TryRemove(url, out var removed))
        {
            content = removed;
            var quota = GetQuota(cache);
            Interlocked.Decrement(ref quota.Entries);
            Interlocked.Add(ref quota.Bytes, -(long)removed.Length * 2);
            return true;
        }
        content = "";
        return false;
    }

    public static async Task<List<SubscriptionLink>> FindLinksAsync(
        GitHubService github, string fullName, CancellationToken ct = default,
        Action<string>? log = null, string branch = "main", FeatureLibrary? library = null,
        System.Collections.Concurrent.ConcurrentDictionary<string, string>? contentCache = null)
    {
        library ??= FeatureLibrary.Default;
        void Log(string msg) => log?.Invoke(msg);
        static void CacheContent(System.Collections.Concurrent.ConcurrentDictionary<string, string>? cache, string url, string content)
        {
            if (cache is null || content.Length > 8 * 1024 * 1024) return;
            var quota = GetQuota(cache);
            var bytes = (long)content.Length * 2;
            if (Interlocked.Increment(ref quota.Entries) > ContentCacheMaxEntries)
            {
                Interlocked.Decrement(ref quota.Entries);
                return;
            }
            if (Interlocked.Add(ref quota.Bytes, bytes) > ContentCacheMaxBytes)
            {
                Interlocked.Add(ref quota.Bytes, -bytes);
                Interlocked.Decrement(ref quota.Entries);
                return;
            }
            if (!cache.TryAdd(url, content))
            {
                Interlocked.Add(ref quota.Bytes, -bytes);
                Interlocked.Decrement(ref quota.Entries);
            }
        }

        var links = new List<SubscriptionLink>();
        var feature = new RepoFeature { FullName = fullName, LastAnalyzed = System.DateTime.Now, AnalysisCount = 1 };

        // 加载已有特征
        var existing = library.Get(fullName);
        if (existing != null)
        {
            feature.AnalysisCount = existing.AnalysisCount + 1;
            feature.Category = existing.Category;
            feature.IsReliable = existing.IsReliable;
            feature.KnownSubPaths = existing.KnownSubPaths.ToList();
        }

        // ═══ Layer 1: 特征库已知映射 (最快, 直接使用已知路径; 强制去重防历史重复累加) ═══
        var uniqueKnownPaths = feature.KnownSubPaths.Distinct(StringComparer.Ordinal).ToList();
        feature.KnownSubPaths = uniqueKnownPaths;
        if (uniqueKnownPaths.Count > 0)
        {
            Log($"│  [L1] 特征库命中 {uniqueKnownPaths.Count} 个已知路径");
            foreach (var path in uniqueKnownPaths)
            {
                var url = BuildUrl(fullName, path, branch);
                var content = await github.GetUrlAsync(url, ct);
                if (string.IsNullOrEmpty(content) || content.Length < 16) continue;
                var count = NodeParser.CountNodes(content);
                if (count > 0)
                {
                    CacheContent(contentCache, url, content);
                    links.Add(new SubscriptionLink
                    {
                        Name = path, Url = url,
                        Type = DetectType(path), NodeCount = count,
                        IsValid = true, IsAnalyzed = true
                    });
                }
            }
            if (links.Any(l => l.NodeCount > 0))
            {
                feature.TotalNodes = links.Max(l => l.NodeCount);
                feature.IsReliable = true;
                library.Save(feature);
                // 每 4 轮允许继续探测以发现仓库新增订阅文件，其余轮次直接快速返回
                if (feature.AnalysisCount % 4 != 0)
                    return links;
            }
        }

        // ═══ Layer 2: 硬编码已知仓库 (从 JSON 配置动态加载) ═══
        var known = KnownRepoLoader.GetKnownLinks(fullName, branch);
        if (known.Count > 0)
        {
            Log($"│  [L2] 硬编码映射命中 {known.Count} 个链接");
            foreach (var link in known)
            {
                var content = await github.GetUrlAsync(link.Url, ct);
                if (content != null)
                {
                    link.NodeCount = NodeParser.CountNodes(content);
                    link.IsValid = link.NodeCount > 0;
                    link.IsAnalyzed = true;
                    if (link.NodeCount > 0) CacheContent(contentCache, link.Url, content);
                }
                else
                {
                    link.NodeCount = -1;
                    link.IsValid = true;
                    link.IsAnalyzed = false;
                }
                links.Add(link);
            }
            if (links.Any(l => l.NodeCount > 0))
            {
                feature.KnownSubPaths = links.Where(l => l.NodeCount > 0)
                    .Select(l => l.Name).Distinct(StringComparer.Ordinal).ToList();
                feature.TotalNodes = links.Max(l => l.NodeCount);
                feature.IsReliable = true;
                library.Save(feature);
                return links;
            }
        }

        // ═══ Layer 3: 仓库分类 + 文件树探测 ═══
        var fileTree = await github.GetFileTreeAsync(fullName, ct, branch);
        var readme = await github.GetReadmeAsync(fullName, branch, ct);
        var category = RepoClassifier.Classify(fileTree, readme);

        // 非节点仓库 → 返回空；但若 L1/L2 已命中有效链接，保留链接且不拉黑仓库
        if (category == RepoCategory.NotNodeRepo)
        {
            if (links.Any(l => l.NodeCount > 0))
            {
                Log($"│  [L3] 分类结果: 非节点仓库，但已有已验证订阅链接，保留链接");
                return links;
            }
            Log($"│  [L3] 分类结果: 非节点仓库 (工具/面板项目), 跳过");
            feature.Category = RepoCategory.NotNodeRepo;
            library.Save(feature);
            return new List<SubscriptionLink>();
        }

        // 从文件树探测候选节点文件 (并发执行, 最多 5 个结果)
        if (fileTree.Count > 0)
        {
            var candidates = GetCandidateFiles(fileTree);
            Log($"│  [L3] 文件树: {fileTree.Count} 个文件, 筛选出 {candidates.Count} 个候选 (并发探测)");
            var l3Links = new List<SubscriptionLink>();
            using var l3Semaphore = new SemaphoreSlim(4, 4);
            var l3Tasks = candidates
                .Where(path => !links.Any(l => l.Name == path && l.IsAnalyzed && l.NodeCount > 0))
                .Select(async path =>
                {
                    await l3Semaphore.WaitAsync(ct);
                    try
                    {
                        var content = await github.GetRawFileAsync(fullName, path, branch, ct);
                        if (string.IsNullOrEmpty(content) || content.Length < 16) return null;
                        var count = NodeParser.CountNodes(content);
                        if (count <= 0) return null;
                        var url = BuildUrl(fullName, path, branch);
                        CacheContent(contentCache, url, content);
                        return new SubscriptionLink
                        {
                            Name = path, Url = url,
                            Type = DetectType(path), NodeCount = count,
                            IsValid = true, IsAnalyzed = true
                        };
                    }
                    finally { l3Semaphore.Release(); }
                });

            var l3Results = await Task.WhenAll(l3Tasks);
            l3Links = l3Results.Where(r => r != null).Cast<SubscriptionLink>().Take(60).ToList();
            links.AddRange(l3Links);

            if (links.Any(l => l.NodeCount > 0))
            {
                feature.KnownSubPaths = links.Where(l => l.NodeCount > 0)
                    .Select(l => l.Name).Distinct(StringComparer.Ordinal).ToList();
                feature.TotalNodes = links.Max(l => l.NodeCount);
                feature.IsReliable = true;
                library.Save(feature);
                return links;
            }
        }

        // ═══ Layer 4: 常见路径快速探测 (并发执行, 最多 5 个结果) ═══
        Log($"│  [L4] 并发探测 {CommonPaths.Length} 个常见路径...");
        var l4Links = new List<SubscriptionLink>();
        using var l4Semaphore = new SemaphoreSlim(4, 4);
        var l4Tasks = CommonPaths
            .Where(path => !links.Any(l => l.Name == path && l.IsAnalyzed && l.NodeCount > 0))
            .Select(async path =>
            {
                await l4Semaphore.WaitAsync(ct);
                try
                {
                    var content = await github.GetRawFileAsync(fullName, path, branch, ct);
                    if (string.IsNullOrEmpty(content) || content.Length < 16) return null;
                    var count = NodeParser.CountNodes(content);
                    if (count <= 0) return null;
                    var url = BuildUrl(fullName, path, branch);
                    CacheContent(contentCache, url, content);
                    return new SubscriptionLink
                    {
                        Name = path, Url = url,
                        Type = DetectType(path), NodeCount = count,
                        IsValid = true, IsAnalyzed = true
                    };
                }
                finally { l4Semaphore.Release(); }
            });

        var l4Results = await Task.WhenAll(l4Tasks);
        l4Links = l4Results.Where(r => r != null).Cast<SubscriptionLink>().Take(60).ToList();
        links.AddRange(l4Links);

        if (links.Any(l => l.NodeCount > 0))
        {
            feature.KnownSubPaths = links.Where(l => l.NodeCount > 0)
                .Select(l => l.Name).Distinct(StringComparer.Ordinal).ToList();
            feature.TotalNodes = links.Max(l => l.NodeCount);
            feature.IsReliable = true;
            library.Save(feature);
            return links;
        }

        // ═══ Layer 5: README 订阅链接与内嵌节点解析 ═══
        Log($"│  [L5] 解析 README 中的订阅链接...");
        var readmeLinks = await ParseReadmeLinks(github, readme, ct);
        if (readmeLinks.Count > 0)
            Log($"│  [L5] README 中找到 {readmeLinks.Count} 个有效链接");
        foreach (var link in readmeLinks)
        {
            if (links.Any(l => l.Url == link.Url && l.IsAnalyzed && l.NodeCount > 0)) continue;
            links.Add(link);
            if (links.Count >= 60) break;
        }
        // 若 README 正文直接内嵌节点 URI，也作为订阅源收录
        if (!string.IsNullOrEmpty(readme) && !links.Any(l => l.Name == "README.md"))
        {
            var inlineCount = NodeParser.SplitNodeLines(readme).Count;
            if (inlineCount > 0)
            {
                var readmeUrl = BuildUrl(fullName, "README.md", branch);
                CacheContent(contentCache, readmeUrl, readme);
                links.Add(new SubscriptionLink
                {
                    Name = "README.md", Url = readmeUrl,
                    Type = "Base64", NodeCount = inlineCount, IsValid = true, IsAnalyzed = true
                });
                Log($"│  [L5] README.md 内嵌 {inlineCount} 个节点");
            }
        }
        if (links.Any(l => l.NodeCount > 0))
        {
            feature.Category = RepoCategory.LinkAggregator;
            feature.TotalNodes = links.Max(l => l.NodeCount);
            library.Save(feature);
            return links;
        }

        // ═══ Layer 6: 兜底候选 (未验证) ═══
        if (links.Count == 0)
        {
            foreach (var path in new[] { "sub", "base64.txt" })
            {
                links.Add(new SubscriptionLink
                {
                    Name = path, Url = BuildUrl(fullName, path, branch),
                    Type = "Base64", NodeCount = -1,
                    IsValid = true, IsAnalyzed = false
                });
            }
        }

        library.Save(feature);
        return links;
    }

    /// <summary>解析 README 中的公开订阅链接 (Raw / Gist / jsDelivr / GitLab / Codeberg)</summary>
    private static async Task<List<SubscriptionLink>> ParseReadmeLinks(
        GitHubService github, string? readme, CancellationToken ct)
    {
        var result = new List<SubscriptionLink>();
        if (string.IsNullOrEmpty(readme) || readme.Length < 16) return result;

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var candidates = new List<(string Url, string Path)>();
        foreach (Match match in ReadmeSubUrlRegex.Matches(readme))
        {
            if (candidates.Count >= 60) break;
            var url = match.Value.TrimEnd('.', ')', '`');
            if (!GitHubService.IsAllowedSubscription(url) || !seen.Add(url)) continue;

            if (!Uri.TryCreate(url, UriKind.Absolute, out var uriObj)) continue;
            var rawPath = uriObj.AbsolutePath.TrimStart('/');
            // raw.githubusercontent.com/{owner}/{repo}/{branch}/{path...} → 取 {path...}
            var path = uriObj.Host.Equals("raw.githubusercontent.com", StringComparison.OrdinalIgnoreCase)
                ? string.Join('/', rawPath.Split('/', 4).Skip(3))
                : rawPath;
            if (string.IsNullOrEmpty(path) || IsNonNodeFile(path)) continue;
            candidates.Add((url, path));
        }

        using var semaphore = new SemaphoreSlim(4, 4);
        var tasks = candidates.Select(async candidate =>
        {
            await semaphore.WaitAsync(ct);
            try
            {
                var content = await github.GetUrlAsync(candidate.Url, ct);
                if (string.IsNullOrEmpty(content) || content.Length < 16) return null;

                var count = NodeParser.CountNodes(content);
                if (count <= 0) return null;

                return new SubscriptionLink
                {
                    Name = candidate.Path,
                    Url = candidate.Url, Type = DetectType(candidate.Path),
                    NodeCount = count, IsValid = true, IsAnalyzed = true
                };
            }
            finally { semaphore.Release(); }
        });
        var fetched = await Task.WhenAll(tasks);
        result.AddRange(fetched.Where(x => x != null).Cast<SubscriptionLink>());
        return result;
    }

    private static bool IsNonNodeFile(string path)
    {
        var lower = path.ToLowerInvariant();
        return lower.EndsWith(".png") || lower.EndsWith(".jpg") || lower.EndsWith(".gif") ||
               lower.EndsWith(".svg") || lower.EndsWith(".ico") || lower.EndsWith(".md") ||
               lower.EndsWith(".lock") || lower.EndsWith(".sum") || lower.EndsWith(".mod") ||
               lower.EndsWith(".gitignore") || lower.EndsWith(".gitattributes") ||
               lower.Contains("license") || lower.Contains("changelog") ||
               lower.Contains("dockerfile") || lower.Contains("makefile");
    }

    private static string DetectType(string path)
    {
        var lower = path.ToLowerInvariant();
        if (lower.Contains("clash")) return "Clash";
        if (lower.Contains("singbox") || lower.Contains("sing-box")) return "Singbox";
        return "Base64";
    }

    private static string BuildUrl(string fullName, string path, string branch)
    {
        var b = string.IsNullOrEmpty(branch) ? "main" : branch;
        return Uri.IsWellFormedUriString(path, UriKind.Absolute) ? path : GitHubService.RawUrl(fullName, path, b);
    }
}
