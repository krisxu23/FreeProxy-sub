namespace ProxyNodeHub;

public sealed record AnalysisResult(bool CommitsSucceeded, bool SubscriptionsSucceeded);

// Both hosts use this analysis pipeline; each host owns scheduling and UI state.
public static class DiscoveryEngine
{
    public static string[] Queries(int days = 7)
    {
        var since = DateTime.UtcNow.AddDays(-days).ToString("yyyy-MM-dd");
        return new[] { "v2ray nodes", "free proxy subscription", "clash nodes", "免费节点",
            "v2ray 订阅", "free v2ray", "trojan nodes", "sing-box subscription" }
            .Select(q => $"{q} pushed:>{since}").ToArray();
    }

    /// <summary>已知高星工具/内核/规则仓库黑名单，避免 Star 排序污染搜索配额。</summary>
    public static readonly HashSet<string> ToolRepoBlocklist = new(StringComparer.OrdinalIgnoreCase)
    {
        "clash-verge-rev/clash-verge-rev", "MHSanaei/3x-ui", "XTLS/Xray-core",
        "hiddify/hiddify-app", "mihomo-party-org/clash-party", "Loyalsoldier/v2ray-rules-dat",
        "yanue/V2rayU", "MetaCubeX/mihomo", "SagerNet/sing-box", "2dust/v2rayN",
        "2dust/v2rayNG", "vernesong/OpenClash", "Dreamacro/clash", "v2fly/v2ray-core",
        "v2fly/domain-list-community", "v2fly/geoip", "Loyalsoldier/geoip",
        "MetaCubeX/meta-rules-dat", "ACL4SSR/ACL4SSR", "MatsuriDayo/NekoBoxForAndroid",
        "MatsuriDayo/nekoray", "Fclash/Fclash", "chen08209/FlClash",
        "Shadowrocket-Community/Shadowrocket-ADBlock-Rules"
    };

    public static bool IsKnownToolRepo(string fullName)
    {
        if (string.IsNullOrWhiteSpace(fullName)) return true;
        if (ToolRepoBlocklist.Contains(fullName)) return true;
        var lower = fullName.ToLowerInvariant();
        return lower.EndsWith("-core") || lower.EndsWith("/3x-ui") || lower.EndsWith("/x-ui")
            || lower.Contains("rules-dat") || lower.Contains("clash-verge") || lower.Contains("hiddify-app")
            || lower.Contains("sing-box-ui") || (lower.Contains("v2rayn") && !lower.Contains("config") && !lower.Contains("node") && !lower.Contains("sub"));
    }

    public static string[] ExtendedQueries(int days = 7)
    {
        var since = DateTime.UtcNow.AddDays(-days).ToString("yyyy-MM-dd");
        return new[]
        {
            "v2ray nodes", "free proxy subscription", "clash nodes", "免费节点",
            "v2ray 订阅", "free v2ray", "trojan nodes", "sing-box subscription",
            "vless reality", "hysteria2", "v2ray-configs", "xray-configs",
            "clash-meta", "mihomo subscription", "telegram-configs", "free-proxies",
            "free-nodes", "v2ray-sub", "shadowrocket nodes", "小火箭 订阅",
            "clash 订阅", "vmess nodes", "shadowsocks nodes", "tuic nodes",
            "anytls", "sub_merge", "free-vpn-subscriptions", "v2rayng configs",
            "mihomo config", "机场订阅", "proxy-subscription", "v2rayfree",
            "vless nodes", "xray subscription", "clash verge", "sing-box config",
            "vpn configs", "free-v2ray-config", "免费节点订阅",
            "公益节点", "clash节点", "v2ray节点", "v2rayn",
            "sub-store", "clash-config", "mihomo-config", "proxy-configs",
            "free-vpn", "trojan-go",
            "All_Configs_Sub", "v2ray_configs", "base64.txt", "nodes_base64",
            "clash.yaml", "sub.txt", "telegram-configs-collector", "free-proxy-list",
            "vless.txt", "vmess.txt", "shadowsocks.txt", "trojan.txt",
            "hy2.txt", "hysteria2.txt"
        }
        .Select(q => $"{q} pushed:>{since}").ToArray();
    }

    public static async Task<AnalysisResult> AnalyzeAsync(GitHubService github, RepoInfo repo, CancellationToken ct,
        Action<string>? log = null, FeatureLibrary? library = null,
        System.Collections.Concurrent.ConcurrentDictionary<string, string>? contentCache = null)
    {
        void Log(string message) => log?.Invoke(message);
        static bool IsNonRetryable(Exception ex) =>
            ex is GitHubRateLimitException or InvalidDataException ||
            ex is HttpRequestException { StatusCode: System.Net.HttpStatusCode.NotFound or System.Net.HttpStatusCode.Conflict };
        const int maxRetries = 3;
        var commitsSucceeded = false;
        var subscriptionsSucceeded = false;

        Log($"┌─ {repo.FullName}");

        // --- 分析提交历史 ---
        for (int attempt = 0; attempt <= maxRetries; attempt++)
        {
            try
            {
                if (attempt > 0)
                {
                    Log($"│  [重试 {attempt}] 获取提交历史...");
                    await Task.Delay(800 * attempt, ct);
                }
                Log($"│  获取提交历史...");
                var commits = await github.GetRecentCommitsAsync(repo.FullName, 7, ct);
                repo.CommitsLast7Days = commits.Count;
                repo.DistinctActiveDays = GitHubAnalyzer.CountDistinctDays(commits);
                repo.ProcessingType = GitHubAnalyzer.DetectProcessingType(commits);
                repo.CommitsAnalyzed = true;
                commitsSucceeded = true;
                Log($"│  ✓ 提交: {commits.Count} 次 (活跃 {repo.DistinctActiveDays} 天) [{repo.ProcessingType}]");
                break;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
            {
                if (!IsNonRetryable(ex) && attempt < maxRetries)
                {
                    Log($"│  ⚠ 提交获取失败 ({ex.Message}), 重试 {attempt + 1}/{maxRetries}...");
                }
                else
                {
                    Log($"│  ✗ 提交分析失败: {ex.Message}");
                    repo.CommitsLast7Days = 0;
                    repo.ProcessingType = "分析失败";
                    repo.CommitsAnalyzed = true;
                    break;
                }
            }
        }

        // --- 分析订阅链接 ---
        for (int attempt = 0; attempt <= maxRetries; attempt++)
        {
            try
            {
                if (attempt > 0)
                {
                    Log($"│  [重试 {attempt}] 获取订阅链接...");
                    await Task.Delay(800 * attempt, ct);
                }
                Log($"│  探测订阅链接...");
                repo.Links = await SubscriptionFinder.FindLinksAsync(github, repo.FullName, ct, msg => Log(msg), repo.Branch, library, contentCache);
                repo.TotalNodes = GitHubAnalyzer.BestNodeCount(repo);
                subscriptionsSucceeded = true;

                if (repo.Links.Count > 0)
                {
                    var validLinks = repo.Links.Where(l => l.NodeCount > 0).ToList();
                    if (validLinks.Count > 0)
                    {
                        Log($"│  ✓ 链接: {repo.Links.Count} 条 (有效 {validLinks.Count}), 节点: {repo.TotalNodes}");
                        foreach (var l in validLinks)
                            Log($"│    ● {l.Name} ({l.Type}) = {l.NodeCount} 节点");
                    }
                    else
                    {
                        Log($"│  ○ 链接: {repo.Links.Count} 条 (均未验证到节点)");
                    }
                }
                else
                {
                    Log($"│  ✗ 未找到订阅链接");
                }
                break;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
            {
                if (!IsNonRetryable(ex) && attempt < maxRetries)
                {
                    Log($"│  ⚠ 链接获取失败 ({ex.Message}), 重试 {attempt + 1}/{maxRetries}...");
                }
                else
                {
                    Log($"│  ✗ 链接分析失败: {ex.Message}");
                    repo.Links = new List<SubscriptionLink>();
                    repo.TotalNodes = 0;
                    break;
                }
            }
        }

        repo.Score = GitHubAnalyzer.CalculateScore(repo);
        Log($"└─ 完成 [评分: {repo.Score}]");
        return new(commitsSucceeded, subscriptionsSucceeded);
    }
}
