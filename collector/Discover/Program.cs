using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.IO.Compression;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using ProxyNodeHub;

namespace ProxyNodeHub.Discover;

/// <summary>
/// 高性能无头发现与发布引擎（全链路 Phase 1+2+3 重构）：
///   - FeatureLibrary 批量落盘（800× → 1× 写盘）+ KnownSubPaths 严格去重
///   - state.json 剥离运行日志（体积 -81%），大产物全部迁至 GitHub Release latest（.git 永不膨胀）
///   - 工具仓/非节点仓前置过滤 + 64 关键词 + per_page=100 + Meta 索引 BFS 递归扩源
///   - ETag / If-None-Match 304 条件抓取 + 二进制 source_cache 保证零流量零误差增量复用
///   - Telegram 频道 last_post_id 增量游标（仅抓新帖，告别每轮重翻 30 页旧消息）
///   - 32 分片无锁 16 字节 NodeKey 去重 + RFC 3986 结构体检 + delta/clean/hot/compat/all 多路发布
/// </summary>
internal static class Program
{
    private const int CompatMaxNodes = 150_000;
    private const int HotMaxNodes = 100_000;
    private const int MemoryHardCap = 5_000_000;
    private const int MaxTrackedSources = 8;
    private const int SubCooldownHours = 48;
    private const int SubFailThreshold = 3;
    private const int SourceCacheMaxPerUrl = 20_000;
    private const int MetaExpandMaxUrls = 250;
    private const int ShardCount = 32;
    private const int ShardMask = ShardCount - 1;
    private const long CleanPoolSoftLimitBytes = 256L * 1024 * 1024;
    private const string ReleaseBase = "https://github.com/krisxu23/FreeProxy-sub/releases/download/collector-state/";

    private static readonly byte[] CacheMagic = [(byte)'P', (byte)'N', (byte)'S', (byte)'C'];
    private static readonly JsonSerializerOptions PrettyJson = new() { WriteIndented = true };
    private static readonly JsonSerializerOptions CompactJson = new() { WriteIndented = false };

    internal sealed class UniqueEntry
    {
        public required NodeKey Key { get; init; }
        public required string Uri { get; init; }
        public required string Proto { get; init; }
        public string Source { get; init; } = "";
        public string[]? ExtraSources { get; set; }
        public int SeenCount { get; set; }
        public bool IsClean { get; init; }
    }

    internal static bool RegisterSource(UniqueEntry entry, string source)
    {
        if (entry.Source == source) return false;
        var extras = entry.ExtraSources;
        if (extras is null)
        {
            entry.ExtraSources = new[] { source };
            entry.SeenCount++;
            return true;
        }
        for (var i = 0; i < extras.Length; i++)
            if (extras[i] == source) return false;
        if (extras.Length >= MaxTrackedSources) return false;
        var next = new string[extras.Length + 1];
        Array.Copy(extras, next, extras.Length);
        next[^1] = source;
        entry.ExtraSources = next;
        entry.SeenCount++;
        return true;
    }

    private sealed class DedupShard
    {
        public readonly object Gate = new();
        public readonly Dictionary<NodeKey, UniqueEntry> Map = new();
    }

    private sealed class SubHealthRecord
    {
        public int FailStreak { get; set; }
        public long LastOkEpoch { get; set; }
        public long LastFailEpoch { get; set; }
        public string LastError { get; set; } = "";
        public string? ETag { get; set; }
        public string? LastModified { get; set; }
        public int LastNodeCount { get; set; }
        public int UniqueNew { get; set; }
    }

    private sealed class SourceRegistry
    {
        public int Version { get; set; } = 2;
        public Dictionary<string, SubHealthRecord> Subscriptions { get; set; } = new(StringComparer.Ordinal);
        public Dictionary<string, long> TgCursors { get; set; } = new(StringComparer.Ordinal);
        public Dictionary<string, TgChannelRecord> TgChannels { get; set; } = new(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, byte> DerivedSubscriptions { get; set; } = new(StringComparer.Ordinal);
    }

    private sealed class SourceYieldRecord
    {
        public required string Url { get; init; }
        public int Raw { get; set; }
        public int UniqueNew { get; set; }
    }

    private sealed record TgTopChannelItem(
        string ch,
        int raw,
        int unique_new,
        int sub_links,
        int pages,
        bool hit_cap,
        double density,
        string status,
        int pre_dedup_valid = 0);

    private sealed record MergeOutput(
        string ManifestJson,
        int TotalRaw,
        int TotalUnique,
        int CleanCount,
        int DeltaCount,
        int CompatCount,
        int HotCount,
        int Etag304Hits,
        int MetaExpanded);

    private static void Log(string message)
    {
        Console.WriteLine($"[{DateTimeOffset.UtcNow:yyyy-MM-dd HH:mm:ss}] {message}");
    }

    private static string TempPath(string path) => $"{path}.{Guid.NewGuid():N}.tmp";

    private static string FormatMiB(long bytes) => $"{bytes / (1024.0 * 1024.0):F1} MiB";

    private static async Task<int> Main(string[] args)
    {
        try
        {
            if (args.Any(a => string.Equals(a, "--self-test", StringComparison.OrdinalIgnoreCase)))
            {
                TelegramCollector.RunSelfTest();
                return 0;
            }
            await RunAsync();
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[失败] {ex.GetType().Name}: {ex.Message}");
            if (ex.StackTrace is not null) Console.Error.WriteLine(ex.StackTrace);
            return 1;
        }
    }

    private static async Task RunAsync()
    {
        var root = FindRepoRoot();
        var stateDir = Path.Combine(root, "state");
        var outputDir = Path.Combine(root, "output");
        var manifestPath = Path.Combine(outputDir, "manifest.json");
        var subHealthPath = Path.Combine(stateDir, "sub_health.json");
        var registryGzPath = Path.Combine(outputDir, "source_registry.json.gz");
        var sourceCacheGzPath = Path.Combine(outputDir, "source_cache.bin.gz");
        var seenKeysGzPath = Path.Combine(outputDir, "seen_keys.bin.gz");
        Directory.CreateDirectory(stateDir);
        Directory.CreateDirectory(outputDir);

        var token = Environment.GetEnvironmentVariable("PROXYNODEHUB_PAT");
        if (string.IsNullOrWhiteSpace(token))
        {
            token = null;
            Log("未设置 PROXYNODEHUB_PAT，按匿名模式运行；匿名搜索配额不足以支撑一轮完整发现。");
        }
        else
        {
            Log("已读取 PROXYNODEHUB_PAT（值不打印）。");
        }

        var store = new CollectorStateStore(stateDir, new DiscoverySettings());
        if (store.State.History.Any(h => h.Logs is { Length: > 0 }))
        {
            store.ClearLogs();
            Log("已一次性清理 state.json 中遗留的历史运行日志。");
        }
        var features = new FeatureLibrary(stateDir);
        var started = DateTimeOffset.UtcNow;
        var searched = new ConcurrentBag<string>();
        var contentCache = new ConcurrentDictionary<string, string>(StringComparer.Ordinal);
        DiscoverySnapshot? snapshot = null;
        string? error = null;

        using var github = new GitHubService(token, restrictPublicSources: true);
        try
        {
            var settings = store.State.Settings;
            var repoCount = Math.Clamp(settings.RepoCount, 1, 3000);
            var repoCountRaw = Environment.GetEnvironmentVariable("PROXYNODEHUB_REPO_COUNT");
            if (int.TryParse(repoCountRaw, out var repoCountOverride) && repoCountOverride is >= 1 and <= 3000)
            {
                repoCount = repoCountOverride;
                Log($"每轮仓库数覆盖为 {repoCount}（环境变量 PROXYNODEHUB_REPO_COUNT）。");
            }
            var concurrency = Math.Clamp(settings.AnalysisConcurrency, 1, 24);
            var concRaw = Environment.GetEnvironmentVariable("PROXYNODEHUB_CONCURRENCY");
            if (int.TryParse(concRaw, out var concOverride) && concOverride is >= 1 and <= 24)
            {
                concurrency = concOverride;
                Log($"分析并发度覆盖为 {concurrency}（环境变量 PROXYNODEHUB_CONCURRENCY）。");
            }
            await github.ConfigurePublicMirrorAsync(settings.DownloadMirror ?? "", CancellationToken.None);
            var exclusions = CollectorStateStore.ExplorationExclusions(store.State, started);

            features.BeginBatch();
            try
            {
                using var budget = new CancellationTokenSource(TimeSpan.FromMinutes(30));
                budget.Token.Register(() => Log("发现阶段达到 30 分钟预算，提前收尾并保留已产出结果。"));
                snapshot = await DiscoverAsync(github, settings, repoCount, concurrency, features, exclusions, contentCache, searched.Add, budget.Token);
            }
            finally
            {
                features.Flush();
            }
            Log($"发现完成：{snapshot.Repositories.Length} 个仓库，{snapshot.Subscriptions.Length} 条有效订阅（内存直传缓存 {contentCache.Count} 个文件，特征库批量落盘 1 次）。");
            if (snapshot.FailedSearches + snapshot.FailedRepositories + snapshot.FailedDownloads > 0)
                Log($"部分来源失败：搜索 {snapshot.FailedSearches}，仓库 {snapshot.FailedRepositories}，下载 {snapshot.FailedDownloads}；发布本轮验证通过的结果。");
        }
        catch (OperationCanceledException)
        {
            error = "任务已取消或超过时限，保留上次结果。";
        }
        catch (Exception ex)
        {
            var detail = ex.Message.Length > 200 ? ex.Message[..200] : ex.Message;
            error = ex is InvalidDataException ? ex.Message : $"更新失败：{ex.GetType().Name}: {detail}，保留上次结果。";
            var topFrame = ex.StackTrace?.Split('\n', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault()?.Trim();
            if (!string.IsNullOrEmpty(topFrame)) Log($"异常堆栈首帧：{topFrame}");
        }

        if (error is not null) Log(error);
        var finished = DateTimeOffset.UtcNow;
        // 无头 CI 不把运行日志写进 state.json，体积立减 ~81%（完整日志已在 GitHub Actions 留存）。
        store.FinishRun(snapshot,
            new RunHistory(started, finished, snapshot is not null, snapshot?.Subscriptions.Length ?? 0, error, []),
            searched.ToArray(), merge: true);
        if (snapshot is null) throw new InvalidOperationException(error ?? "本轮未产生有效快照。");

        var urls = store.State.Current?.Subscriptions ?? [];
        if (urls.Length == 0) throw new InvalidDataException("没有可发布的订阅。");

        using var exportBudget = new CancellationTokenSource(TimeSpan.FromMinutes(22));
        exportBudget.Token.Register(() => Log("导出阶段达到 22 分钟预算，提前收尾。"));
        var merged = await MergeAndExportAsync(
            github, urls, subHealthPath, registryGzPath, sourceCacheGzPath, seenKeysGzPath,
            outputDir, contentCache, exportBudget.Token);
        AtomicFile.Write(manifestPath, merged.ManifestJson);
        Log($"已发布 unique={merged.TotalUnique} (raw={merged.TotalRaw}) | clean={merged.CleanCount} | delta={merged.DeltaCount} | hot={merged.HotCount} | compat={merged.CompatCount} | 304={merged.Etag304Hits} | meta+={merged.MetaExpanded}。");
    }

    private static async Task<DiscoverySnapshot> DiscoverAsync(
        GitHubService github, DiscoverySettings settings, int repoCount, int concurrency,
        FeatureLibrary features, HashSet<string> exclusions,
        ConcurrentDictionary<string, string> contentCache,
        Action<string> analyzed, CancellationToken ct)
    {
        var found = new Dictionary<string, GitHubRepo>(StringComparer.OrdinalIgnoreCase);
        var failedSearches = 0;
        var filteredTools = 0;
        var rateLimited = false;
        var queries = DiscoveryEngine.ExtendedQueries(settings.InactiveDays);

        async Task RunSearchPageAsync(IEnumerable<string> qs, int page)
        {
            const int maxRateLimitRetries = 2;
            foreach (var query in qs)
            {
                if (rateLimited) break;
                ct.ThrowIfCancellationRequested();
                for (var attempt = 0; ; attempt++)
                {
                    try
                    {
                        foreach (var repo in await github.SearchReposAsync(query, 100, ct, page: page))
                        {
                            if (repo.Fork || GitHubAnalyzer.IsStale(repo) || exclusions.Contains(repo.FullName))
                                continue;
                            if (DiscoveryEngine.IsKnownToolRepo(repo.FullName) ||
                                features.Get(repo.FullName)?.Category == RepoCategory.NotNodeRepo)
                            {
                                filteredTools++;
                                continue;
                            }
                            found.TryAdd(repo.FullName, repo);
                        }
                        break;
                    }
                    catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
                    catch (HttpRequestException ex) when (ex.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.TooManyRequests)
                    {
                        // R5: 对当前查询做有界退避重试 (最多 2 次), 超过后停止本轮剩余搜索避免耗尽预算
                        var wait = (ex as GitHubRateLimitException)?.RetryAfter ?? TimeSpan.FromSeconds(30);
                        var cap = TimeSpan.FromSeconds(90);
                        if (wait > cap) wait = cap;
                        if (wait < TimeSpan.FromSeconds(2)) wait = TimeSpan.FromSeconds(2);
                        failedSearches++;
                        if (attempt >= maxRateLimitRetries)
                        {
                            rateLimited = true;
                            Log($"搜索持续触发 GitHub API 限流 ({(int?)ex.StatusCode})，停止本轮剩余搜索。");
                            break;
                        }
                        Log($"搜索触发 GitHub API 限流 ({(int?)ex.StatusCode})，等待 {wait.TotalSeconds:F0}s 后重试当前查询 ({attempt + 1}/{maxRateLimitRetries})。");
                        await Task.Delay(wait, ct);
                    }
                    catch (Exception ex) when (ex is HttpRequestException or JsonException or OperationCanceledException or IOException)
                    {
                        failedSearches++;
                        Log($"搜索请求失败：{ex.GetType().Name}。");
                        break;
                    }
                }
                if (rateLimited) break;
                // 搜索接口独立 30 req/min 预算，保持 2.05s 间隔严格低于限流阈值
                await Task.Delay(TimeSpan.FromMilliseconds(2050), ct);
                if (page > 1 && found.Count >= repoCount) break;
            }
        }

        try
        {
            await RunSearchPageAsync(queries, 1);
            if (!rateLimited && found.Count < repoCount)
                await RunSearchPageAsync(queries.Take(28), 2);
            if (!rateLimited && found.Count < repoCount)
                await RunSearchPageAsync(queries.Take(14), 3);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested && found.Count > 0)
        {
            Log($"搜索阶段达到预算，使用已命中的 {found.Count} 个候选仓库提前进入分析。");
        }

        if (found.Count == 0)
            throw new InvalidDataException(exclusions.Count > 0
                ? "排除已分析或已收藏仓库后没有新来源；可重置搜索记忆或执行普通刷新。保留上次结果。"
                : "没有发现仓库，请检查网络或 GitHub API 限额；保留上次结果。");
        Log($"搜索命中 {found.Count} 个候选仓库（前置过滤工具/非节点仓 {filteredTools} 个，本轮目标分析 {Math.Min(repoCount, found.Count)} 个）。");

        var candidates = found.Values
            .OrderByDescending(r => r.Stars)
            .ThenByDescending(r => r.PushedAt ?? "", StringComparer.Ordinal)
            .Take(repoCount)
            .Select(GitHubAnalyzer.ToRepoInfo)
            .ToArray();
        var (repos, failed) = await AnalyzeAsync(github, candidates, concurrency, features, contentCache, analyzed, ct);
        if (repos.Length == 0) throw new InvalidDataException("本轮没有验证通过的订阅，保留上次有效结果。");
        var urls = repos.SelectMany(r => r.Links).Select(l => l.Url).Distinct(StringComparer.Ordinal).ToArray();
        if (urls.Length == 0) throw new InvalidDataException("本轮没有验证通过的订阅，保留上次有效结果。");
        return new(DateTimeOffset.UtcNow, repos, urls, failedSearches, failed, github.FailedDownloads);
    }

    private static async Task<(RepoInfo[] Repositories, int Failed)> AnalyzeAsync(
        GitHubService github, RepoInfo[] candidates, int concurrency, FeatureLibrary features,
        ConcurrentDictionary<string, string> contentCache, Action<string> analyzed, CancellationToken ct)
    {
        using var limit = new SemaphoreSlim(concurrency, concurrency);
        var failed = 0;
        var completed = 0;
        var partialRepos = new ConcurrentBag<RepoInfo>();
        try
        {
            await Task.WhenAll(candidates.Select(async original =>
            {
                await limit.WaitAsync(ct);
                try
                {
                    var repo = JsonSerializer.Deserialize<RepoInfo>(
                        JsonSerializer.Serialize(original, CollectorStateStore.JsonOptions), CollectorStateStore.JsonOptions)!;
                    var outcome = await DiscoveryEngine.AnalyzeAsync(github, repo, ct, Log, features, contentCache);
                    if (!(outcome.CommitsSucceeded && outcome.SubscriptionsSucceeded)) Interlocked.Increment(ref failed);
                    repo.Links = repo.Links
                        .Where(l => l.IsAnalyzed && l.IsValid && l.NodeCount > 0 && GitHubService.IsAllowedSubscription(l.Url))
                        .DistinctBy(l => l.Url, StringComparer.Ordinal)
                        .ToList();
                    repo.TotalNodes = GitHubAnalyzer.BestNodeCount(repo);
                    var done = Interlocked.Increment(ref completed);
                    if (done % 25 == 0 || done == candidates.Length)
                        Log($"分析进度 {done}/{candidates.Length}");
                    analyzed(repo.FullName);
                    if (repo.Links.Count > 0) partialRepos.Add(repo);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
                catch (Exception ex)
                {
                    Interlocked.Increment(ref failed);
                    var done = Interlocked.Increment(ref completed);
                    var topFrame = ex.StackTrace?.Split('\n', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault()?.Trim();
                    Log($"│  ✗ 单仓库隔离跳过 {original.FullName} ({ex.GetType().Name}: {ex.Message})" + (string.IsNullOrEmpty(topFrame) ? "" : $" @ {topFrame}"));
                    if (done % 25 == 0 || done == candidates.Length)
                        Log($"分析进度 {done}/{candidates.Length}");
                }
                finally { limit.Release(); }
            }));
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            Log($"分析阶段达到预算，保留已完成的 {partialRepos.Count} 个有效仓库继续导出。");
        }
        return (partialRepos.OrderByDescending(r => r.Score).ToArray(), failed);
    }

    private static readonly Regex MetaSubUrlRegex = new(
        @"https://(?:raw\.githubusercontent\.com|gist\.githubusercontent\.com|(?:cdn|fastly|testingcf)\.jsdelivr\.net|gitlab\.com|codeberg\.org)/[^\s\)\]""'<>,;`]+",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static Dictionary<string, SubHealthRecord> NormalizeSubscriptions(Dictionary<string, SubHealthRecord>? source)
    {
        var result = new Dictionary<string, SubHealthRecord>(StringComparer.Ordinal);
        if (source is null) return result;
        foreach (var (key, value) in source)
        {
            if (key is null || value is null) continue;
            result[key] = value;
        }
        return result;
    }

    private static Dictionary<string, long> NormalizeTgCursors(Dictionary<string, long>? source)
    {
        var result = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        if (source is null) return result;
        foreach (var (key, value) in source)
        {
            if (string.IsNullOrEmpty(key)) continue;
            if (!result.TryGetValue(key, out var existing) || value > existing)
                result[key] = value;
        }
        return result;
    }

    private static int TgStatusRank(string? status) => status switch
    {
        "active" => 3,
        "candidate" => 2,
        "cooldown" => 1,
        "dead" => 0,
        _ => 0
    };

    private static Dictionary<string, byte> NormalizeDerivedSubscriptions(Dictionary<string, byte>? source)
    {
        var result = new Dictionary<string, byte>(StringComparer.Ordinal);
        if (source is null) return result;
        foreach (var (key, _) in source)
        {
            if (string.IsNullOrEmpty(key) || !GitHubService.IsAllowedSubscription(key)) continue;
            result[key] = 0;
        }
        return result;
    }

    internal static List<string> MergeSubscriptionUrls(string[] urls, Dictionary<string, byte>? derived)
    {
        var result = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var u in urls)
        {
            if (!string.IsNullOrEmpty(u) && seen.Add(u)) result.Add(u);
        }
        if (derived is not null)
        {
            foreach (var u in derived.Keys.OrderBy(k => k, StringComparer.Ordinal))
            {
                if (!string.IsNullOrEmpty(u) && GitHubService.IsAllowedSubscription(u) && seen.Add(u))
                    result.Add(u);
            }
        }
        return result;
    }

    private static string NormalizeTgStatus(string? status) => status switch
    {
        "active" or "candidate" or "cooldown" or "dead" => status,
        _ => "dead"
    };

    private static Dictionary<string, TgChannelRecord> NormalizeTgChannels(Dictionary<string, TgChannelRecord>? source)
    {
        var result = new Dictionary<string, TgChannelRecord>(StringComparer.OrdinalIgnoreCase);
        if (source is null) return result;
        foreach (var (key, value) in source)
        {
            if (string.IsNullOrEmpty(key) || value is null) continue;
            value.Status = NormalizeTgStatus(value.Status);
            if (!result.TryGetValue(key, out var existing))
            {
                result[key] = value;
                continue;
            }
            var valueScore = Math.Max(value.LastOkEpoch, value.LastFailEpoch);
            var existingScore = Math.Max(existing.LastOkEpoch, existing.LastFailEpoch);
            var chosen = valueScore > existingScore || (valueScore == existingScore && value.LastPostId > existing.LastPostId)
                ? value : existing;
            var other = ReferenceEquals(chosen, value) ? existing : value;
            chosen.LastPostId = Math.Max(chosen.LastPostId, other.LastPostId);
            chosen.LastOkEpoch = Math.Max(chosen.LastOkEpoch, other.LastOkEpoch);
            chosen.LastFailEpoch = Math.Max(chosen.LastFailEpoch, other.LastFailEpoch);
            chosen.FailStreak = Math.Max(chosen.FailStreak, other.FailStreak);
            chosen.ZeroNewStreak = Math.Max(chosen.ZeroNewStreak, other.ZeroNewStreak);
            chosen.CooldownCycles = Math.Max(chosen.CooldownCycles, other.CooldownCycles);
            chosen.LastRaw = Math.Max(chosen.LastRaw, other.LastRaw);
            chosen.LastUniqueNew = Math.Max(chosen.LastUniqueNew, other.LastUniqueNew);
            chosen.LastSubLinks = Math.Max(chosen.LastSubLinks, other.LastSubLinks);
            chosen.LastPagesScanned = Math.Max(chosen.LastPagesScanned, other.LastPagesScanned);
            chosen.HitPageCap = chosen.HitPageCap || other.HitPageCap;
            chosen.DensityScore = Math.Max(chosen.DensityScore, other.DensityScore);
            chosen.RollingCap = Math.Max(chosen.RollingCap, other.RollingCap);
            if (TgStatusRank(other.Status) > TgStatusRank(chosen.Status))
                chosen.Status = other.Status;
            if (string.IsNullOrWhiteSpace(chosen.LastError) && !string.IsNullOrWhiteSpace(other.LastError))
                chosen.LastError = other.LastError;
            if (string.IsNullOrWhiteSpace(chosen.Source) && !string.IsNullOrWhiteSpace(other.Source))
                chosen.Source = other.Source;
            result[key] = chosen;
        }
        return result;
    }

    private const long MaxDecompressBytes = 512L * 1024 * 1024;
    private const int MaxSourceCacheEntries = 200_000;
    private const int MaxSeenKeysCount = 5_000_000;

    private sealed class BoundedReadStream : Stream
    {
        private readonly Stream _inner;
        private readonly long _maxBytes;
        private long _totalRead;

        public BoundedReadStream(Stream inner, long maxBytes)
        {
            _inner = inner;
            _maxBytes = maxBytes;
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override int Read(byte[] buffer, int offset, int count)
        {
            var read = _inner.Read(buffer, offset, count);
            _totalRead += read;
            if (_totalRead > _maxBytes)
                throw new InvalidDataException($"Decompressed stream exceeded limit of {_maxBytes} bytes.");
            return read;
        }

        public override int Read(Span<byte> buffer)
        {
            var read = _inner.Read(buffer);
            _totalRead += read;
            if (_totalRead > _maxBytes)
                throw new InvalidDataException($"Decompressed stream exceeded limit of {_maxBytes} bytes.");
            return read;
        }
    }

    private static SourceRegistry LoadRegistry(string registryGzPath, string legacyHealthPath)
    {
        try
        {
            if (File.Exists(registryGzPath))
            {
                using var fs = File.OpenRead(registryGzPath);
                using var gz = new GZipStream(fs, CompressionMode.Decompress);
                using var bounded = new BoundedReadStream(gz, 128L * 1024 * 1024);
                var loaded = JsonSerializer.Deserialize<SourceRegistry>(bounded);
                if (loaded is not null)
                {
                    loaded.Subscriptions = NormalizeSubscriptions(loaded.Subscriptions);
                    loaded.TgCursors = NormalizeTgCursors(loaded.TgCursors);
                    loaded.TgChannels = NormalizeTgChannels(loaded.TgChannels);
                    loaded.DerivedSubscriptions = NormalizeDerivedSubscriptions(loaded.DerivedSubscriptions);
                    Log($"已加载 source_registry.json.gz (v{loaded.Version})：{loaded.Subscriptions.Count} 条订阅元数据，{loaded.TgCursors.Count} 条旧游标，{loaded.TgChannels.Count} 个 TG 频道。");
                    return loaded;
                }
            }
        }
        catch (InvalidDataException)
        {
            Log($"gzip 解压超过上限 128 MiB，放弃加载：{Path.GetFileName(registryGzPath)}");
            return new SourceRegistry();
        }
        catch (Exception ex) { Log($"读取 source_registry.json.gz 失败（将回退 sub_health.json）：{ex.GetType().Name}"); }

        var reg = new SourceRegistry();
        try
        {
            if (File.Exists(legacyHealthPath))
            {
                var old = JsonSerializer.Deserialize<Dictionary<string, SubHealthRecord>>(File.ReadAllText(legacyHealthPath));
                if (old is not null) reg.Subscriptions = NormalizeSubscriptions(old);
            }
        }
        catch { }
        return reg;
    }

    private static void SaveRegistry(string registryGzPath, string slimHealthPath, SourceRegistry reg, long nowEpoch)
    {
        var cutoff = nowEpoch - 30L * 86400;
        reg.Subscriptions = reg.Subscriptions
            .Where(kv => Math.Max(kv.Value.LastOkEpoch, kv.Value.LastFailEpoch) >= cutoff)
            .ToDictionary(kv => kv.Key, kv => kv.Value, StringComparer.Ordinal);
        reg.DerivedSubscriptions = (reg.DerivedSubscriptions ?? new Dictionary<string, byte>(StringComparer.Ordinal))
            .Where(kv => reg.Subscriptions.ContainsKey(kv.Key))
            .ToDictionary(kv => kv.Key, kv => kv.Value, StringComparer.Ordinal);

        var tmpGz = TempPath(registryGzPath);
        try
        {
            using (var fs = new FileStream(tmpGz, FileMode.Create, FileAccess.Write, FileShare.None))
            using (var gz = new GZipStream(fs, CompressionLevel.Optimal))
                JsonSerializer.Serialize(gz, reg, CompactJson);
            File.Move(tmpGz, registryGzPath, overwrite: true);
        }
        catch
        {
            try { if (File.Exists(tmpGz)) File.Delete(tmpGz); } catch { }
            throw;
        }

        // 在仓库 state/ 仅保留轻量化失败冷却表（不含 ETag），方便向后兼容。
        try
        {
            var slim = reg.Subscriptions
                .Where(kv => kv.Value.FailStreak > 0)
                .ToDictionary(kv => kv.Key, kv => new { kv.Value.FailStreak, kv.Value.LastFailEpoch, kv.Value.LastOkEpoch, kv.Value.LastError }, StringComparer.Ordinal);
            AtomicFile.Write(slimHealthPath, JsonSerializer.Serialize(slim, CompactJson));
        }
        catch (Exception ex) { Log($"写入 sub_health.json 失败：{ex.GetType().Name}"); }
    }

    private static Dictionary<string, List<string>> LoadSourceCache(string path)
    {
        var dict = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        if (!File.Exists(path)) return dict;
        try
        {
            using var fs = File.OpenRead(path);
            using var gz = new GZipStream(fs, CompressionMode.Decompress);
            using var bounded = new BoundedReadStream(gz, MaxDecompressBytes);
            using var br = new BinaryReader(bounded, Encoding.UTF8);
            var magic = br.ReadBytes(4);
            if (magic.Length != 4 || !magic.AsSpan().SequenceEqual(CacheMagic)) return dict;
            var version = br.ReadInt32();
            if (version != 2) return dict;
            var strCount = br.ReadInt32();
            if (strCount < 0 || strCount > MemoryHardCap * 2) return dict;
            var stringTable = new List<string>(Math.Min(strCount, 65_536));
            for (var s = 0; s < strCount; s++) stringTable.Add(br.ReadString());

            var count = br.ReadInt32();
            if (count < 0 || count > MaxSourceCacheEntries) return new(StringComparer.Ordinal);
            for (var i = 0; i < count; i++)
            {
                var url = br.ReadString();
                var n = br.ReadInt32();
                if (n < 0 || n > SourceCacheMaxPerUrl) return new(StringComparer.Ordinal);
                var list = new List<string>(Math.Min(n, 4096));
                for (var j = 0; j < n; j++)
                {
                    var idx = br.ReadInt32();
                    if (idx < 0 || idx >= strCount) return new(StringComparer.Ordinal);
                    list.Add(stringTable[idx]);
                }
                dict[url] = list;
            }
            Log($"已加载 source_cache.bin.gz (v2)：{dict.Count} 个源，字典 {strCount} 条唯一节点。");
        }
        catch (Exception ex)
        {
            Log($"读取 source_cache.bin.gz 失败（将全量拉取）：{ex.GetType().Name}");
            return new(StringComparer.Ordinal);
        }
        return dict;
    }

    private static void SaveSourceCache(string path, ConcurrentDictionary<string, List<string>> cache)
    {
        var items = cache.Where(kv => kv.Value.Count > 0 && kv.Value.Count <= SourceCacheMaxPerUrl).ToArray();
        var stringIds = new Dictionary<string, int>(StringComparer.Ordinal);
        var stringTable = new List<string>();
        foreach (var (_, lines) in items)
        {
            foreach (var line in lines)
            {
                if (!stringIds.ContainsKey(line))
                {
                    stringIds[line] = stringTable.Count;
                    stringTable.Add(line);
                }
            }
        }
        var tmp = TempPath(path);
        try
        {
            using (var fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
            using (var gz = new GZipStream(fs, CompressionLevel.Optimal))
            using (var bw = new BinaryWriter(gz, Encoding.UTF8))
            {
                bw.Write(CacheMagic);
                bw.Write(2);
                bw.Write(stringTable.Count);
                foreach (var s in stringTable) bw.Write(s);
                bw.Write(items.Length);
                foreach (var (url, lines) in items)
                {
                    bw.Write(url);
                    bw.Write(lines.Count);
                    foreach (var line in lines) bw.Write(stringIds[line]);
                }
            }
            File.Move(tmp, path, overwrite: true);
        }
        catch
        {
            try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
            throw;
        }
    }

    internal static HashSet<NodeKey> LoadSeenKeys(string path, int maxKeys = MaxSeenKeysCount)
    {
        var set = new HashSet<NodeKey>();
        if (maxKeys <= 0 || !File.Exists(path)) return set;
        try
        {
            using var fs = File.OpenRead(path);
            using var gz = new GZipStream(fs, CompressionMode.Decompress);
            var maxBytes = (long)maxKeys * 16 * 2;
            var maxRecords = (long)maxKeys * 2;
            long totalBytes = 0;
            long totalRecords = 0;
            Span<byte> buf = stackalloc byte[16];
            while (set.Count < maxKeys && totalBytes < maxBytes && totalRecords < maxRecords)
            {
                var read = gz.ReadAtLeast(buf, 16, throwOnEndOfStream: false);
                if (read < 16) break;
                totalBytes += read;
                totalRecords++;
                var hi = BinaryPrimitives.ReadUInt64BigEndian(buf[..8]);
                var lo = BinaryPrimitives.ReadUInt64BigEndian(buf[8..16]);
                set.Add(new NodeKey(hi, lo));
            }
            if (totalBytes >= maxBytes || totalRecords >= maxRecords)
                Log($"seen_keys.bin.gz 达到硬上限 ({totalRecords} 条 / {totalBytes} 字节)，提前终止加载。");
            Log($"已加载 seen_keys.bin.gz：{set.Count} 个上轮指纹用于 delta 计算。");
        }
        catch (Exception ex)
        {
            Log($"读取 seen_keys.bin.gz 失败（本轮 delta 将视作全量）：{ex.GetType().Name}");
            return new HashSet<NodeKey>();
        }
        return set;
    }

    private static async Task SaveSeenKeysAsync(string path, List<UniqueEntry> ordered)
    {
        var tmp = TempPath(path);
        try
        {
            await using (var fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
            await using (var gz = new GZipStream(fs, CompressionLevel.Fastest))
            {
                var buf = new byte[16];
                foreach (var e in ordered)
                {
                    BinaryPrimitives.WriteUInt64BigEndian(buf.AsSpan(0, 8), e.Key.Hi);
                    BinaryPrimitives.WriteUInt64BigEndian(buf.AsSpan(8, 8), e.Key.Lo);
                    await gz.WriteAsync(buf);
                }
            }
            File.Move(tmp, path, overwrite: true);
        }
        catch
        {
            try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
            throw;
        }
    }

    private static async Task<long> WriteGzipLinesAsync(string path, IEnumerable<string> lines)
    {
        var tmp = TempPath(path);
        long bytes = 0;
        try
        {
            await using (var fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
            await using (var gz = new GZipStream(fs, CompressionLevel.Optimal))
            await using (var sw = new StreamWriter(gz, new UTF8Encoding(false)))
            {
                var newLineBytes = Encoding.UTF8.GetByteCount(Environment.NewLine);
                foreach (var line in lines)
                {
                    bytes += Encoding.UTF8.GetByteCount(line) + newLineBytes;
                    await sw.WriteLineAsync(line);
                }
            }
            File.Move(tmp, path, overwrite: true);
            return bytes;
        }
        catch
        {
            try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
            throw;
        }
    }

    private static readonly string[] MetaSkipExtensions =
        { ".png", ".jpg", ".gif", ".svg", ".md", ".list", ".srs", ".mrs", ".db", ".dat", ".mmdb" };

    private static readonly string[] MetaSkipSubstrings =
        { "geosite", "geoip", "rules-dat", "clash-rules", "acl4ssr", "warning-list", "telegramcidr", "adblock", "/rule/", "/rules/" };

    private static List<string> ExtractMetaSubUrls(string content, ConcurrentDictionary<string, byte> existingUrls)
    {
        var discovered = new List<string>();
        if (content.Length > 2 * 1024 * 1024) return discovered;
        var hits = MetaSubUrlRegex.Matches(content);
        if (hits.Count < 3) return discovered;
        foreach (Match m in hits)
        {
            var u = m.Value.TrimEnd('.', ')', '`', ',');
            if (!GitHubService.IsAllowedSubscription(u)) continue;
            var lower = u.ToLowerInvariant();
            if (MetaSkipExtensions.Any(ext => lower.EndsWith(ext, StringComparison.Ordinal))) continue;
            if (MetaSkipSubstrings.Any(sub => lower.Contains(sub, StringComparison.Ordinal))) continue;
            if (existingUrls.TryAdd(u, 0))
                discovered.Add(u);
            if (discovered.Count >= 50) break;
        }
        return discovered;
    }

    private static async Task<MergeOutput> MergeAndExportAsync(
        GitHubService github, string[] urls, string subHealthPath,
        string registryGzPath, string sourceCacheGzPath, string seenKeysGzPath,
        string outputDir, ConcurrentDictionary<string, string> contentCache, CancellationToken ct)
    {
        var nowEpoch = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var cooldownCutoff = nowEpoch - SubCooldownHours * 3600L;
        var registry = LoadRegistry(registryGzPath, subHealthPath);
        var prevSourceCache = LoadSourceCache(sourceCacheGzPath);
        var prevSeenKeys = LoadSeenKeys(seenKeysGzPath);
        var nextSourceCache = new ConcurrentDictionary<string, List<string>>(StringComparer.Ordinal);
        var healthGate = new object();

        var rootUrlSet = new HashSet<string>(urls, StringComparer.Ordinal);
        var allUrls = MergeSubscriptionUrls(urls, registry.DerivedSubscriptions);
        var urlSet = new HashSet<string>(allUrls, StringComparer.Ordinal);
        var activeUrls = new List<string>();
        var cooledCount = 0;
        foreach (var u in allUrls)
        {
            if (registry.Subscriptions.TryGetValue(u, out var rec) &&
                rec.FailStreak >= SubFailThreshold && rec.LastFailEpoch >= cooldownCutoff)
            {
                cooledCount++;
                continue;
            }
            activeUrls.Add(u);
        }
        if (cooledCount > 0)
            Log($"订阅冷却池跳过 {cooledCount} 条连续失败≥{SubFailThreshold} 次且未满 {SubCooldownHours}h 的死链。");

        var shards = new DedupShard[ShardCount];
        for (var i = 0; i < ShardCount; i++) shards[i] = new DedupShard();
        var sourceYield = new ConcurrentDictionary<string, SourceYieldRecord>(StringComparer.Ordinal);
        var metaQueue = new ConcurrentQueue<string>();
        var metaSeen = new ConcurrentDictionary<string, byte>(StringComparer.Ordinal);
        foreach (var u in urlSet) metaSeen.TryAdd(u, 0);
        var derivedSubs = new ConcurrentDictionary<string, byte>(StringComparer.Ordinal);
        foreach (var u in registry.DerivedSubscriptions.Keys) derivedSubs.TryAdd(u, 0);
        long totalRaw = 0;
        long totalUnique = 0;
        var okCount = 0;
        var skipped = 0;
        var etag304Hits = 0;
        var memCacheHits = 0;
        var metaExpanded = 0;

        int AddLines(string source, List<string> lines, HashSet<string>? countAsNewLines = null, int? rawCount = null)
        {
            if (lines.Count == 0) return 0;
            var sy = sourceYield.GetOrAdd(source, u => new SourceYieldRecord { Url = u });
            var rawAdded = rawCount ?? lines.Count;
            var newAdded = 0;
            Interlocked.Add(ref totalRaw, rawAdded);

            foreach (var line in lines)
            {
                var key = NodeParser.GetNodeKey(line);
                var shard = shards[(int)(key.Hi & ShardMask)];
                lock (shard.Gate)
                {
                    if (shard.Map.TryGetValue(key, out var existing))
                    {
                        RegisterSource(existing, source);
                    }
                    else if (Interlocked.Read(ref totalUnique) < MemoryHardCap)
                    {
                        shard.Map[key] = new UniqueEntry
                        {
                            Key = key,
                            Uri = line,
                            Proto = NodeParser.GetProtocol(line),
                            Source = source,
                            SeenCount = 1,
                            IsClean = NodeParser.IsCleanNodeUri(line)
                        };
                        Interlocked.Increment(ref totalUnique);
                        if (countAsNewLines is null || countAsNewLines.Contains(line))
                            newAdded++;
                    }
                }
            }
            lock (sy)
            {
                sy.Raw += rawAdded;
                sy.UniqueNew += newAdded;
            }
            lock (healthGate)
            {
                if (registry.Subscriptions.TryGetValue(source, out var rec))
                {
                    rec.LastNodeCount = lines.Count;
                    rec.UniqueNew = newAdded;
                }
            }
            return newAdded;
        }

        void MarkOk(string url, string? etag, string? lastMod)
        {
            lock (healthGate)
            {
                var prev = registry.Subscriptions.TryGetValue(url, out var r) ? r : new SubHealthRecord();
                prev.FailStreak = 0;
                prev.LastOkEpoch = nowEpoch;
                // R5: 验证器必须与缓存正文同步覆盖 (无验证器则清空), 避免旧 ETag 与新缓存错配导致 304 自锁
                prev.ETag = string.IsNullOrWhiteSpace(etag) ? null : etag;
                prev.LastModified = string.IsNullOrWhiteSpace(lastMod) ? null : lastMod;
                registry.Subscriptions[url] = prev;
            }
        }

        void MarkFail(string url, string err)
        {
            lock (healthGate)
            {
                var prev = registry.Subscriptions.TryGetValue(url, out var r) ? r : new SubHealthRecord();
                prev.FailStreak++;
                prev.LastFailEpoch = nowEpoch;
                prev.LastError = err.Length > 80 ? err[..80] : err;
                registry.Subscriptions[url] = prev;
            }
        }

        using var limit = new SemaphoreSlim(32, 32);
        var prevTgCursors = new Dictionary<string, long>(registry.TgCursors, StringComparer.OrdinalIgnoreCase);
        foreach (var (ch, rec) in registry.TgChannels)
        {
            if (rec.LastPostId > 0) prevTgCursors[ch] = rec.LastPostId;
        }
        var tgSeedsPath = TelegramCollector.ResolveSeedsPath();
        var tgTask = TelegramCollector.FetchAllAsync(registry.TgChannels, registry.TgCursors, tgSeedsPath, Log, ct);

        async Task<List<string>?> ProcessUrlAsync(string url, bool allowMetaExpand)
        {
            await limit.WaitAsync(ct);
            try
            {
                List<string>? lines = null;
                string? etag = null;
                string? lastMod = null;
                if (SubscriptionFinder.TryTakeCachedContent(contentCache, url, out var cachedContent))
                {
                    Interlocked.Increment(ref memCacheHits);
                    lines = NodeParser.SplitNodeLines(cachedContent);
                    if (allowMetaExpand)
                    {
                        var extra = ExtractMetaSubUrls(cachedContent, metaSeen);
                        foreach (var eu in extra)
                        {
                            if (Interlocked.Increment(ref metaExpanded) <= MetaExpandMaxUrls)
                            {
                                metaQueue.Enqueue(eu);
                                derivedSubs.TryAdd(eu, 0);
                            }
                        }
                    }
                }
                else
                {
                    prevSourceCache.TryGetValue(url, out var prevLines);
                    string? prevEtag = null;
                    string? prevLastMod = null;
                    lock (healthGate)
                    {
                        if (registry.Subscriptions.TryGetValue(url, out var prevRec))
                        {
                            prevEtag = prevRec.ETag;
                            prevLastMod = prevRec.LastModified;
                        }
                    }
                    var canUse304 = prevLines is { Count: > 0 } && (!string.IsNullOrEmpty(prevEtag) || !string.IsNullOrEmpty(prevLastMod));
                    var res = await github.GetUrlConditionalAsync(
                        url,
                        canUse304 ? prevEtag : null,
                        canUse304 ? prevLastMod : null,
                        ct);
                    if (res.NotModified && prevLines is { Count: > 0 })
                    {
                        Interlocked.Increment(ref etag304Hits);
                        lines = prevLines;
                        etag = prevEtag;
                        lastMod = prevLastMod;
                    }
                    else if (res.Content is not null)
                    {
                        etag = res.ETag;
                        lastMod = res.LastModified;
                        lines = NodeParser.SplitNodeLines(res.Content);
                        if (allowMetaExpand)
                        {
                            var extra = ExtractMetaSubUrls(res.Content, metaSeen);
                            foreach (var eu in extra)
                            {
                                if (Interlocked.Increment(ref metaExpanded) <= MetaExpandMaxUrls)
                                {
                                    metaQueue.Enqueue(eu);
                                    derivedSubs.TryAdd(eu, 0);
                                }
                            }
                        }
                    }
                    else
                    {
                        throw new HttpRequestException("Subscription download failed.");
                    }
                }

                if (lines.Count == 0)
                    throw new InvalidDataException("不包含可解析节点。");

                if (lines.Count <= SourceCacheMaxPerUrl)
                    nextSourceCache[url] = lines;
                MarkOk(url, etag, lastMod);
                AddLines(url, lines);
                Interlocked.Increment(ref okCount);
                return lines;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (Exception ex) when (ex is HttpRequestException or InvalidDataException or InvalidOperationException or UriFormatException or OperationCanceledException or IOException)
            {
                MarkFail(url, ex.Message);
                Interlocked.Increment(ref skipped);
                Log($"跳过无法使用的订阅 {url}：{ex.Message}");
                return null;
            }
            finally { limit.Release(); }
        }

        await Task.WhenAll(activeUrls.Select(u => ProcessUrlAsync(u, allowMetaExpand: rootUrlSet.Contains(u))));

        // Meta 聚合索引 BFS 深度 1 递归拉取（如 twj0/subseek 等订阅目录）
        var expandedBatch = new List<string>();
        while (metaQueue.TryDequeue(out var eu)) expandedBatch.Add(eu);
        if (expandedBatch.Count > 0)
        {
            Log($"Meta 聚合索引递归发现 {expandedBatch.Count} 条额外订阅 URL，并发拉取中...");
            await Task.WhenAll(expandedBatch.Select(u => ProcessUrlAsync(u, allowMetaExpand: false)));
        }

        var tg = await tgTask;
        var tgFreshBag = new List<string>();
        var tgUniqueNewTotal = 0;
        var tgPreDedupValidTotal = 0;

        // S2-a: TG 发现的 GitHub/jsDelivr/GitLab/Codeberg 订阅走现有 ProcessUrlAsync
        var tgKnownSubs = new List<string>();
        foreach (var u in tg.KnownHostSubUrls)
        {
            if (metaSeen.TryAdd(u, 0) && tgKnownSubs.Count < TelegramCollector.TgSubExpandMaxUrls)
                tgKnownSubs.Add(u);
        }
        var tgSubOk = 0;
        if (tgKnownSubs.Count > 0)
        {
            Log($"TG 帖子发现 {tgKnownSubs.Count} 条代码托管订阅 URL，并入并发管线拉取...");
            await Task.WhenAll(tgKnownSubs.Select(async u =>
            {
                var gotLines = await ProcessUrlAsync(u, allowMetaExpand: false);
                if (gotLines is { Count: > 0 })
                {
                    Interlocked.Increment(ref tgSubOk);
                    lock (tgFreshBag) tgFreshBag.AddRange(gotLines);
                }
            }));
        }

        // S2-b: TG 帖子发现的第三方 HTTPS 订阅走 SSRF 防护独立拉取器
        bool IsSubCooled(string u)
        {
            lock (healthGate)
            {
                return registry.Subscriptions.TryGetValue(u, out var r)
                       && r.FailStreak >= SubFailThreshold
                       && r.LastFailEpoch >= cooldownCutoff;
            }
        }
        var (tgThirdPartyNodes, tgThirdPartyOk) = await TelegramCollector.FetchThirdPartySubsAsync(
            tg.ThirdPartySubUrls,
            registry.TgChannels,
            u => MarkOk(u, null, null),
            MarkFail,
            IsSubCooled,
            ct);
        tgSubOk += tgThirdPartyOk;
        if (tgThirdPartyNodes.Count > 0)
        {
            var subNew = AddLines("tg-sub://expanded", tgThirdPartyNodes);
            tgUniqueNewTotal += subNew;
            tgFreshBag.AddRange(tgThirdPartyNodes);
            Log($"TG 第三方订阅链接抓取成功 {tgThirdPartyOk}/{tg.ThirdPartySubUrls.Count}，新增节点 {subNew}（raw={tgThirdPartyNodes.Count}）。");
        }

        // 合并 TG 频道本轮新节点 + 按单频道修复后的滚动缓存逻辑（B4 分级封顶）
        var tgTopStats = new List<TgTopChannelItem>();
        var emptyNewSet = new HashSet<string>(StringComparer.Ordinal);
        foreach (var (src, pageLines) in tg.ChannelNodes)
        {
            var ch = src.StartsWith("tg://", StringComparison.Ordinal) ? src[5..] : src;
            var hadPrevCursor = prevTgCursors.TryGetValue(ch, out var pMax) && pMax > 0;
            TgChannelRecord? chRec;
            lock (registry.TgChannels)
            {
                registry.TgChannels.TryGetValue(ch, out chRec);
            }
            var cap = chRec is not null ? TelegramCollector.ComputeRollingCap(chRec) : TelegramCollector.RollingCapMid;
            var freshLines = tg.FreshNodes.TryGetValue(src, out var fl) ? fl : new List<string>();
            var freshSet = new HashSet<string>(freshLines, StringComparer.Ordinal);
            var freshRaw = tg.RoundStats.TryGetValue(ch, out var roundStat) ? roundStat.FreshRaw : freshLines.Count;
            var mergedTg = new List<string>(pageLines);
            if (hadPrevCursor && prevSourceCache.TryGetValue(src, out var oldTg) && oldTg.Count > 0)
            {
                var seenTg = new HashSet<string>(mergedTg, StringComparer.Ordinal);
                foreach (var oldLine in oldTg)
                {
                    if (mergedTg.Count >= cap) break;
                    if (seenTg.Add(oldLine)) mergedTg.Add(oldLine);
                }
            }
            if (mergedTg.Count > cap)
                mergedTg = mergedTg.Take(cap).ToList();
            nextSourceCache[src] = mergedTg;
            var chUniqueNew = AddLines(src, mergedTg, freshSet, freshRaw);
            var preDedupValid = freshLines.Count(NodeParser.IsCleanNodeUri);
            tgUniqueNewTotal += chUniqueNew;
            tgPreDedupValidTotal += preDedupValid;
            if (roundStat is not null)
                tg.RoundStats[ch] = roundStat with { UniqueNew = chUniqueNew };
            if (freshLines.Count > 0)
                tgFreshBag.AddRange(freshLines);

            if (chRec is not null)
            {
                lock (registry.TgChannels)
                {
                    chRec.LastUniqueNew = chUniqueNew;
                    // 若频道本轮产出的有效新节点与自身订阅链接重叠，不静默按 0 产惩罚
                    var effectiveYield = chUniqueNew > 0 ? chUniqueNew : (chRec.LastSubLinks > 0 ? preDedupValid : 0);
                    if (effectiveYield == 0)
                        chRec.ZeroNewStreak++;
                    else
                    {
                        chRec.ZeroNewStreak = 0;
                        chRec.CooldownCycles = 0;
                    }
                    chRec.DensityScore = TelegramCollector.ComputeDensityScore(chRec.DensityScore, freshRaw, effectiveYield, chRec.LastSubLinks);
                    chRec.RollingCap = TelegramCollector.ComputeRollingCap(chRec);
                    if (chRec.ZeroNewStreak >= 8 && chRec.LastRaw == 0 && chRec.Source != "builtin")
                        chRec.Status = "cooldown";
                    if (chRec.LastPostId > 0)
                        registry.TgCursors[ch] = chRec.LastPostId;
                }
                tgTopStats.Add(new TgTopChannelItem(
                    ch,
                    freshRaw,
                    chUniqueNew,
                    chRec.LastSubLinks,
                    chRec.LastPagesScanned,
                    chRec.HitPageCap,
                    chRec.DensityScore,
                    chRec.Status,
                    preDedupValid));
            }
        }
        var channelsWithNodes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var key in tg.ChannelNodes.Keys)
            channelsWithNodes.Add(key.StartsWith("tg://", StringComparison.Ordinal) ? key[5..] : key);
        foreach (var (ch, _) in tg.RoundStats)
        {
            if (channelsWithNodes.Contains(ch)) continue;
            TgChannelRecord? chRec;
            lock (registry.TgChannels)
                registry.TgChannels.TryGetValue(ch, out chRec);
            if (chRec is null) continue;
            lock (registry.TgChannels)
            {
                chRec.LastUniqueNew = 0;
                chRec.ZeroNewStreak++;
                chRec.DensityScore = TelegramCollector.ComputeDensityScore(chRec.DensityScore, 0, 0, 0);
                chRec.RollingCap = TelegramCollector.ComputeRollingCap(chRec);
                if (chRec.ZeroNewStreak >= 8 && chRec.LastRaw == 0 && chRec.Source != "builtin")
                    chRec.Status = "cooldown";
                if (chRec.LastPostId > 0)
                    registry.TgCursors[ch] = chRec.LastPostId;
            }
            tgTopStats.Add(new TgTopChannelItem(
                ch,
                0,
                0,
                0,
                chRec.LastPagesScanned,
                chRec.HitPageCap,
                chRec.DensityScore,
                chRec.Status,
                0));
        }
        // 保留本轮无新帖的活跃频道滚动缓存，避免增量模式丢失近期有效节点。
        foreach (var (src, oldTg) in prevSourceCache)
        {
            if (src.StartsWith("tg://", StringComparison.Ordinal) && !nextSourceCache.ContainsKey(src) && oldTg.Count > 0)
            {
                var ch = src[5..];
                TgChannelRecord? chRec;
                lock (registry.TgChannels)
                    registry.TgChannels.TryGetValue(ch, out chRec);
                if (chRec is null || chRec.Status == "dead") continue;
                var cap = chRec is not null ? TelegramCollector.ComputeRollingCap(chRec) : TelegramCollector.RollingCapMid;
                var trimmed = oldTg.Count > cap ? oldTg.Take(cap).ToList() : oldTg;
                nextSourceCache[src] = trimmed;
                AddLines(src, trimmed, emptyNewSet, 0);
            }
        }
        // 同步 registry.TgCursors 供向后兼容；裁剪已移除频道的残留游标，避免下一轮被 legacy 迁移复活
        // 同期校验：避免未使用的 TG 内部变量产生 CS0219 / CS8602 警告
        registry.Version = 2;
        lock (registry.TgChannels)
        {
            var validCursors = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
            foreach (var (ch, rec) in registry.TgChannels)
            {
                if (rec.LastPostId > 0) validCursors[ch] = rec.LastPostId;
            }
            registry.TgCursors = validCursors;
            registry.DerivedSubscriptions = new Dictionary<string, byte>(derivedSubs, StringComparer.Ordinal);
        }

        // 仅保留本轮 TG 新抓节点（不含滚动旧缓存），用于下游 prepare 优先队列
        var tgFreshSeen = new HashSet<NodeKey>();
        var tgFreshList = new List<string>(Math.Min(tgFreshBag.Count, TelegramCollector.TgFreshMaxNodes));
        foreach (var u in tgFreshBag)
        {
            if (tgFreshList.Count >= TelegramCollector.TgFreshMaxNodes) break;
            if (!NodeParser.IsCleanNodeUri(u)) continue;
            if (tgFreshSeen.Add(NodeParser.GetNodeKey(u)))
                tgFreshList.Add(u);
        }

        var allEntries = new List<UniqueEntry>((int)Math.Min(totalUnique + 16, MemoryHardCap));
        foreach (var shard in shards)
        {
            lock (shard.Gate) allEntries.AddRange(shard.Map.Values);
        }
        // C3: 空轮直接抛异常, 不再先把 registry / source_cache 用空结果覆盖掉 (旧文件保持上一轮内容)
        if (allEntries.Count == 0)
            throw new InvalidDataException("所有订阅下载与频道抓取均未产出可用节点，未覆盖结果。");

        // 确定性排序：多源共振频次降序 → 16B NodeKey 升序
        var ordered = allEntries
            .OrderByDescending(e => e.SeenCount)
            .ThenBy(e => e.Key)
            .ToList();

        var cleanList = ordered.Where(e => e.IsClean).Select(e => e.Uri).ToList();
        var deltaList = prevSeenKeys.Count > 0
            ? ordered.Where(e => !prevSeenKeys.Contains(e.Key)).Select(e => e.Uri).ToList()
            : ordered.Where(e => e.IsClean).Select(e => e.Uri).ToList();
        var compatList = ordered.Take(CompatMaxNodes).Select(e => e.Uri).ToList();
        var hotList = ordered.Where(e => e.SeenCount >= 2).Take(HotMaxNodes).Select(e => e.Uri).ToList();

        var byProto = ordered
            .GroupBy(e => e.Proto, StringComparer.Ordinal)
            .OrderByDescending(g => g.Count())
            .ToDictionary(g => g.Key, g => g.Count(), StringComparer.Ordinal);

        // R5: 先并行替换 6 路输出 (任一失败则 seen_keys/状态文件均不推进),
        // 全部成功后再落盘 seen_keys, 最后依次落盘 source_cache 与 registry (防止 ETag 超前于缓存导致 304 自锁)。
        var allNodesTask = WriteGzipLinesAsync(Path.Combine(outputDir, "all-nodes.txt.gz"), ordered.Select(e => e.Uri));
        var cleanTask = WriteGzipLinesAsync(Path.Combine(outputDir, "clean-high-signal.txt.gz"), cleanList);
        var deltaTask = WriteGzipLinesAsync(Path.Combine(outputDir, "delta-added.txt.gz"), deltaList);
        var tgFreshTask = WriteGzipLinesAsync(Path.Combine(outputDir, "tg-fresh.txt.gz"), tgFreshList);
        var compatTask = WriteGzipLinesAsync(Path.Combine(outputDir, "subscriptions.txt.gz"), compatList);
        var hotTask = WriteGzipLinesAsync(Path.Combine(outputDir, "hot.txt.gz"), hotList);
        await Task.WhenAll(allNodesTask, cleanTask, deltaTask, tgFreshTask, compatTask, hotTask);
        var allNodesBytes = await allNodesTask;
        var cleanBytes = await cleanTask;
        var deltaBytes = await deltaTask;
        var tgFreshBytes = await tgFreshTask;
        var compatBytes = await compatTask;
        var hotBytes = await hotTask;
        await SaveSeenKeysAsync(seenKeysGzPath, ordered);
        SaveSourceCache(sourceCacheGzPath, nextSourceCache);
        SaveRegistry(registryGzPath, subHealthPath, registry, nowEpoch);

        var topSources = sourceYield.Values
            .OrderByDescending(s => s.UniqueNew)
            .ThenByDescending(s => s.Raw)
            .Take(50)
            .Select(s => new { url = s.Url, raw = s.Raw, unique_new = s.UniqueNew })
            .ToArray();

        var manifest = new
        {
            updated_utc = DateTimeOffset.UtcNow.ToString("O"),
            total_raw = totalRaw,
            total_unique = ordered.Count,
            clean_count = cleanList.Count,
            delta_count = deltaList.Count,
            compat_count = compatList.Count,
            hot_count = hotList.Count,
            all_nodes_bytes = allNodesBytes,
            clean_bytes = cleanBytes,
            delta_bytes = deltaBytes,
            compat_bytes = compatBytes,
            hot_bytes = hotBytes,
            tg_fresh_bytes = tgFreshBytes,
            clean_soft_limit_bytes = CleanPoolSoftLimitBytes,
            clean_over_soft_limit = cleanBytes > CleanPoolSoftLimitBytes,
            sources_ok = okCount,
            sources_skipped = skipped,
            sources_cooled = cooledCount,
            etag_304_hits = etag304Hits,
            mem_cache_hits = memCacheHits,
            meta_expanded = expandedBatch.Count,
            tg_incremental_channels = tg.IncrementalHits,
            tg_channels_total = registry.TgChannels.Count,
            tg_channels_active = registry.TgChannels.Count(kv => kv.Value.Status == "active"),
            tg_channels_candidate = registry.TgChannels.Count(kv => kv.Value.Status == "candidate"),
            tg_channels_ok = tg.ChannelsOk,
            tg_channels_failed = tg.ChannelsFailed,
            tg_channels_429 = tg.Channels429,
            tg_raw = tg.TotalFetched,
            tg_fresh_raw = tg.FreshTotal,
            tg_fresh_exported = tgFreshList.Count,
            tg_unique_new = tgUniqueNewTotal,
            tg_pre_dedup_valid = tgPreDedupValidTotal,
            tg_sub_urls_found = tg.SubUrlsFound,
            tg_sub_urls_ok = tgSubOk,
            tg_bfs_discovered = tg.BfsDiscovered.Count,
            tg_docs_found = tg.DocsFound,
            tg_docs_ok = tg.DocsOk,
            tg_top_channels = tgTopStats.OrderByDescending(x => x.unique_new).ThenByDescending(x => x.raw).Take(30).ToArray(),
            tg_failed_samples = tg.FailedSamples,
            all_gz_url = ReleaseBase + "all-nodes.txt.gz",
            clean_gz_url = ReleaseBase + "clean-high-signal.txt.gz",
            delta_gz_url = ReleaseBase + "delta-added.txt.gz",
            tg_fresh_gz_url = ReleaseBase + "tg-fresh.txt.gz",
            hot_gz_url = ReleaseBase + "hot.txt.gz",
            compat_gz_url = ReleaseBase + "subscriptions.txt.gz",
            by_proto = byProto,
            top_sources = topSources
        };

        Log($"共跳过 {skipped} 条失效订阅，冷却 {cooledCount} 条，成功 {okCount} 条（304复用 {etag304Hits} | 内存直传 {memCacheHits} | Meta递归 +{expandedBatch.Count}）。");
        Log($"合并 {totalRaw} 条节点，32 分片去重后 {ordered.Count} 条（clean={cleanList.Count} | delta={deltaList.Count} | hot≥2={hotList.Count}）。");
        Log($"输出体积（解压后估算）：all={FormatMiB(allNodesBytes)} clean={FormatMiB(cleanBytes)} delta={FormatMiB(deltaBytes)} hot={FormatMiB(hotBytes)} compat={FormatMiB(compatBytes)} tg-fresh={FormatMiB(tgFreshBytes)}。");
        if (cleanBytes > CleanPoolSoftLimitBytes)
            Log($"警告：clean-high-signal 解压体积 {FormatMiB(cleanBytes)} 超过 {FormatMiB(CleanPoolSoftLimitBytes)} 软上限，下游可能拒绝主池。");
        Log($"协议分布：{string.Join(", ", byProto.Select(kv => $"{kv.Key}={kv.Value}"))}");

        return new MergeOutput(
            JsonSerializer.Serialize(manifest, PrettyJson) + "\n",
            (int)Math.Min(totalRaw, int.MaxValue),
            ordered.Count,
            cleanList.Count,
            deltaList.Count,
            compatList.Count,
            hotList.Count,
            etag304Hits,
            expandedBatch.Count);
    }

    private static string FindRepoRoot()
    {
        var overrideRoot = Environment.GetEnvironmentVariable("COLLECTOR_ROOT");
        if (!string.IsNullOrWhiteSpace(overrideRoot))
        {
            var full = Path.GetFullPath(overrideRoot);
            Directory.CreateDirectory(full);
            return full;
        }
        foreach (var start in new[] { Directory.GetCurrentDirectory(), AppContext.BaseDirectory })
        {
            var dir = new DirectoryInfo(Path.GetFullPath(start));
            while (dir is not null)
            {
                if (File.Exists(Path.Combine(dir.FullName, "collector", "Discover", "Discover.csproj")))
                    return Path.Combine(dir.FullName, "runtime", "collector_work");
                dir = dir.Parent;
            }
        }
        throw new DirectoryNotFoundException("找不到 FreeProxy-sub 采集目录（collector/Discover/Discover.csproj）；请设置 COLLECTOR_ROOT。");
    }
}
