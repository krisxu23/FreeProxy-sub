using System.Text.Json;
using ProxyNodeHub;

namespace ProxyNodeHub.Discover;

public sealed record DiscoverySettings(
    int RepoCount = 10,
    int InactiveDays = 7,
    int AnalysisConcurrency = 1,
    bool SkipSearched = false,
    bool SkipFavorites = false,
    int SearchHistoryDays = 1,
    string DownloadMirror = "");

public sealed record DiscoverySnapshot(
    DateTimeOffset GeneratedAt,
    RepoInfo[] Repositories,
    string[] Subscriptions,
    int FailedSearches = 0,
    int FailedRepositories = 0,
    int FailedDownloads = 0);

public sealed record LogEntry(DateTimeOffset At, string Message);

public sealed record RunHistory(
    DateTimeOffset StartedAt,
    DateTimeOffset FinishedAt,
    bool Success,
    int Subscriptions,
    string? Error,
    LogEntry[] Logs);

public sealed record SearchMemory(string FullName, DateTimeOffset SearchedAt);

public sealed record CollectorState(
    DiscoverySettings Settings,
    DiscoverySnapshot? Current,
    RepoInfo[] Favorites,
    RunHistory[] History)
{
    public SearchMemory[] SearchHistory { get; init; } = [];
}

/// <summary>无头采集专用轻量状态存储（取代原 Web 版 StateStore，零 ASP.NET 依赖，不落盘运行日志）。</summary>
public sealed class CollectorStateStore
{
    private readonly string path;
    private readonly object gate = new();
    private CollectorState state;

    public static readonly JsonSerializerOptions JsonOptions = new()
    {
        IncludeFields = true,
        PropertyNameCaseInsensitive = true
    };

    public CollectorState State => Volatile.Read(ref state);

    public CollectorStateStore(string directory, DiscoverySettings defaults)
    {
        Directory.CreateDirectory(directory);
        path = Path.Combine(directory, "collector_state.json");
        if (File.Exists(path))
        {
            try
            {
                var loaded = JsonSerializer.Deserialize<CollectorState>(File.ReadAllText(path), JsonOptions);
                if (loaded is null || loaded.Settings is null)
                    throw new InvalidDataException("Invalid collector state.");
                var current = loaded.Current;
                if (current is not null)
                {
                    var repos = (current.Repositories ?? []).Where(r => r is not null).ToArray();
                    foreach (var r in repos)
                    {
                        r.FullName ??= "";
                        r.Links ??= new();
                        r.Links = r.Links.Where(l => l is not null).ToList();
                        foreach (var l in r.Links) l.Url ??= "";
                    }
                    current = current with
                    {
                        Repositories = repos,
                        Subscriptions = (current.Subscriptions ?? []).Where(u => u is not null).ToArray()
                    };
                }
                state = loaded with
                {
                    Current = current,
                    Favorites = (loaded.Favorites ?? []).Where(r => r is not null).ToArray(),
                    History = (loaded.History ?? []).Where(h => h is not null).ToArray(),
                    SearchHistory = (loaded.SearchHistory ?? []).Where(h => h is not null).ToArray()
                };
                return;
            }
            catch (Exception ex) when (ex is JsonException or InvalidDataException)
            {
                var backup = $"{path}.corrupt-{DateTimeOffset.UtcNow.ToUnixTimeSeconds()}-{Guid.NewGuid():N}";
                try { File.Move(path, backup, overwrite: true); }
                catch (Exception moveEx) { Console.Error.WriteLine($"[state] 备份损坏文件失败：{moveEx.GetType().Name}: {moveEx.Message}"); }
                Console.Error.WriteLine($"[state] 读取 collector_state.json 失败，已重置：{ex.GetType().Name}: {ex.Message}");
            }
        }
        state = new(defaults, null, [], []);
    }

    public static HashSet<string> ExplorationExclusions(CollectorState source, DateTimeOffset now)
    {
        var excluded = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (source.Settings.SkipSearched)
            excluded.UnionWith(source.SearchHistory
                .Where(h => h.SearchedAt > now.AddDays(-source.Settings.SearchHistoryDays))
                .Select(h => h.FullName));
        if (source.Settings.SkipFavorites)
            excluded.UnionWith(source.Favorites.Select(r => r.FullName));
        return excluded;
    }

    public void ClearLogs()
    {
        lock (gate)
        {
            var next = state with { History = state.History.Select(h => h with { Logs = [] }).ToArray() };
            AtomicFile.Write(path, JsonSerializer.Serialize(next, JsonOptions));
            Volatile.Write(ref state, next);
        }
    }

    public void FinishRun(DiscoverySnapshot? snapshot, RunHistory run, string[]? searched = null, bool merge = false)
    {
        lock (gate)
        {
            var current = state.Current;
            if (snapshot is not null)
            {
                if (merge && current is not null)
                {
                    var snapshotRepos = (snapshot.Repositories ?? []).Where(r => r is not null).ToArray();
                    var replacements = new Dictionary<string, RepoInfo>(StringComparer.OrdinalIgnoreCase);
                    foreach (var r in snapshotRepos) replacements.TryAdd(r.FullName ?? "", r);
                    var currentRepos = (current.Repositories ?? []).Where(r => r is not null).ToArray();
                    var untouched = currentRepos.Where(r => !replacements.ContainsKey(r.FullName ?? "")).ToArray();
                    var replacedUrls = currentRepos
                        .Where(r => replacements.ContainsKey(r.FullName ?? ""))
                        .SelectMany(r => r.Links ?? []).Where(l => l is not null).Select(l => l.Url ?? "").ToHashSet(StringComparer.Ordinal);
                    var untouchedUrls = untouched.SelectMany(r => r.Links ?? []).Where(l => l is not null).Select(l => l.Url ?? "").ToHashSet(StringComparer.Ordinal);
                    var repos = untouched.Concat(snapshotRepos).OrderByDescending(r => r.Score).ToArray();
                    var subs = (current.Subscriptions ?? [])
                        .Where(u => u is not null && (!replacedUrls.Contains(u) || untouchedUrls.Contains(u)))
                        .Concat((snapshot.Subscriptions ?? []).Where(u => u is not null))
                        .Distinct(StringComparer.Ordinal)
                        .ToArray();
                    current = snapshot with { Repositories = repos, Subscriptions = subs };
                }
                else
                {
                    current = snapshot;
                }
            }
            var slimRun = run with { Logs = [] };
            var memory = (searched ?? [])
                .Select(n => new SearchMemory(n, run.FinishedAt))
                .Concat(state.SearchHistory ?? [])
                .Where(h => h is not null && h.SearchedAt >= run.FinishedAt.AddDays(-30))
                .DistinctBy(h => h.FullName, StringComparer.OrdinalIgnoreCase)
                .ToArray();
            var next = state with
            {
                Current = current,
                History = new[] { slimRun }.Concat((state.History ?? []).Where(h => h is not null).Take(19)).ToArray(),
                SearchHistory = memory
            };
            AtomicFile.Write(path, JsonSerializer.Serialize(next, JsonOptions));
            Volatile.Write(ref state, next);
        }
    }
}
