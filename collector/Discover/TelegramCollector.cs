using System.Collections.Concurrent;
using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using ProxyNodeHub;

namespace ProxyNodeHub.Discover;

internal sealed class TgChannelRecord
{
    public string Status { get; set; } = "candidate"; // candidate | active | cooldown | dead
    public long LastPostId { get; set; }
    public int FailStreak { get; set; }
    public int ZeroNewStreak { get; set; }
    public int CooldownCycles { get; set; }
    public int LastRaw { get; set; }
    public int LastUniqueNew { get; set; }
    public int LastSubLinks { get; set; }
    public int LastPagesScanned { get; set; }
    public bool HitPageCap { get; set; }
    public double DensityScore { get; set; }
    public long LastOkEpoch { get; set; }
    public long LastFailEpoch { get; set; }
    public string LastError { get; set; } = "";
    public string Source { get; set; } = "seed"; // builtin | search | bfs | seed
    public int RollingCap { get; set; } = TelegramCollector.RollingCapMid;
}

internal sealed record TgChannelRoundStat(
    string Handle,
    int Raw,
    int FreshRaw,
    int UniqueNew,
    int SubLinks,
    int PagesScanned,
    bool HitPageCap,
    string Status,
    double DensityScore,
    bool WasTrial);

internal sealed record TgFetchResult(
    Dictionary<string, List<string>> ChannelNodes,
    Dictionary<string, List<string>> FreshNodes,
    List<string> KnownHostSubUrls,
    List<string> ThirdPartySubUrls,
    Dictionary<string, TgChannelRoundStat> RoundStats,
    List<string> BfsDiscovered,
    List<string> FailedSamples,
    int TotalFetched,
    int FreshTotal,
    int IncrementalHits,
    int ChannelsOk,
    int ChannelsFailed,
    int Channels429,
    int DocsFound,
    int DocsOk,
    int SubUrlsFound);

internal static class TelegramCollector
{
    internal const int MaxActivePool = 400;
    internal const int MaxCandidatePool = 600;
    internal const int ActivePerRound = 120;
    internal const int TopPinnedActive = 60;
    internal const int TrialCandidatesPerRound = 30;

    internal const int InitialPagesAfterPromotion = 15;
    internal const int IncrementalBasePages = 6;
    internal const int IncrementalHighPages = 18;
    internal const int IncrementalLowPages = 2;

    internal const int RollingCapHigh = 3_000;
    internal const int RollingCapMid = 1_000;
    internal const int RollingCapLow = 300;
    internal const int TgFreshMaxNodes = 50_000;

    internal const int TgBfsMaxNewPerRound = 80;
    internal const int TgSubExpandMaxUrls = 100;
    internal const int TgMaxDocsPerRound = 30;
    internal const int TgMaxDocBytes = 1_572_864; // 1.5 MiB
    internal const int TgMaxSubBytes = 2_097_152; // 2.0 MiB
    internal const int TgPageTimeoutSec = 8;
    internal const int TgMaxPageBytes = 8 * 1024 * 1024; // 8 MiB
    internal const int TgSubTimeoutSec = 8;
    internal const int Tg429BackoffThreshold = 3;
    internal const int Tg429StopThreshold = 10;
    internal const int CooldownFailHours = 48;
    internal const int CooldownZeroHours = 72;
    internal const int MaxCooldownCycles = 3;
    internal const int DeadCooldownDays = 14;

    internal static readonly string[] BuiltinChannels =
    [
        "v2rayng_org", "v2ray_free_conf", "PrivateVPNs", "FreeV2rays",
        "v2ray_configs_pool", "ConfigsHUB", "Hope_Net", "OutlineVpnOfficial",
        "meli_proxyy", "V2rayNGn", "forwardv2ray", "vpnfail_v2ray",
        "v2rayng_vpn", "Free_V2ray_Configs", "V2rayNG_Fast", "shadowsocks_v2ray",
        "v2ray_alpha", "vless_vmess_trojan", "v2ray_config_free", "V2rayCollector",
        "ConfigV2rayNG", "FreeV2rayVPN", "ShadowsocksM", "trojan_vpn",
        "v2ray_ng_free", "V2rayNG_Config", "v2ray_sub", "proxy_kafee",
        "V2rayNG3", "v2ray_reality", "hysteria2_free", "v2ray_iran",
        "free_configs_v2ray", "V2rayFreeConfig", "oneclickvpnkeys", "v2ray_outlineir",
        "server_v2ray", "DirectVPN", "V2ray_Official", "freev2rayng"
    ];

    private static readonly HashSet<string> BlockedHandles = new(StringComparer.OrdinalIgnoreCase)
    {
        "s", "share", "joinchat", "addstickers", "addemoji", "proxy", "socks", "iv",
        "login", "c", "bot", "bots", "telegram", "durov", "username", "channel",
        "contact", "support", "admin", "info", "news", "addlist", "boost", "giftcode",
        "nft", "stars", "premium", "invoice", "m", "setlanguage", "confirmphone",
        "t", "me", "http", "https", "www", "raw", "main", "master"
    };

    private static readonly string[] ProxyContextKeywords =
    [
        "vless", "vmess", "trojan", "shadowsocks", "hysteria", "hy2", "tuic", "anytls",
        "v2ray", "xray", "clash", "sing-box", "singbox", "config", "sub", "节点", "订阅"
    ];

    private static readonly string[] SpamKeywords =
    [
        "casino", "betting", "crypto signal", "airdrop", "18+", "porn", "博彩", "兼职刷单"
    ];

    private static readonly string[] SubShapeTokens =
    [
        "/sub", "subscribe", "v2ray", "clash", "sing-box", "singbox", "config",
        "nodes", "node", "/link", "token=", "b64", ".txt", ".yaml", ".yml"
    ];

    private static readonly string[] BlockedSubHosts =
    [
        "t.me", "telegram.org", "telesco.pe", "youtube.com", "youtu.be", "google.com",
        "twitter.com", "x.com", "instagram.com", "facebook.com", "tiktok.com",
        "reddit.com", "discord.com", "discord.gg"
    ];

    private static readonly string[] BlockedSubExtensions =
    [
        ".apk", ".zip", ".rar", ".7z", ".mp4", ".mkv", ".avi", ".jpg", ".jpeg", ".png",
        ".gif", ".webp", ".svg", ".pdf", ".exe", ".msi", ".dmg", ".css", ".js"
    ];

    private static readonly Regex TgUriRegex = new(
        @"(?:vmess|vless|trojan|ss|ssr|hy2|hysteria2|hysteria|tuic|anytls|socks5h?|https)://[^\s""'<>\\`<]+",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex TgPostIdRegex = new(
        @"data-post=""[^/""]+/(\d+)""",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex MsgTextOpenRegex = new(
        @"<div\b[^>]*\bclass\s*=\s*""[^""]*\btgme_widget_message_text\b[^""]*""[^>]*>",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    // R4-23: 用线性扫描替代 `<(script|style)...>.*?</\1>` 正则, 避免未闭合标签下的 O(n²) 回溯
    private static string StripScriptStyle(string html)
    {
        if (string.IsNullOrEmpty(html)) return html;
        var sb = new System.Text.StringBuilder(html.Length);
        var i = 0;
        var n = html.Length;
        while (i < n)
        {
            if (html[i] == '<' && i + 1 < n && (html[i + 1] == 's' || html[i + 1] == 'S'))
            {
                var rest = html.AsSpan(i);
                var isScript = rest.Length > 7 && rest.Slice(0, 7).Equals("<script", StringComparison.OrdinalIgnoreCase)
                    && (rest.Length == 7 || rest[7] == '>' || rest[7] == ' ' || rest[7] == '\t' || rest[7] == '\n' || rest[7] == '\r' || rest[7] == '/');
                var isStyle = rest.Length > 6 && rest.Slice(0, 6).Equals("<style", StringComparison.OrdinalIgnoreCase)
                    && (rest.Length == 6 || rest[6] == '>' || rest[6] == ' ' || rest[6] == '\t' || rest[6] == '\n' || rest[6] == '\r' || rest[6] == '/');
                if (isScript || isStyle)
                {
                    var openEnd = html.IndexOf('>', i);
                    if (openEnd < 0) { sb.Append(html, i, n - i); break; }
                    // R5: 自闭合 <script ... /> 只跳过标签本身, 不丢弃后续正文
                    if (openEnd > i && html[openEnd - 1] == '/') { i = openEnd + 1; continue; }
                    var closeTag = isScript ? "</script" : "</style";
                    var closeIdx = -1;
                    var searchFrom = openEnd + 1;
                    while (searchFrom < n)
                    {
                        var candidate = html.IndexOf(closeTag, searchFrom, StringComparison.OrdinalIgnoreCase);
                        if (candidate < 0) break;
                        var after = candidate + closeTag.Length;
                        // R5: 要求结束标签名边界, 避免 </scripture> 被误认作 </script>
                        if (after >= n || html[after] == '>' || char.IsWhiteSpace(html[after]))
                        {
                            closeIdx = candidate;
                            break;
                        }
                        searchFrom = candidate + 1;
                    }
                    if (closeIdx < 0) { i = n; break; }  // 未闭合: 丢弃剩余内容
                    var closeEnd = html.IndexOf('>', closeIdx);
                    i = closeEnd < 0 ? n : closeEnd + 1;
                    continue;
                }
            }
            sb.Append(html[i]);
            i++;
        }
        return sb.ToString();
    }

    private static readonly Regex CodeBlockRegex = new(
        @"<(?:pre|code)[^>]*>(.*?)</(?:pre|code)>",
        RegexOptions.IgnoreCase | RegexOptions.Singleline | RegexOptions.Compiled);

    private static readonly Regex HtmlBreakRegex = new(
        @"<br\s*/?>|</p>",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex HtmlTagRegex = new(
        @"<[^>]+>",
        RegexOptions.Compiled);

    private static readonly Regex B64CandidateRegex = new(
        @"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/=_-]{80,}(?![A-Za-z0-9+/=_-])",
        RegexOptions.Compiled);

    private static readonly Regex AnchorTagRegex = new(
        @"<a\b[^>]*>",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex HrefAttrRegex = new(
        @"\bhref\s*=\s*""([^""]+)""",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex ClassAttrRegex = new(
        @"\bclass\s*=\s*""([^""]*)""",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex TmeForwardHrefRegex = new(
        @"^https?://t\.me/([A-Za-z][A-Za-z0-9_]{4,31})(?:/|$|\?)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex TmeMentionRegex = new(
        @"(?:https?://t\.me/(?:s/)?|@)([A-Za-z][A-Za-z0-9_]{4,31})(?=[/?#""'\s\),;<>\]`]|$)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex HandleShapeRegex = new(
        @"^[A-Za-z][A-Za-z0-9_]{4,31}$",
        RegexOptions.Compiled);

    private static readonly Regex HttpsUrlRegex = new(
        @"https://[^\s""'<>\\`)}\],;]+",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex HrefUrlRegex = new(
        @"\bhref\s*=\s*[""'](https://[^""']+)[""']",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex DocBlockRegex = new(
        @"<a\b(?=[^>]*\bclass\s*=\s*""[^""]*\btgme_widget_message_document_wrap\b[^""]*"")(?=[^>]*\bhref\s*=\s*""(https://[^""]+)"")[^>]*>.{0,2000}?class\s*=\s*""[^""]*\btgme_widget_message_document_title\b[^""]*""[^>]*>([^<]+)</div>.{0,1000}?class\s*=\s*""[^""]*\btgme_widget_message_document_extra\b[^""]*""[^>]*>([^<]+)</div>",
        RegexOptions.IgnoreCase | RegexOptions.Singleline | RegexOptions.Compiled,
        TimeSpan.FromSeconds(2));

    private static readonly Regex DocSizeRegex = new(
        @"([\d.]+)\s*(B|KB|MB|GB)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex TgCdnHostRegex = new(
        @"^cdn\d*\.(?:telegram-cdn\.org|telesco\.pe)$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private sealed class SeedFileModel
    {
        public List<SeedEntryModel>? Channels { get; set; }
    }

    private sealed class SeedEntryModel
    {
        public string? Handle { get; set; }
    }

    internal static bool IsValidHandle(string handle)
    {
        if (string.IsNullOrWhiteSpace(handle) || handle.Contains('+')) return false;
        if (!HandleShapeRegex.IsMatch(handle)) return false;
        if (BlockedHandles.Contains(handle)) return false;
        if (handle.EndsWith("bot", StringComparison.OrdinalIgnoreCase)) return false;
        return true;
    }

    internal static string? ResolveSeedsPath()
    {
        var envPath = Environment.GetEnvironmentVariable("FREESUB_TG_SEEDS_PATH");
        if (!string.IsNullOrWhiteSpace(envPath) && File.Exists(envPath))
            return Path.GetFullPath(envPath);

        foreach (var start in new[] { Directory.GetCurrentDirectory(), AppContext.BaseDirectory })
        {
            var dir = new DirectoryInfo(Path.GetFullPath(start));
            while (dir is not null)
            {
                var candidate = Path.Combine(dir.FullName, "config", "tg_seeds.json");
                if (File.Exists(candidate)) return candidate;
                dir = dir.Parent;
            }
        }
        return null;
    }

    internal static int SyncSeeds(
        Dictionary<string, TgChannelRecord> channels,
        Dictionary<string, long> legacyCursors,
        string? seedsPath)
    {
        // 旧格式游标仅在频道表为空（首次迁移）时回填，避免 PrunePools 已移除频道被复活
        if (channels.Count == 0)
        {
            foreach (var (ch, cur) in legacyCursors)
            {
                if (!IsValidHandle(ch)) continue;
                if (!channels.TryGetValue(ch, out var rec))
                {
                    rec = new TgChannelRecord { Status = "active", Source = "builtin", LastPostId = cur };
                    channels[ch] = rec;
                }
                else if (cur > rec.LastPostId)
                {
                    rec.LastPostId = cur;
                }
            }
        }

        foreach (var ch in BuiltinChannels)
        {
            if (!channels.TryGetValue(ch, out var rec))
            {
                channels[ch] = new TgChannelRecord { Status = "active", Source = "builtin" };
            }
            else if (rec.Status == "candidate" && rec.LastOkEpoch == 0 && rec.LastFailEpoch == 0)
            {
                rec.Status = "active";
                rec.Source = "builtin";
            }
        }

        var seedsAdded = 0;
        if (!string.IsNullOrWhiteSpace(seedsPath) && File.Exists(seedsPath))
        {
            try
            {
                var doc = JsonSerializer.Deserialize<SeedFileModel>(
                    File.ReadAllText(seedsPath),
                    new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
                foreach (var item in doc?.Channels ?? [])
                {
                    if (item is null) continue;
                    var h = item.Handle?.Trim();
                    if (string.IsNullOrEmpty(h) || !IsValidHandle(h)) continue;
                    if (!channels.ContainsKey(h))
                    {
                        channels[h] = new TgChannelRecord { Status = "candidate", Source = "seed" };
                        seedsAdded++;
                    }
                }
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[tg] 读取 tg_seeds.json 失败：{ex.GetType().Name}: {ex.Message}");
            }
        }
        return seedsAdded;
    }

    internal static void PrunePools(Dictionary<string, TgChannelRecord> channels, long nowEpoch)
    {
        var deadCutoff = nowEpoch - DeadCooldownDays * 86400L;
        foreach (var (h, rec) in channels.ToList())
        {
            if (rec.Status == "cooldown" && rec.Source != "builtin" &&
                ((rec.FailStreak == 0 && rec.LastOkEpoch > 0 && rec.LastOkEpoch < deadCutoff) ||
                 (rec.FailStreak >= 3 && rec.LastFailEpoch > 0 && rec.LastFailEpoch < deadCutoff)))
            {
                rec.Status = "dead";
                if (rec.LastFailEpoch == 0) rec.LastFailEpoch = nowEpoch;
            }
        }

        var active = channels
            .Where(kv => kv.Value.Status == "active")
            .OrderByDescending(kv => kv.Value.DensityScore)
            .ThenByDescending(kv => kv.Value.LastOkEpoch)
            .ToList();
        for (var i = MaxActivePool; i < active.Count; i++)
            active[i].Value.Status = "candidate";

        var candidates = channels
            .Where(kv => kv.Value.Status == "candidate")
            .OrderByDescending(kv => kv.Value.Source == "search" ? 2 : kv.Value.Source == "seed" ? 1 : 0)
            .ThenByDescending(kv => kv.Value.DensityScore)
            .ThenByDescending(kv => kv.Value.LastOkEpoch)
            .ToList();
        for (var i = MaxCandidatePool; i < candidates.Count; i++)
            channels.Remove(candidates[i].Key);

        var deadKeys = channels
            .Where(kv => kv.Value.Status == "dead" && kv.Value.Source != "builtin" && kv.Value.LastFailEpoch < deadCutoff)
            .Select(kv => kv.Key)
            .ToList();
        foreach (var k in deadKeys)
            channels.Remove(k);
    }

    internal static (List<string> ActiveHandles, List<string> TrialHandles) SelectRoundTargets(
        Dictionary<string, TgChannelRecord> channels, long nowEpoch, int activeLimit = ActivePerRound, int trialLimit = TrialCandidatesPerRound)
    {
        var failCutoff = nowEpoch - CooldownFailHours * 3600L;
        var zeroCutoff = nowEpoch - CooldownZeroHours * 3600L;

        foreach (var rec in channels.Values)
        {
            if (rec.Status == "cooldown")
            {
                var ready = rec.FailStreak >= 3
                    ? rec.LastFailEpoch > 0 && rec.LastFailEpoch < failCutoff
                    : rec.LastOkEpoch > 0 && rec.LastOkEpoch < zeroCutoff;
                if (ready)
                {
                    rec.CooldownCycles++;
                    if (rec.CooldownCycles >= MaxCooldownCycles && rec.Source != "builtin")
                    {
                        rec.Status = "dead";
                        rec.LastError = "repeated cooldown";
                        if (rec.LastFailEpoch == 0) rec.LastFailEpoch = nowEpoch;
                    }
                    else
                    {
                        rec.Status = rec.DensityScore > 0 ? "active" : "candidate";
                    }
                }
            }
        }

        var allActive = channels
            .Where(kv => kv.Value.Status == "active")
            .OrderByDescending(kv => kv.Value.DensityScore)
            .ThenByDescending(kv => kv.Value.LastOkEpoch)
            .ThenBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase)
            .Select(kv => kv.Key)
            .ToList();

        var selectedActive = new List<string>(Math.Min(activeLimit, allActive.Count));
        if (allActive.Count <= activeLimit)
        {
            selectedActive.AddRange(allActive);
        }
        else
        {
            var pinned = Math.Min(TopPinnedActive, activeLimit);
            selectedActive.AddRange(allActive.Take(pinned));
            var rest = allActive.Skip(pinned).ToList();
            var need = activeLimit - pinned;
            if (rest.Count > 0 && need > 0)
            {
                var roundIdx = (int)((nowEpoch / 7200L) % rest.Count);
                for (var i = 0; i < Math.Min(need, rest.Count); i++)
                    selectedActive.Add(rest[(roundIdx + i) % rest.Count]);
            }
        }

        var selectedTrial = channels
            .Where(kv => kv.Value.Status == "candidate")
            .OrderBy(kv => kv.Value.LastOkEpoch == 0 && kv.Value.LastFailEpoch == 0 ? 0 : 1)
            .ThenByDescending(kv => kv.Value.Source == "search" ? 2 : kv.Value.Source == "seed" ? 1 : 0)
            .ThenByDescending(kv => kv.Value.DensityScore)
            .ThenBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase)
            .Take(trialLimit)
            .Select(kv => kv.Key)
            .ToList();

        return (selectedActive, selectedTrial);
    }

    internal static int ComputeRollingCap(TgChannelRecord rec)
    {
        if (rec.LastUniqueNew >= 200 || rec.DensityScore >= 5.0) return RollingCapHigh;
        if (rec.Status == "cooldown" || (rec.ZeroNewStreak >= 3 && rec.LastRaw < 50)) return RollingCapLow;
        return RollingCapMid;
    }

    internal static double ComputeDensityScore(double prevScore, int raw, int uniqueNew, int subLinks)
    {
        var current = 0.6 * Math.Log(1 + Math.Max(0, uniqueNew))
                      + 0.3 * Math.Log(1 + Math.Max(0, raw))
                      + 0.1 * Math.Min(Math.Max(0, subLinks), 20) * 2.0;
        if (prevScore <= 0.0) return Math.Round(current, 4);
        return Math.Round(0.8 * prevScore + 0.2 * current, 4);
    }

    internal static (bool Promote, int Raw, int Nodes) EvaluateTrial(
        bool spamFlag, double dupRatio, long prevMax,
        int freshRaw, int freshDedup, int allRaw, int allDedup, int subLinks)
    {
        var raw = prevMax == 0 ? freshRaw : allRaw;
        var nodes = prevMax == 0 ? freshDedup : allDedup;
        var promote = !spamFlag && dupRatio < 0.95 && (nodes >= 5 || subLinks >= 1);
        return (promote, raw, nodes);
    }

    internal static int ComputePageBudget(TgChannelRecord rec, bool isTrial)
    {
        if (isTrial) return 1;
        if (rec.LastPostId <= 0) return InitialPagesAfterPromotion;
        if (rec.HitPageCap) return IncrementalHighPages;
        if (rec.ZeroNewStreak >= 3) return IncrementalLowPages;
        return IncrementalBasePages;
    }

    /// <summary>S3-03: 分页中途被 429/5xx/超时/取消打断时不推进游标, 避免未抓取的中间页帖子被永久跳过。</summary>
    internal static long NextLastPostId(long prevMax, long maxSeen, bool pageAborted) =>
        !pageAborted && maxSeen > prevMax ? maxSeen : prevMax;

    private static bool HasNonReplyMsgText(string html)
    {
        foreach (Match m in MsgTextOpenRegex.Matches(html))
        {
            if (!IsReplyPreviewBlock(html, m.Index, m.Value)) return true;
        }
        return false;
    }

    private static bool IsReplyPreviewBlock(string html, int index, string openTag)
    {
        var cm = ClassAttrRegex.Match(openTag);
        if (cm.Success && cm.Groups[1].Value.Split(' ', StringSplitOptions.RemoveEmptyEntries)
                .Any(c => c.Equals("js-message_reply_text", StringComparison.OrdinalIgnoreCase)
                    || c.Equals("tgme_widget_message_reply_text", StringComparison.OrdinalIgnoreCase)))
            return true;
        // 从当前位置反向扫描（限定在当前消息边界/8KB 窗口内），跳过已闭合的内层 <a>，检查是否仍处于未闭合的回复预览锚点内
        var postStart = index > 0 ? html.LastIndexOf("data-post=", index - 1, StringComparison.OrdinalIgnoreCase) : -1;
        var floor = Math.Max(0, postStart >= 0 ? postStart : index - 8192);
        var scan = index;
        var depth = 0;
        while (scan > floor)
        {
            var count = scan - floor;
            var nextOpen = html.LastIndexOf("<a", scan - 1, count, StringComparison.OrdinalIgnoreCase);
            var nextClose = html.LastIndexOf("</a", scan - 1, count, StringComparison.OrdinalIgnoreCase);
            if (nextOpen < 0 && nextClose < 0) break;
            if (nextClose > nextOpen)
            {
                var closeAfter = nextClose + 3;
                if (closeAfter < html.Length && html[closeAfter] is not ('>' or ' ' or '\t' or '\r' or '\n'))
                {
                    scan = nextClose;
                    continue;
                }
                depth++;
                scan = nextClose;
                continue;
            }
            if (nextOpen < 0) break;
            var openAfter = nextOpen + 2;
            if (openAfter < html.Length && !char.IsWhiteSpace(html[openAfter]) && html[openAfter] != '>' && html[openAfter] != '/')
            {
                scan = nextOpen;
                continue;
            }
            var tagEnd = html.IndexOf('>', nextOpen);
            if (tagEnd < 0 || tagEnd >= index)
            {
                scan = nextOpen;
                continue;
            }
            if (depth > 0)
            {
                depth--;
                scan = nextOpen;
                continue;
            }
            var tag = html[nextOpen..(tagEnd + 1)];
            var acm = ClassAttrRegex.Match(tag);
            if (acm.Success && acm.Groups[1].Value.Split(' ', StringSplitOptions.RemoveEmptyEntries)
                    .Any(c => c.Equals("tgme_widget_message_reply", StringComparison.OrdinalIgnoreCase)))
                return true;
            scan = nextOpen;
        }
        return false;
    }

    private static List<string> ExtractMsgTextBlocks(string html)
    {
        var blocks = new List<string>();
        foreach (Match m in MsgTextOpenRegex.Matches(html))
        {
            if (IsReplyPreviewBlock(html, m.Index, m.Value)) continue;
            var start = m.Index + m.Length;
            var depth = 1;
            var pos = start;
            while (pos < html.Length)
            {
                var nextOpen = html.IndexOf("<div", pos, StringComparison.OrdinalIgnoreCase);
                var nextClose = html.IndexOf("</div>", pos, StringComparison.OrdinalIgnoreCase);
                if (nextClose < 0)
                {
                    blocks.Add(html[start..]);
                    break;
                }
                if (nextOpen >= 0 && nextOpen < nextClose)
                {
                    var after = nextOpen + 4;
                    if (after >= html.Length || char.IsWhiteSpace(html[after]) || html[after] == '>' || html[after] == '/')
                    {
                        depth++;
                        pos = after;
                        continue;
                    }
                    pos = after;
                    continue;
                }
                depth--;
                if (depth == 0)
                {
                    blocks.Add(html[start..nextClose]);
                    break;
                }
                pos = nextClose + 6;
            }
        }
        return blocks;
    }

    private static bool HasTruncatedPbk(string current)
    {
        var q = current.IndexOf('?');
        if (q < 0) return false;
        var query = current[(q + 1)..];
        var hash = query.IndexOf('#');
        if (hash >= 0) query = query[..hash];
        foreach (var part in query.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var eq = part.IndexOf('=');
            if (eq < 0) continue;
            if (!part[..eq].Equals("pbk", StringComparison.OrdinalIgnoreCase)) continue;
            return part[(eq + 1)..].Length < 43;
        }
        return false;
    }

    private static bool IsContinuationLine(string current, string line)
    {
        if (line.Length == 0 || line.Any(char.IsWhiteSpace)) return false;
        if (line.Contains("://", StringComparison.Ordinal)) return false;
        if (line.StartsWith("proxies:", StringComparison.OrdinalIgnoreCase)) return false;
        if (line.StartsWith("outbounds", StringComparison.OrdinalIgnoreCase)) return false;
        if (line.StartsWith("\"outbounds\"", StringComparison.OrdinalIgnoreCase)) return false;
        if (line[0] is '{' or '"') return false;
        if (line[0] == '[' && !(current.EndsWith('@') && line.Contains("]:", StringComparison.Ordinal))) return false;
        if (NodeParser.SplitNodeLines(line).Count > 0) return false;

        var hashIdx = current.IndexOf('#');
        if (hashIdx >= 0)
        {
            var frag = current[(hashIdx + 1)..];
            if (line[0] is '&' or '?' or '#') return true;
            if (frag.Length == 0) return true;
            if (frag.Any(c => c > 0x7F) && line.Any(c => c > 0x7F)) return true;
            if (frag.Any(c => c > 0x7F) && !line.Any(c => c > 0x7F)) return false;
            if (frag[^1] is '%' or '&' or '=') return true;
            if (HasTruncatedPbk(current)) return true;
            if (line.Contains('=') || line.Contains('&') || line.Contains('?') || line.Contains('%')) return true;
            return false;
        }
        var currentComplete = NodeParser.IsCleanNodeUri(current) || NodeParser.IsPlausibleNodeLine(current);
        if (line[0] is '&' or '?' or '#') return true;
        if (!currentComplete) return true;
        if (line.Any(c => c > 0x7F)) return false;
        if (line[0] == '@') return false;
        if (line.Contains('&') || line.Contains('=') || line.Contains('?') || line.Contains('#') || line.Contains('%'))
            return true;
        return HasTruncatedPbk(current);
    }

    private static void AddCodeBlockUris(string inner, List<string> results)
    {
        foreach (Match cm in CodeBlockRegex.Matches(inner))
        {
            var codeText = WebUtility.HtmlDecode(HtmlTagRegex.Replace(HtmlBreakRegex.Replace(cm.Groups[1].Value, "\n"), ""));
            string? current = null;
            var otherLines = new List<string>();
            void AddMatches(string text)
            {
                foreach (var uri in NodeParser.SplitNodeLines(text))
                {
                    if (uri.Length > 12) results.Add(uri);
                }
            }
            void Flush()
            {
                if (string.IsNullOrEmpty(current)) return;
                AddMatches(current);
                current = null;
            }
            foreach (var rawLine in codeText.Split('\n'))
            {
                var line = rawLine.Trim();
                if (line.Length == 0)
                {
                    Flush();
                    otherLines.Add("");
                    continue;
                }
                var lineUri = TgUriRegex.Match(line);
                if (lineUri.Success && lineUri.Index == 0)
                {
                    Flush();
                    if (line.Any(char.IsWhiteSpace))
                    {
                        AddMatches(line);
                    }
                    else
                    {
                        current = line;
                    }
                }
                else if (current is not null && IsContinuationLine(current, line))
                {
                    current += line;
                }
                else
                {
                    Flush();
                    var matches = TgUriRegex.Matches(line);
                    if (matches.Count > 0)
                    {
                        AddMatches(line);
                    }
                    else
                    {
                        otherLines.Add(rawLine.TrimEnd('\r'));
                    }
                }
            }
            Flush();
            if (otherLines.Any(l => !string.IsNullOrWhiteSpace(l)))
            {
                foreach (var line in NodeParser.SplitNodeLines(string.Join("\n", otherLines)))
                {
                    if (line.Length > 12) results.Add(line);
                }
            }
        }
    }

    internal static List<string> ExtractMessageNodes(string html)
    {
        var results = new List<string>();
        var blocks = ExtractMsgTextBlocks(html);
        if (blocks.Count == 0)
        {
            if (MsgTextOpenRegex.IsMatch(html) && !HasNonReplyMsgText(html)) return results;
            var cleaned = StripScriptStyle(html);
            var text = WebUtility.HtmlDecode(HtmlTagRegex.Replace(HtmlBreakRegex.Replace(cleaned, "\n"), ""));
            foreach (var line in NodeParser.SplitNodeLines(text))
            {
                if (line.Length > 12) results.Add(line);
            }
            if (results.Count == 0)
            {
                foreach (Match m in TgUriRegex.Matches(text))
                {
                    var wrapped = m.Index > 0 && text[m.Index - 1] is '[' or '{' or '(';
                    var uri = NodeParser.TrimNodeUri(m.Value, wrapped);
                    // https 仅接受"显式带端口且无路径"的代理节点，过滤普通网页链接
                    if (uri.StartsWith("https://", StringComparison.OrdinalIgnoreCase)
                        && !NodeParser.IsPlausibleNodeLine(uri)) continue;
                    if (uri.Length > 12) results.Add(uri);
                }
            }
            return results;
        }

        foreach (var inner in blocks)
        {
            // 1) 在 <pre>/<code> 内按行提取，并拼回被换行打断的长 URI；非 URI 内容交给 SplitNodeLines
            AddCodeBlockUris(inner, results);

            // 2) 正常清洗正文并调用 NodeParser.SplitNodeLines (覆盖 URI / 整块 Base64 / Clash YAML / sing-box JSON)
            var withoutCode = CodeBlockRegex.Replace(inner, "\n");
            var normalized = HtmlBreakRegex.Replace(withoutCode, "\n");
            var plain = WebUtility.HtmlDecode(HtmlTagRegex.Replace(normalized, ""));
            if (plain.Length == 0) continue;

            var wholeBase64 = NodeParser.LooksLikeBase64(plain);
            if (plain.Contains("://", StringComparison.Ordinal) ||
                plain.Contains("proxies:", StringComparison.OrdinalIgnoreCase) ||
                plain.Contains("\"outbounds\"", StringComparison.OrdinalIgnoreCase) ||
                wholeBase64)
            {
                foreach (var line in NodeParser.SplitNodeLines(plain))
                {
                    if (line.Length > 12) results.Add(line);
                }
            }
            if (wholeBase64) continue;

            // 3) 补漏消息正文里嵌着的局域 Base64 块
            foreach (Match b64m in B64CandidateRegex.Matches(plain))
            {
                var decodedBlock = TryDecodeBase64Block(b64m.Value);
                if (decodedBlock is null) continue;
                foreach (var line in NodeParser.SplitNodeLines(decodedBlock))
                {
                    if (line.Length > 12) results.Add(line);
                }
            }
        }
        return results;
    }

    internal static List<(long PostId, string Html)> ExtractPostSegments(string html)
    {
        var result = new List<(long, string)>();
        var matches = TgPostIdRegex.Matches(html);
        for (var i = 0; i < matches.Count; i++)
        {
            if (!long.TryParse(matches[i].Groups[1].Value, out var pid)) continue;
            var start = matches[i].Index;
            var end = i + 1 < matches.Count ? matches[i + 1].Index : html.Length;
            if (end > start) result.Add((pid, html[start..end]));
        }
        return result;
    }

    internal static (List<string> All, List<string> Fresh) ExtractPostNodesByCursor(string html, long prevMax)
    {
        var all = new List<string>();
        var fresh = new List<string>();
        foreach (var (pid, segment) in ExtractPostSegments(html))
        {
            if (!MsgTextOpenRegex.IsMatch(segment)) continue;
            var nodes = ExtractMessageNodes(segment);
            all.AddRange(nodes);
            if (prevMax == 0 || pid > prevMax) fresh.AddRange(nodes);
        }
        return (all, fresh);
    }

    private static string? TryDecodeBase64Block(string candidate)
    {
        if (candidate.Length < 80 || candidate.Length > 200_000) return null;
        var norm = candidate.Replace('-', '+').Replace('_', '/');
        var pad = norm.Length % 4;
        if (pad > 0) norm = norm.PadRight(norm.Length + (4 - pad), '=');
        try
        {
            var bytes = Convert.FromBase64String(norm);
            var text = Encoding.UTF8.GetString(bytes);
            if (text.Contains("://", StringComparison.Ordinal) || text.Contains("proxies:", StringComparison.OrdinalIgnoreCase))
                return text;
        }
        catch (FormatException) { }
        return null;
    }

    internal static List<string> ExtractBfsHandles(string html, string selfHandle)
    {
        var found = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (Match tag in AnchorTagRegex.Matches(html))
        {
            var tagText = tag.Value;
            var cm = ClassAttrRegex.Match(tagText);
            if (!cm.Success || !cm.Groups[1].Value.Split(' ', StringSplitOptions.RemoveEmptyEntries)
                    .Any(c => c.Equals("tgme_widget_message_forwarded_from_name", StringComparison.OrdinalIgnoreCase)))
                continue;
            var hm = HrefAttrRegex.Match(tagText);
            if (!hm.Success) continue;
            var href = WebUtility.HtmlDecode(hm.Groups[1].Value);
            var fm = TmeForwardHrefRegex.Match(href);
            if (!fm.Success) continue;
            var h = fm.Groups[1].Value;
            if (!h.Equals(selfHandle, StringComparison.OrdinalIgnoreCase) && IsValidHandle(h))
                found.Add(h);
        }

        foreach (var inner in ExtractMsgTextBlocks(html))
        {
            var plain = WebUtility.HtmlDecode(HtmlTagRegex.Replace(HtmlBreakRegex.Replace(inner, "\n"), ""));
            var lower = plain.ToLowerInvariant();
            if (!ProxyContextKeywords.Any(k => lower.Contains(k, StringComparison.Ordinal)))
                continue;
            foreach (Match mm in TmeMentionRegex.Matches(plain))
            {
                var h = mm.Groups[1].Value;
                if (!h.Equals(selfHandle, StringComparison.OrdinalIgnoreCase) && IsValidHandle(h))
                    found.Add(h);
            }
        }
        return found.ToList();
    }

    internal static (List<string> KnownHostUrls, List<string> ThirdPartyUrls) ExtractSubUrls(string html)
    {
        var known = new HashSet<string>(StringComparer.Ordinal);
        var thirdParty = new HashSet<string>(StringComparer.Ordinal);

        foreach (var inner in ExtractMsgTextBlocks(html))
        {
            var plain = WebUtility.HtmlDecode(HtmlTagRegex.Replace(HtmlBreakRegex.Replace(inner, "\n"), ""));
            var candidates = new List<string>();
            foreach (Match um in HttpsUrlRegex.Matches(plain)) candidates.Add(um.Value);
            foreach (Match hm in HrefUrlRegex.Matches(inner)) candidates.Add(WebUtility.HtmlDecode(hm.Groups[1].Value));
            foreach (var raw in candidates)
            {
                var u = raw.TrimEnd('.', ',', ';', ')', ']', '>', '\'', '"', '`', '}');
                if (GitHubService.IsAllowedSubscription(u))
                    known.Add(u);
                else if (IsAllowedTgSubUrl(u))
                    thirdParty.Add(u);
            }
        }
        return (known.ToList(), thirdParty.ToList());
    }

    internal static bool IsAllowedTgAttachmentUrl(string value)
    {
        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri)) return false;
        if (uri.Scheme != Uri.UriSchemeHttps || !uri.IsDefaultPort || uri.UserInfo.Length > 0) return false;
        var host = uri.Host.ToLowerInvariant();
        return host is "t.me" or "telegram.org" or "telesco.pe" || TgCdnHostRegex.IsMatch(host);
    }

    internal static bool IsAllowedTgSubUrl(string value)
    {
        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri)) return false;
        if (uri.Scheme != Uri.UriSchemeHttps || !uri.IsDefaultPort || uri.UserInfo.Length > 0) return false;
        if (uri.AbsolutePath.Contains("..", StringComparison.Ordinal)) return false;
        var unesc = Uri.UnescapeDataString(uri.AbsolutePath);
        if (unesc.Contains("/../", StringComparison.Ordinal)) return false;

        var host = uri.Host.ToLowerInvariant().Trim('[', ']');
        if (host.Length < 4 || host is "localhost" || host.EndsWith(".local", StringComparison.Ordinal) || host.EndsWith(".internal", StringComparison.Ordinal))
            return false;
        if (IPAddress.TryParse(host, out _)) return false;

        if (BlockedSubHosts.Any(b => host == b || host.EndsWith("." + b, StringComparison.Ordinal))) return false;
        var pathLower = uri.AbsolutePath.ToLowerInvariant();
        if (BlockedSubExtensions.Any(ext => pathLower.EndsWith(ext, StringComparison.Ordinal))) return false;
        var lower = value.ToLowerInvariant();
        return SubShapeTokens.Any(tok => lower.Contains(tok, StringComparison.Ordinal));
    }

    internal static bool IsPublicIpAddress(IPAddress ip) => NodeParser.IsPublicIpAddress(ip);

    private static HttpClient CreateSafeHttpClient(int timeoutSec)
    {
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseProxy = false,
            AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate | DecompressionMethods.Brotli,
            ConnectTimeout = TimeSpan.FromSeconds(5),
            ConnectCallback = async (context, ct) =>
            {
                var host = context.DnsEndPoint.Host;
                if (IPAddress.TryParse(host, out _))
                    throw new HttpRequestException("IP literal host blocked by SSRF policy.");
                var addrs = await Dns.GetHostAddressesAsync(host, ct);
                if (addrs.Length == 0)
                    throw new HttpRequestException("DNS resolution returned no addresses.");
                if (addrs.Any(a => !IsPublicIpAddress(a)))
                    throw new HttpRequestException("Non-public IP blocked by SSRF policy.");
                Exception? lastError = null;
                foreach (var addr in addrs)
                {
                    var socket = new Socket(addr.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                    try
                    {
                        await socket.ConnectAsync(addr, context.DnsEndPoint.Port, ct);
                        return new NetworkStream(socket, ownsSocket: true);
                    }
                    catch (Exception ex)
                    {
                        socket.Dispose();
                        if (ct.IsCancellationRequested) throw;
                        lastError = ex;
                    }
                }
                throw lastError ?? new HttpRequestException("All resolved addresses failed to connect.");
            }
        };
        var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(timeoutSec) };
        client.DefaultRequestHeaders.Add("User-Agent", "Mozilla/5.0 (compatible; FreeProxy-sub/2.0)");
        return client;
    }

    private static bool IsSameTgChannelPreviewRedirect(Uri currentUri, Uri? location, string channel)
    {
        if (location is null) return false;
        var target = location.IsAbsoluteUri ? location : new Uri(currentUri, location);
        if (!target.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)) return false;
        if (!target.Host.Equals("t.me", StringComparison.OrdinalIgnoreCase)) return false;
        return target.AbsolutePath.TrimEnd('/').Equals($"/s/{channel}", StringComparison.OrdinalIgnoreCase);
    }

    private static HttpClient CreateTgPageClient(HttpMessageHandler? handler = null)
    {
        handler ??= new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate | DecompressionMethods.Brotli,
            ConnectTimeout = TimeSpan.FromSeconds(5),
        };
        var http = new HttpClient(handler)
        {
            Timeout = TimeSpan.FromSeconds(TgPageTimeoutSec),
            MaxResponseContentBufferSize = TgMaxPageBytes
        };
        http.DefaultRequestHeaders.Add("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36");
        return http;
    }

    internal static async Task<string?> FetchSafeTextAsync(
        HttpClient client, string url, Func<string, bool> validator, int maxBytes, CancellationToken ct)
    {
        var current = url;
        for (var hop = 0; hop <= 2; hop++)
        {
            if (!validator(current)) return null;
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            if (client.Timeout != Timeout.InfiniteTimeSpan) timeoutCts.CancelAfter(client.Timeout);
            var token = timeoutCts.Token;
            using var req = new HttpRequestMessage(HttpMethod.Get, current);
            using var resp = await client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, token);
            var code = (int)resp.StatusCode;
            if (code is 301 or 302 or 303 or 307 or 308)
            {
                var loc = resp.Headers.Location;
                if (loc is null) return null;
                var nextUri = loc.IsAbsoluteUri ? loc : new Uri(new Uri(current), loc);
                current = nextUri.AbsoluteUri;
                continue;
            }
            if (!resp.IsSuccessStatusCode) return null;
            if (resp.Content.Headers.ContentLength is long cl && cl > maxBytes) return null;

            await using var stream = await resp.Content.ReadAsStreamAsync(token);
            using var ms = new MemoryStream(Math.Min(maxBytes, 65536));
            var buf = new byte[16384];
            var total = 0;
            while (true)
            {
                var n = await stream.ReadAsync(buf, token);
                if (n <= 0) break;
                total += n;
                if (total > maxBytes) return null;
                ms.Write(buf, 0, n);
            }
            return Encoding.UTF8.GetString(ms.GetBuffer(), 0, (int)ms.Length);
        }
        return null;
    }

    private static List<string> ExtractAttachmentUrls(string html)
    {
        var urls = new List<string>();
        foreach (Match m in DocBlockRegex.Matches(html))
        {
            var url = WebUtility.HtmlDecode(m.Groups[1].Value);
            var title = WebUtility.HtmlDecode(m.Groups[2].Value).Trim().ToLowerInvariant();
            var sizeStr = WebUtility.HtmlDecode(m.Groups[3].Value).Trim();
            if (!(title.EndsWith(".txt", StringComparison.Ordinal) || title.EndsWith(".yaml", StringComparison.Ordinal)
                  || title.EndsWith(".yml", StringComparison.Ordinal) || title.EndsWith(".json", StringComparison.Ordinal)))
                continue;
            if (!IsAllowedTgAttachmentUrl(url)) continue;
            var sm = DocSizeRegex.Match(sizeStr);
            if (sm.Success && double.TryParse(sm.Groups[1].Value, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var val))
            {
                var unit = sm.Groups[2].Value.ToUpperInvariant();
                var bytes = unit switch
                {
                    "GB" => val * 1024 * 1024 * 1024,
                    "MB" => val * 1024 * 1024,
                    "KB" => val * 1024,
                    _ => val,
                };
                if (bytes > TgMaxDocBytes) continue;
            }
            urls.Add(url);
        }
        return urls;
    }

    private static bool LooksLikeSpam(string html)
    {
        var blocks = ExtractMsgTextBlocks(html);
        var scope = blocks.Count > 0 ? string.Join("\n", blocks) : html;
        var lower = scope.ToLowerInvariant();
        return SpamKeywords.Count(k => lower.Contains(k, StringComparison.Ordinal)) >= 2;
    }

    internal static async Task<TgFetchResult> FetchAllAsync(
        Dictionary<string, TgChannelRecord> channels,
        Dictionary<string, long> legacyCursors,
        string? seedsPath,
        Action<string> log,
        CancellationToken ct)
    {
        var nowEpoch = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var seedsAdded = SyncSeeds(channels, legacyCursors, seedsPath);
        PrunePools(channels, nowEpoch);
        var (activeHandles, trialHandles) = SelectRoundTargets(channels, nowEpoch);
        var trialSet = new HashSet<string>(trialHandles, StringComparer.OrdinalIgnoreCase);
        var targets = activeHandles.Concat(trialHandles).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

        var followSubs = (Environment.GetEnvironmentVariable("FREESUB_TG_SUB_FOLLOW") ?? "1") != "0";
        var conc = 12;
        if (int.TryParse(Environment.GetEnvironmentVariable("FREESUB_TG_CONCURRENCY"), out var concEnv) && concEnv is >= 1 and <= 24)
            conc = concEnv;

        log($"Telegram 调度：seeds+{seedsAdded} | active池={channels.Count(c => c.Value.Status == "active")} candidate池={channels.Count(c => c.Value.Status == "candidate")} | 本轮 active={activeHandles.Count} + trial={trialHandles.Count} (并发={conc}, sub跟随={(followSubs ? "ON" : "OFF")})");

        var channelNodes = new ConcurrentDictionary<string, List<string>>(StringComparer.Ordinal);
        var freshNodes = new ConcurrentDictionary<string, List<string>>(StringComparer.Ordinal);
        var knownSubs = new ConcurrentDictionary<string, byte>(StringComparer.Ordinal);
        var thirdPartySubs = new ConcurrentDictionary<string, byte>(StringComparer.Ordinal);
        var bfsDiscovered = new ConcurrentDictionary<string, byte>(StringComparer.OrdinalIgnoreCase);
        var failedSamples = new ConcurrentQueue<string>();
        var roundStats = new ConcurrentDictionary<string, TgChannelRoundStat>(StringComparer.OrdinalIgnoreCase);
        var docSeen = new ConcurrentDictionary<string, byte>(StringComparer.Ordinal);

        var totalFetched = 0;
        var freshTotal = 0;
        var incrementalHits = 0;
        var okCount = 0;
        var failCount = 0;
        var count429 = 0;
        var docsFound = 0;
        var docsOk = 0;
        var stopAll = 0;
        var backedOff = 0;
        var docBudget = 0;
        var failedSampleCount = 0;
        var thirdPartySubCount = 0;
        var bfsCount = 0;

        void RecordFailure(string ch, string reason)
        {
            Interlocked.Increment(ref failCount);
            if (Interlocked.Increment(ref failedSampleCount) <= 20)
                failedSamples.Enqueue($"{ch}: {reason}");
        }

        using var http = CreateTgPageClient();

        using var safeClient = CreateSafeHttpClient(TgSubTimeoutSec);
        var halfConc = Math.Max(1, conc / 2);
        using var limit = new SemaphoreSlim(conc, conc);
        using var halfLimitGate = new SemaphoreSlim(halfConc, halfConc);
        long backoffUntilTicks = 0;

        await Task.WhenAll(targets.Select(async ch =>
        {
            if (Volatile.Read(ref stopAll) == 1) return;
            // S3-04: 严格按 limit -> halfLimitGate 顺序加锁, 避免 429 降速切换时并发飙升至 150% 或死锁
            await limit.WaitAsync(ct);
            var acquiredHalf = false;
            try
            {
                if (Volatile.Read(ref backedOff) == 1)
                {
                    await halfLimitGate.WaitAsync(ct);
                    acquiredHalf = true;
                }
                if (Volatile.Read(ref stopAll) == 1) return;
                TgChannelRecord rec;
                lock (channels)
                {
                    rec = channels.TryGetValue(ch, out var existing) ? existing : new TgChannelRecord { Status = "candidate", Source = "bfs" };
                    channels[ch] = rec;
                }
                var isTrial = trialSet.Contains(ch);
                var prevMax = rec.LastPostId;
                var maxPages = ComputePageBudget(rec, isTrial);
                var srcLabel = $"tg://{ch}";
                if (prevMax > 0 && !isTrial) Interlocked.Increment(ref incrementalHits);

                long maxSeen = prevMax;
                string? beforeId = null;
                var collected = new List<string>();
                var freshCollected = new List<string>();
                var subCountThisCh = 0;
                var pagesScanned = 0;
                var hitPageCap = false;
                var spamFlag = false;
                var noPostsSeen = false;
                var page429 = false;
                var pageAborted = false;

                for (var page = 0; page < maxPages; page++)
                {
                    if (Volatile.Read(ref stopAll) == 1) { pageAborted = true; break; }
                    var currentUrl = beforeId is null ? $"https://t.me/s/{ch}" : $"https://t.me/s/{ch}?before={beforeId}";
                    string? html = null;
                    var statusCode = 0;
                    var invalidRedirect = false;
                    var redirectHops = 0;
                    for (var attempt = 0; attempt < 2; attempt++)
                    {
                        var waitTicks = Interlocked.Read(ref backoffUntilTicks) - DateTime.UtcNow.Ticks;
                        if (waitTicks > 0)
                            await Task.Delay(TimeSpan.FromTicks(waitTicks), ct);
                        try
                        {
                            using var resp = await http.GetAsync(currentUrl, ct);
                            statusCode = (int)resp.StatusCode;
                            if (statusCode == 200)
                            {
                                html = await resp.Content.ReadAsStringAsync(ct);
                                break;
                            }
                            if (statusCode is 301 or 302 or 303 or 307 or 308)
                            {
                                var loc = resp.Headers.Location;
                                if (redirectHops == 0 && IsSameTgChannelPreviewRedirect(new Uri(currentUrl), loc, ch))
                                {
                                    var nextUri = loc!.IsAbsoluteUri ? loc : new Uri(new Uri(currentUrl), loc);
                                    if (!string.Equals(nextUri.AbsoluteUri, currentUrl, StringComparison.Ordinal))
                                    {
                                        currentUrl = nextUri.AbsoluteUri;
                                        redirectHops++;
                                        attempt--;
                                        continue;
                                    }
                                }
                                invalidRedirect = true;
                                break;
                            }
                            if (statusCode == 404)
                                break;
                            if (statusCode == 429)
                            {
                                var c429 = Interlocked.Increment(ref count429);
                                if (c429 >= Tg429BackoffThreshold && Interlocked.Exchange(ref backedOff, 1) == 0)
                                {
                                    Interlocked.Exchange(ref backoffUntilTicks, DateTime.UtcNow.AddSeconds(15).Ticks);
                                    log($"[tg] 触发 HTTP 429 降速（累计 {c429} 次），全局退避 15s 并将并发压半至 {halfConc}");
                                }
                                if (c429 >= Tg429StopThreshold && Interlocked.Exchange(ref stopAll, 1) == 0)
                                    log($"[tg] HTTP 429 达熔断上限（{c429} 次），本轮提前收尾已抓取结果。");
                                break;
                            }
                            if (statusCode >= 500 && attempt == 0)
                            {
                                await Task.Delay(500, ct);
                                continue;
                            }
                            break;
                        }
                        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
                        catch (Exception) when (attempt == 0)
                        {
                            await Task.Delay(500, ct);
                        }
                        catch (Exception)
                        {
                            break;
                        }
                    }

                    if (invalidRedirect)
                    {
                        if (page == 0)
                        {
                            lock (channels)
                            {
                                rec.FailStreak++;
                                rec.LastFailEpoch = nowEpoch;
                                rec.LastError = $"HTTP {statusCode} redirect";
                                rec.Status = rec.FailStreak >= 2 && rec.Source != "builtin" ? "dead" : (rec.FailStreak >= 3 ? "cooldown" : rec.Status);
                            }
                            RecordFailure(ch, $"HTTP {statusCode} redirect");
                            return;
                        }
                        pageAborted = true;
                        break;
                    }
                    if (statusCode == 404)
                    {
                        if (page == 0)
                        {
                            lock (channels)
                            {
                                rec.FailStreak++;
                                rec.LastFailEpoch = nowEpoch;
                                rec.LastError = "HTTP 404";
                                rec.Status = rec.FailStreak >= 2 && rec.Source != "builtin" ? "dead" : (rec.FailStreak >= 3 ? "cooldown" : rec.Status);
                            }
                            RecordFailure(ch, "HTTP 404");
                            return;
                        }
                        pageAborted = true;
                        break;
                    }
                    if (statusCode == 429)
                    {
                        lock (channels)
                        {
                            rec.FailStreak++;
                            rec.LastFailEpoch = nowEpoch;
                            rec.LastError = "HTTP 429";
                            if (rec.FailStreak >= 3) rec.Status = "cooldown";
                        }
                        RecordFailure(ch, "HTTP 429");
                        if (page == 0) return;
                        page429 = true;
                        pageAborted = true;
                        break;
                    }
                    if (html is null)
                    {
                        if (page == 0)
                        {
                            lock (channels)
                            {
                                rec.FailStreak++;
                                rec.LastFailEpoch = nowEpoch;
                                rec.LastError = statusCode > 0 ? $"HTTP {statusCode}" : "timeout/net";
                                if (rec.FailStreak >= 3) rec.Status = "cooldown";
                            }
                            RecordFailure(ch, statusCode > 0 ? $"HTTP {statusCode}" : "timeout/net");
                            return;
                        }
                        pageAborted = true;
                        break;
                    }

                    pagesScanned++;
                    if (page == 0 && LooksLikeSpam(html)) spamFlag = true;

                    var postMatches = TgPostIdRegex.Matches(html);
                    if (postMatches.Count == 0)
                    {
                        if (page == 0)
                        {
                            noPostsSeen = true;
                            RecordFailure(ch, "no data-post (private, empty or layout change)");
                        }
                        break;
                    }

                    var (pageNodes, pageFreshNodes) = ExtractPostNodesByCursor(html, prevMax);
                    collected.AddRange(pageNodes);
                    freshCollected.AddRange(pageFreshNodes);

                    if (followSubs)
                    {
                        var (kSubs, tSubs) = ExtractSubUrls(html);
                        foreach (var u in kSubs)
                        {
                            if (knownSubs.TryAdd(u, 1)) subCountThisCh++;
                        }
                        foreach (var u in tSubs)
                        {
                            if (Interlocked.Increment(ref thirdPartySubCount) <= TgSubExpandMaxUrls)
                            {
                                if (thirdPartySubs.TryAdd(u, 1)) subCountThisCh++;
                                else Interlocked.Decrement(ref thirdPartySubCount);
                            }
                            else Interlocked.Decrement(ref thirdPartySubCount);
                        }
                    }

                    // A2: t.me 引用自举扩散
                    foreach (var bh in ExtractBfsHandles(html, ch))
                    {
                        lock (channels)
                        {
                            if (channels.ContainsKey(bh)) continue;
                        }
                        if (Interlocked.Increment(ref bfsCount) <= TgBfsMaxNewPerRound)
                        {
                            if (!bfsDiscovered.TryAdd(bh, 1)) Interlocked.Decrement(ref bfsCount);
                        }
                        else Interlocked.Decrement(ref bfsCount);
                    }

                    // B1: 小体积文本/配置附件（仅处理增量新帖，避免边界页旧帖重复下载或抢占 docSeen）
                    foreach (var (pid, segment) in ExtractPostSegments(html))
                    {
                        var isFreshPost = prevMax == 0 || pid > prevMax;
                        if (!isFreshPost) continue;
                        foreach (var docUrl in ExtractAttachmentUrls(segment))
                        {
                            if (!docSeen.TryAdd(docUrl, 1)) continue;
                            Interlocked.Increment(ref docsFound);
                            if (Interlocked.Increment(ref docBudget) > TgMaxDocsPerRound) continue;
                            try
                            {
                                var docText = await FetchSafeTextAsync(safeClient, docUrl, IsAllowedTgAttachmentUrl, TgMaxDocBytes, ct);
                                if (!string.IsNullOrWhiteSpace(docText))
                                {
                                    var docNodes = NodeParser.SplitNodeLines(docText);
                                    if (docNodes.Count > 0)
                                    {
                                        collected.AddRange(docNodes);
                                        if (isFreshPost) freshCollected.AddRange(docNodes);
                                        Interlocked.Increment(ref docsOk);
                                    }
                                }
                            }
                            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
                            catch (Exception) { }
                        }
                    }

                    long minId = long.MaxValue;
                    foreach (Match pm in postMatches)
                    {
                        if (long.TryParse(pm.Groups[1].Value, out var pid))
                        {
                            if (pid < minId) minId = pid;
                            if (pid > maxSeen) maxSeen = pid;
                        }
                    }
                    if (minId == long.MaxValue || minId.ToString() == beforeId)
                        break;
                    if (prevMax > 0 && minId <= prevMax)
                        break;
                    beforeId = minId.ToString();
                    if (page + 1 < maxPages)
                        await Task.Delay(120, ct);
                    else if (prevMax > 0)
                        hitPageCap = true;
                }

                if (noPostsSeen && collected.Count == 0)
                {
                    lock (channels)
                    {
                        rec.FailStreak++;
                        rec.LastFailEpoch = nowEpoch;
                        rec.LastError = "no data-post";
                        if (rec.FailStreak >= 3) rec.Status = "cooldown";
                    }
                    return;
                }

                var dedupCollected = collected.Distinct(StringComparer.Ordinal).ToList();
                var dedupFresh = freshCollected.Distinct(StringComparer.Ordinal).ToList();
                var dupRatio = collected.Count > 0 ? 1.0 - (double)dedupCollected.Count / collected.Count : 0.0;
                Interlocked.Increment(ref okCount);

                lock (channels)
                {
                    if (!pageAborted)
                    {
                        rec.FailStreak = 0;
                        rec.LastOkEpoch = nowEpoch;
                        rec.LastError = "";
                    }
                    else if (page429)
                    {
                        rec.LastError = "HTTP 429";
                    }
                    rec.LastRaw = freshCollected.Count;
                    rec.LastSubLinks = subCountThisCh;
                    rec.LastPagesScanned = pagesScanned;
                    rec.HitPageCap = hitPageCap;
                    rec.LastPostId = NextLastPostId(prevMax, maxSeen, pageAborted);
                    if (isTrial && !pageAborted)
                    {
                        var trial = EvaluateTrial(spamFlag, dupRatio, prevMax, freshCollected.Count, dedupFresh.Count, collected.Count, dedupCollected.Count, subCountThisCh);
                        if (trial.Promote)
                        {
                            rec.Status = "active";
                            rec.CooldownCycles = 0;
                            rec.DensityScore = ComputeDensityScore(0, trial.Raw, trial.Nodes, subCountThisCh);
                        }
                        else if (spamFlag)
                        {
                            rec.Status = "dead";
                            rec.LastError = "spam";
                            if (rec.LastFailEpoch == 0) rec.LastFailEpoch = nowEpoch;
                        }
                        else if (rec.CooldownCycles >= MaxCooldownCycles && rec.Source != "builtin")
                        {
                            rec.Status = "dead";
                            rec.LastError = "repeated low density";
                            if (rec.LastFailEpoch == 0) rec.LastFailEpoch = nowEpoch;
                        }
                        else
                        {
                            rec.Status = "cooldown";
                            rec.LastError = "low density";
                        }
                    }
                }

                if (dedupCollected.Count > 0)
                    channelNodes[srcLabel] = dedupCollected;
                if (dedupFresh.Count > 0)
                    freshNodes[srcLabel] = dedupFresh;
                if (freshCollected.Count > 0)
                    Interlocked.Add(ref totalFetched, freshCollected.Count);
                if (dedupFresh.Count > 0)
                    Interlocked.Add(ref freshTotal, dedupFresh.Count);

                string statStatus;
                double statScore;
                lock (channels)
                {
                    statStatus = rec.Status;
                    statScore = rec.DensityScore;
                }
                roundStats[ch] = new TgChannelRoundStat(
                    ch, collected.Count, freshCollected.Count, 0, subCountThisCh,
                    pagesScanned, hitPageCap, statStatus, statScore, isTrial);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (Exception ex)
            {
                lock (channels)
                {
                    if (channels.TryGetValue(ch, out var rec))
                    {
                        rec.FailStreak++;
                        rec.LastFailEpoch = nowEpoch;
                        rec.LastError = $"{ex.GetType().Name}: {(ex.Message.Length > 48 ? ex.Message[..48] : ex.Message)}";
                        if (rec.FailStreak >= 3) rec.Status = "cooldown";
                    }
                }
                RecordFailure(ch, ex.GetType().Name);
            }
            finally
            {
                if (acquiredHalf) halfLimitGate.Release();
                limit.Release();
            }
        }));

        // 把 BFS 新发现写入 candidate 池
        var bfsList = bfsDiscovered.Keys.ToList();
        lock (channels)
        {
            foreach (var bh in bfsList)
            {
                if (!channels.ContainsKey(bh))
                    channels[bh] = new TgChannelRecord { Status = "candidate", Source = "bfs" };
            }
        }

        log($"Telegram 抓取完成：ok={okCount} fail={failCount} 429={count429} | 原始={totalFetched} 本轮新={freshTotal} | 订阅链接={knownSubs.Count}+{thirdPartySubs.Count} | BFS新发现={bfsList.Count} | 附件={docsOk}/{docsFound}");

        return new TgFetchResult(
            new Dictionary<string, List<string>>(channelNodes, StringComparer.Ordinal),
            new Dictionary<string, List<string>>(freshNodes, StringComparer.Ordinal),
            knownSubs.Keys.ToList(),
            thirdPartySubs.Keys.Take(TgSubExpandMaxUrls).ToList(),
            new Dictionary<string, TgChannelRoundStat>(roundStats, StringComparer.OrdinalIgnoreCase),
            bfsList,
            failedSamples.ToList(),
            totalFetched,
            freshTotal,
            incrementalHits,
            okCount,
            failCount,
            count429,
            docsFound,
            docsOk,
            knownSubs.Count + thirdPartySubs.Count);
    }

    internal static async Task<(List<string> Nodes, int OkCount)> FetchThirdPartySubsAsync(
        IEnumerable<string> urls,
        Dictionary<string, TgChannelRecord> channels,
        Action<string> markOk,
        Action<string, string> markFail,
        Func<string, bool> isCooled,
        CancellationToken ct)
    {
        _ = channels;
        var list = urls.Where(u => IsAllowedTgSubUrl(u) && !isCooled(u)).Take(TgSubExpandMaxUrls).ToList();
        if (list.Count == 0) return ([], 0);

        using var safeClient = CreateSafeHttpClient(TgSubTimeoutSec);
        using var gate = new SemaphoreSlim(10, 10);
        var bag = new ConcurrentBag<string>();
        var ok = 0;

        await Task.WhenAll(list.Select(async u =>
        {
            await gate.WaitAsync(ct);
            try
            {
                var body = await FetchSafeTextAsync(safeClient, u, IsAllowedTgSubUrl, TgMaxSubBytes, ct);
                if (string.IsNullOrWhiteSpace(body))
                {
                    markFail(u, "empty or blocked");
                    return;
                }
                var lines = NodeParser.SplitNodeLines(body);
                if (lines.Count == 0)
                {
                    markFail(u, "no parseable nodes");
                    return;
                }
                foreach (var ln in lines) bag.Add(ln);
                markOk(u);
                Interlocked.Increment(ref ok);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (Exception ex)
            {
                markFail(u, ex.GetType().Name);
            }
            finally { gate.Release(); }
        }));

        return (bag.Distinct(StringComparer.Ordinal).ToList(), ok);
    }

    private sealed class StubHttpHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, HttpResponseMessage> _responder;
        public StubHttpHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) => _responder = responder;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            try { return Task.FromResult(_responder(request)); }
            catch (Exception ex) { return Task.FromException<HttpResponseMessage>(ex); }
        }
    }

    internal static void RunSelfTest()
    {
        static void Assert(bool cond, string msg)
        {
            if (!cond) throw new InvalidOperationException($"[TG-SELF-TEST FAIL] {msg}");
        }

        // 1) SSRF / IP 校验
        Assert(IsPublicIpAddress(IPAddress.Parse("1.1.1.1")), "1.1.1.1 should be public");
        Assert(IsPublicIpAddress(IPAddress.Parse("2606:4700:4700::1111")), "CF v6 should be public");
        foreach (var badIp in new[] { "127.0.0.1", "10.0.0.5", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "::1", "fe80::1", "fc00::1", "::ffff:127.0.0.1", "::127.0.0.1", "64:ff9b::127.0.0.1", "2002:7f00:1::", "2001::1", "100::1", "100:0:0:1::1", "::ffff:0:0:0", "::ffff:0:0:1", "2001:10::1", "2001:11::1", "2001:1f::1", "2001:20::1", "2001:2::1", "3fff::1", "5f00::1", "192.88.99.1", "2001:3::1", "2001:30::1", "2001:1::1", "2001:1::2", "2001:1::3", "2001:4:112::1", "2001:5::1", "2001:1ff::1" })
            Assert(!IsPublicIpAddress(IPAddress.Parse(badIp)), $"{badIp} must be blocked");

        Assert(IsAllowedTgSubUrl("https://example.org/api/v1/client/subscribe?token=abc"), "valid sub URL should pass");
        Assert(IsAllowedTgSubUrl("https://example.org/config.json"), "json sub URL should pass");
        Assert(IsAllowedTgSubUrl("https://box.com/sub"), "box.com sub URL should pass");
        Assert(!IsAllowedTgSubUrl("https://example.org/app.js"), ".js should be blocked");
        Assert(!IsAllowedTgSubUrl("https://x.com/sub"), "x.com should be blocked");
        foreach (var badUrl in new[] {
            "http://example.org/sub",
            "https://example.org:8443/sub",
            "https://user:pass@example.org/sub",
            "https://127.0.0.1/sub",
            "https://169.254.169.254/latest/meta-data/sub",
            "https://localhost/sub",
            "https://example.org/app.apk",
            "https://t.me/somechannel",
            "https://example.org/about"
        })
            Assert(!IsAllowedTgSubUrl(badUrl), $"{badUrl} must be rejected");

        Assert(IsAllowedTgAttachmentUrl("https://cdn4.telegram-cdn.org/file/abc.txt"), "telegram cdn should pass");
        Assert(!IsAllowedTgAttachmentUrl("https://evil.example.com/file/abc.txt"), "evil host must be rejected");

        // 2) BFS 提取过滤
        var sampleBfsHtml = """
            <a class="tgme_widget_message_forwarded_from_name" href="https://t.me/GoodFwdChannel/12">x</a>
            <div class="tgme_widget_message_text">Free vless config from @MyFreeV2rayNet and https://t.me/joinchat/abc and @helperbot</div>
            <div class="tgme_widget_message_text">Buy shoes at @buy_shoes_now</div>
            """;
        var bfs = ExtractBfsHandles(sampleBfsHtml, "SelfChannel");
        Assert(bfs.Contains("GoodFwdChannel", StringComparer.OrdinalIgnoreCase), "forwarded handle missing");
        Assert(bfs.Contains("MyFreeV2rayNet", StringComparer.OrdinalIgnoreCase), "context handle missing");
        Assert(!bfs.Contains("joinchat", StringComparer.OrdinalIgnoreCase), "joinchat must be filtered");
        Assert(!bfs.Contains("helperbot", StringComparer.OrdinalIgnoreCase), "bot must be filtered");
        Assert(!bfs.Contains("buy_shoes_now", StringComparer.OrdinalIgnoreCase), "non-proxy spam must be filtered");

        // 3) 单帖提取: 明文 + <pre> 换行拼接 + Base64 块
        var b64Payload = Convert.ToBase64String(Encoding.UTF8.GetBytes("vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls&sni=b.example.com#b64node\n"));
        var sampleMsgHtml = $$"""
            <div class="tgme_widget_message_text"><pre>vless://22222222-2222-2222-2222-222222222222@
            198.51.100.2:443?security=tls#wrapped</pre><br>{{b64Payload}}</div>
            """;
        var extracted = ExtractMessageNodes(sampleMsgHtml);
        Assert(extracted.Any(x => x.Contains("198.51.100.2:443", StringComparison.Ordinal)), "wrapped pre URI missing");
        Assert(extracted.Any(x => x.Contains("198.51.100.1:443", StringComparison.Ordinal)), "base64 block URI missing");

        // 3b) 多条 URI 的 <pre> 不合并；换行 URI 不产出截断垃圾
        var multiPreHtml = """
            <div class="tgme_widget_message_text"><pre>vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls#a
            vless://22222222-2222-2222-2222-222222222222@198.51.100.2:443?security=tls#b</pre></div>
            """;
        var multi = ExtractMessageNodes(multiPreHtml);
        Assert(multi.Any(x => x.Contains("198.51.100.1:443?security=tls#a", StringComparison.Ordinal)), "multi pre first URI missing");
        Assert(multi.Any(x => x.Contains("198.51.100.2:443?security=tls#b", StringComparison.Ordinal)), "multi pre second URI missing");
        Assert(!multi.Any(x => x.Contains("198.51.100.1:443", StringComparison.Ordinal) && x.Contains("vless://2222", StringComparison.Ordinal)), "multi pre URIs merged");

        var wrappedHtml = """
            <div class="tgme_widget_message_text"><pre>vless://33333333-3333-3333-3333-333333333333@
            198.51.100.3:443?security=tls#wrapped3</pre></div>
            """;
        var wrapped = ExtractMessageNodes(wrappedHtml);
        Assert(wrapped.Any(x => x.Contains("198.51.100.3:443", StringComparison.Ordinal)), "wrapped pre URI missing");
        Assert(!wrapped.Any(x => x.Trim() == "vless://33333333-3333-3333-3333-333333333333@"), "truncated URI leaked");
        Assert(NodeParser.SplitNodeLines("vless://33333333-3333-3333-3333-333333333333@").Count == 0, "truncated URI should be dropped");

        var splitQueryHtml = """
            <div class="tgme_widget_message_text"><pre>vless://77777777-7777-7777-7777-777777777777@198.51.100.9:443?security=tls&sni=example.co
            m&type=ws&path=%2Fws#splitquery</pre></div>
            """;
        var splitQuery = ExtractMessageNodes(splitQueryHtml);
        Assert(splitQuery.Any(x => x.Contains("sni=example.com&type=ws&path=%2Fws#splitquery", StringComparison.Ordinal)), "split query URI not joined");
        Assert(splitQuery.Count(x => x.Contains("198.51.100.9:443", StringComparison.Ordinal)) == 1, "split query produced duplicate/truncated URI");

        var splitPbkHtml = """
            <div class="tgme_widget_message_text"><pre>vless://88888888-8888-8888-8888-888888888888@198.51.100.10:443?security=reality&pbk=ABCDEFG
            HIJKLMNOP&sid=abcd&type=tcp#splitpbk</pre></div>
            """;
        var splitPbk = ExtractMessageNodes(splitPbkHtml);
        Assert(splitPbk.Any(x => x.Contains("pbk=ABCDEFGHIJKLMNOP&sid=abcd&type=tcp#splitpbk", StringComparison.Ordinal)), "split pbk URI not joined");
        Assert(splitPbk.Count(x => x.Contains("198.51.100.10:443", StringComparison.Ordinal)) == 1, "split pbk produced duplicate/truncated URI");

        var twoOnLine = NodeParser.SplitNodeLines("vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443#a vless://22222222-2222-2222-2222-222222222222@198.51.100.2:443#b");
        Assert(twoOnLine.Count == 2 && twoOnLine.All(x => !x.Contains(' ')), "same-line URIs should split");
        var trailing = NodeParser.SplitNodeLines("vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443#a extra words");
        Assert(trailing.Count == 1 && trailing[0] == "vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443#a", "trailing text should be trimmed");
        var oneLinePreHtml = """<div class="tgme_widget_message_text"><pre>vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443#a vless://22222222-2222-2222-2222-222222222222@198.51.100.2:443#b</pre></div>""";
        var oneLinePre = ExtractMessageNodes(oneLinePreHtml);
        Assert(oneLinePre.Count(x => x.Contains("198.51.100.1:443", StringComparison.Ordinal)) == 1 && oneLinePre.Count(x => x.Contains("198.51.100.2:443", StringComparison.Ordinal)) == 1, "one-line pre URIs should not merge");
        Assert(!oneLinePre.Any(x => x.Contains("198.51.100.1:443", StringComparison.Ordinal) && x.Contains("vless://2222", StringComparison.Ordinal)), "one-line pre merged garbage");

        // 3b2) <pre> 中 URI 后的说明/Clash/Base64/普通单词不污染 URI，且非 URI 内容不丢失
        var uriPlusNoteHtml = """
            <div class="tgme_widget_message_text"><pre>vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls#a
            免费节点每日更新</pre></div>
            """;
        var uriPlusNote = ExtractMessageNodes(uriPlusNoteHtml);
        Assert(uriPlusNote.Any(x => x == "vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls#a"), "URI polluted by Chinese note");
        Assert(!uriPlusNote.Any(x => x.Contains("免费", StringComparison.Ordinal)), "Chinese note leaked into URI");

        var uriPlusHelloHtml = """
            <div class="tgme_widget_message_text"><pre>vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls#a
            hello</pre></div>
            """;
        Assert(ExtractMessageNodes(uriPlusHelloHtml).Any(x => x == "vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls#a"), "URI polluted by plain word");

        var uriNoFragHelloHtml = """
            <div class="tgme_widget_message_text"><pre>vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls
            hello</pre></div>
            """;
        Assert(ExtractMessageNodes(uriNoFragHelloHtml).Any(x => x == "vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls"), "URI without fragment polluted by plain word");

        var uriPlusClashHtml = """
            <div class="tgme_widget_message_text"><pre>vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls#a
            proxies:
              - name: clash-node
                type: trojan
                server: 198.51.100.2
                port: 443
                password: pass</pre></div>
            """;
        var uriPlusClash = ExtractMessageNodes(uriPlusClashHtml);
        Assert(uriPlusClash.Any(x => x == "vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls#a"), "URI polluted by proxies line");
        Assert(uriPlusClash.Any(x => x.StartsWith("trojan://", StringComparison.Ordinal) && x.Contains("198.51.100.2:443", StringComparison.Ordinal)), "clash node after URI lost");

        var b64AfterUri = Convert.ToBase64String(Encoding.UTF8.GetBytes("vless://22222222-2222-2222-2222-222222222222@198.51.100.3:443#b64"));
        var uriPlusB64Html = $"<div class=\"tgme_widget_message_text\"><pre>vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls#a\n{b64AfterUri}</pre></div>";
        var uriPlusB64 = ExtractMessageNodes(uriPlusB64Html);
        Assert(uriPlusB64.Any(x => x == "vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls#a"), "URI polluted by base64 line");
        Assert(uriPlusB64.Any(x => x.Contains("198.51.100.3:443", StringComparison.Ordinal)), "base64 node after URI lost");

        // 3b2b) N01: 换行 vmess/pbk/IPv6/trojan/中文 fragment 续行不被过度过滤
        var vmessJson = """{"v":"2","ps":"node","add":"198.51.100.1","port":"443","id":"11111111-1111-1111-1111-111111111111","aid":"0","scy":"auto","net":"tcp","type":"none","host":"","path":"","tls":"","sni":""}""";
        var vmessUri = "vmess://" + Convert.ToBase64String(Encoding.UTF8.GetBytes(vmessJson));
        var vmessSplit = 40;
        var wrappedVmessHtml = $"<div class=\"tgme_widget_message_text\"><pre>{vmessUri[..vmessSplit]}\n{vmessUri[vmessSplit..]}</pre></div>";
        Assert(ExtractMessageNodes(wrappedVmessHtml).Any(x => x == vmessUri), "wrapped vmess base64 URI not joined");

        var wrappedPbkHtml = """
            <div class="tgme_widget_message_text"><pre>vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=reality&pbk=ABCDEF
            GHIJKLMNOP</pre></div>
            """;
        Assert(ExtractMessageNodes(wrappedPbkHtml).Any(x => x.Contains("pbk=ABCDEFGHIJKLMNOP", StringComparison.Ordinal)), "wrapped pbk continuation not joined");

        var wrappedIpv6Html = """
            <div class="tgme_widget_message_text"><pre>vless://11111111-1111-1111-1111-111111111111@
            [2001:db8::1]:443?security=tls#a</pre></div>
            """;
        Assert(ExtractMessageNodes(wrappedIpv6Html).Any(x => x.Contains("[2001:db8::1]:443", StringComparison.Ordinal)), "wrapped IPv6 URI not joined");

        var wrappedTrojanHtml = """
            <div class="tgme_widget_message_text"><pre>trojan://password123
            4567890@198.51.100.1:443</pre></div>
            """;
        Assert(ExtractMessageNodes(wrappedTrojanHtml).Any(x => x == "trojan://password1234567890@198.51.100.1:443"), "wrapped trojan password URI not joined");

        var wrappedCnFragHtml = """
            <div class="tgme_widget_message_text"><pre>vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls#香
            港节点</pre></div>
            """;
        Assert(ExtractMessageNodes(wrappedCnFragHtml).Any(x => x.EndsWith("#香港节点", StringComparison.Ordinal)), "wrapped Chinese fragment not joined");

        var truncatedHtml = """<div class="tgme_widget_message_text"><pre>vless://11111111-1111-1111-1111-111111111111@</pre></div>""";
        Assert(!ExtractMessageNodes(truncatedHtml).Any(x => x.Contains("vless://", StringComparison.Ordinal)), "truncated URI leaked");

        // 3b2c) N03: 非 ASCII/ASCII fragment 与 query 续行
        var cnFragContHtml = """
            <div class="tgme_widget_message_text"><pre>vless://11111111-1111-1111-1111-111111111111@
            198.51.100.1:443?security=tls#香港节点</pre></div>
            """;
        Assert(ExtractMessageNodes(cnFragContHtml).Any(x => x == "vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls#香港节点"), "Chinese fragment continuation lost (IPv4)");
        var cnFragIpv6Html = """
            <div class="tgme_widget_message_text"><pre>vless://11111111-1111-1111-1111-111111111111@
            [2001:db8::1]:443?security=tls#香港节点</pre></div>
            """;
        Assert(ExtractMessageNodes(cnFragIpv6Html).Any(x => x == "vless://11111111-1111-1111-1111-111111111111@[2001:db8::1]:443?security=tls#香港节点"), "Chinese fragment continuation lost (IPv6)");
        var cnFragNextLineHtml = """
            <div class="tgme_widget_message_text"><pre>vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls
            #香港节点</pre></div>
            """;
        Assert(ExtractMessageNodes(cnFragNextLineHtml).Any(x => x.EndsWith("#香港节点", StringComparison.Ordinal)), "Chinese fragment next-line continuation lost");
        var cnQueryContHtml = """
            <div class="tgme_widget_message_text"><pre>vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls&sni=example.com
            &remarks=香港</pre></div>
            """;
        Assert(ExtractMessageNodes(cnQueryContHtml).Any(x => x.Contains("&remarks=香港", StringComparison.Ordinal)), "Chinese query continuation lost");
        var asciiFragContHtml = """
            <div class="tgme_widget_message_text"><pre>vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls#node
            name</pre></div>
            """;
        Assert(ExtractMessageNodes(asciiFragContHtml).Single() == "vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls#node", "ASCII fragment polluted by plain token");
        var asciiFragEncodedHtml = """
            <div class="tgme_widget_message_text"><pre>vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls#node
            %20name</pre></div>
            """;
        Assert(ExtractMessageNodes(asciiFragEncodedHtml).Any(x => x.EndsWith("#node%20name", StringComparison.Ordinal)), "ASCII fragment encoded continuation lost");

        // 3b2d) N02: 完整 URI 后的单 token 备注/@handle/短链/非 ASCII 行不得拼接
        var n02Cases = new (string BaseUri, string NextLine)[]
        {
            ("vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls#US", "hello"),
            ("vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls#US", "free"),
            ("vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls#US", "@channel"),
            ("vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls#US", "t.me/channel"),
            ("vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls", "-香港节点"),
            ("vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls", "@channel"),
            ("vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls", "t.me/channel"),
        };
        foreach (var (baseUri, nextLine) in n02Cases)
        {
            var n02Html = $"<div class=\"tgme_widget_message_text\"><pre>{baseUri}\n{nextLine}</pre></div>";
            var n02Nodes = ExtractMessageNodes(n02Html);
            Assert(n02Nodes.Count == 1 && n02Nodes[0] == baseUri, $"URI polluted by single-token line: {nextLine}");
        }

        // 3b3) Markdown/方括号/花括号尾随裁剪，IPv6 方括号保留
        var mdUri = NodeParser.SplitNodeLines("[vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443#a](https://example.com)");
        Assert(mdUri.Count == 1 && mdUri[0] == "vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443#a", "markdown URI suffix not trimmed");
        var bracketUri = NodeParser.SplitNodeLines("[vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443]");
        Assert(bracketUri.Count == 1 && bracketUri[0] == "vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443", "bracket URI not trimmed");
        var braceUri = NodeParser.SplitNodeLines("vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443#a}");
        Assert(braceUri.Count == 1 && braceUri[0] == "vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443#a", "brace URI not trimmed");
        var ipv6Uri = NodeParser.SplitNodeLines("vless://11111111-1111-1111-1111-111111111111@[2001:db8::1]:443#a");
        Assert(ipv6Uri.Count == 1 && ipv6Uri[0].Contains("[2001:db8::1]:443", StringComparison.Ordinal), "IPv6 bracket URI broken");

        // 3b4) N03: 合法 fragment/query 尾部不被裁剪，仅裁剪包裹符号与 Markdown 链接后缀
        var fragBracket = "vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443#node[1]";
        Assert(NodeParser.TrimNodeUri(fragBracket) == fragBracket, "fragment trailing ] should be preserved");
        var fragParen = "vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443#a](b";
        Assert(NodeParser.TrimNodeUri(fragParen) == fragParen, "fragment ](b should be preserved");
        var queryBracket = "vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?path=/x]";
        Assert(NodeParser.TrimNodeUri(queryBracket) == queryBracket, "query trailing ] should be preserved");
        Assert(NodeParser.TrimNodeUri("vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443#a](https://example.com)") == "vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443#a", "markdown suffix should be trimmed");
        Assert(NodeParser.SplitNodeLines(fragBracket).Single() == fragBracket, "SplitNodeLines should preserve fragment ]");
        Assert(NodeParser.SplitNodeLines(fragParen).Single() == fragParen, "SplitNodeLines should preserve fragment ](b");
        Assert(NodeParser.SplitNodeLines(queryBracket).Single() == queryBracket, "SplitNodeLines should preserve query ]");

        // 3b5) N04: fragment/query 尾部标点不被无条件裁剪，非 http(s) Markdown 后缀也裁剪
        var fragRound = "vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443#node(1)";
        Assert(NodeParser.TrimNodeUri(fragRound) == fragRound, "fragment trailing ) should be preserved");
        var fragDot = "vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443#a.";
        Assert(NodeParser.TrimNodeUri(fragDot) == fragDot, "fragment trailing . should be preserved");
        var fragComma = "vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443#a,";
        Assert(NodeParser.TrimNodeUri(fragComma) == fragComma, "fragment trailing , should be preserved");
        var queryBrace = "vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?path=/x}";
        Assert(NodeParser.TrimNodeUri(queryBrace) == queryBrace, "query trailing } should be preserved");
        Assert(NodeParser.TrimNodeUri("vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443#a](ftp://example.com)") == "vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443#a", "ftp markdown suffix should be trimmed");

        // 3b6) N03: 括号包裹 URI 与 query/fragment 尾部标点裁剪
        var parenUri = "(vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls)";
        Assert(NodeParser.SplitNodeLines(parenUri).Single() == "vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls", "parenthesized query URI not trimmed");
        Assert(NodeParser.TrimNodeUri("vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls&sni=example.com)") == "vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls&sni=example.com", "query trailing ) not trimmed");
        Assert(NodeParser.TrimNodeUri("vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls,") == "vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls", "query trailing , not trimmed");
        Assert(NodeParser.TrimNodeUri("vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls;") == "vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls", "query trailing ; not trimmed");
        Assert(NodeParser.TrimNodeUri("vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls#a)") == "vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls#a", "fragment trailing unmatched ) not trimmed");
        Assert(NodeParser.TrimNodeUri("vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443#a](mailto:foo)") == "vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443#a", "mailto markdown suffix should be trimmed");
        Assert(NodeParser.TrimNodeUri("vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443#a](example.com)") == "vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443#a", "relative markdown suffix should be trimmed");
        var fallbackParenHtml = "(vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls)";
        Assert(ExtractMessageNodes(fallbackParenHtml).Single() == "vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls", "fallback parenthesized URI not trimmed");

        // 3c) 换行 Base64 订阅可解码
        var b64Text = Convert.ToBase64String(Encoding.UTF8.GetBytes("vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443#a"));
        var wrappedB64 = b64Text[..76] + "\n" + b64Text[76..];
        Assert(NodeParser.SplitNodeLines(wrappedB64).Any(x => x.Contains("198.51.100.1:443", StringComparison.Ordinal)), "wrapped base64 decode failed");

        // 3c2) N06: 纯 Base64 正文只解码一次，计数不翻倍
        var pureB64Html = $"<div class=\"tgme_widget_message_text\">{b64Payload}</div>";
        var pureB64Nodes = ExtractMessageNodes(pureB64Html);
        Assert(pureB64Nodes.Count == 1 && pureB64Nodes[0].Contains("198.51.100.1:443", StringComparison.Ordinal), "pure base64 message decoded twice");

        // 3d) 嵌套 div 不截断正文；href-only 链接可提取；兜底忽略 script
        var nestedHtml = """<div class="tgme_widget_message_text"><blockquote><div>vless://44444444-4444-4444-4444-444444444444@198.51.100.4:443#nested</div></blockquote></div>""";
        Assert(ExtractMessageNodes(nestedHtml).Any(x => x.Contains("198.51.100.4:443", StringComparison.Ordinal)), "nested div message truncated");
        var hrefHtml = """<div class="tgme_widget_message_text"><a href="https://example.org/api/v1/client/subscribe?token=abc">click</a></div>""";
        var (_, thirdHref) = ExtractSubUrls(hrefHtml);
        Assert(thirdHref.Contains("https://example.org/api/v1/client/subscribe?token=abc"), "href-only sub URL missing");
        var braceHtml = """<div class="tgme_widget_message_text">https://example.org/api/v1/client/subscribe?token=abc}</div>""";
        var (_, thirdBrace) = ExtractSubUrls(braceHtml);
        Assert(thirdBrace.Contains("https://example.org/api/v1/client/subscribe?token=abc"), "trailing brace not trimmed");
        var fallbackHtml = """<html><script>var x="vless://66666666-6666-6666-6666-666666666666@198.51.100.7:443#script";</script><body>no message</body></html>""";
        Assert(!ExtractMessageNodes(fallbackHtml).Any(x => x.Contains("198.51.100.7:443", StringComparison.Ordinal)), "script URI leaked in fallback");

        // 3d2) N07: 未闭合正文 div 仍走 fallback 提取
        var unclosedHtml = """<div class="tgme_widget_message_text">vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443#unclosed""";
        Assert(ExtractMessageNodes(unclosedHtml).Any(x => x.Contains("198.51.100.1:443#unclosed", StringComparison.Ordinal)), "unclosed message div lost");

        // 3e) 转发来源 class 追加/属性乱序仍可识别
        var classHtml = """<a href="https://t.me/GoodFwdChannel/12" class="js-something tgme_widget_message_forwarded_from_name extra">x</a>""";
        Assert(ExtractBfsHandles(classHtml, "SelfChannel").Contains("GoodFwdChannel", StringComparer.OrdinalIgnoreCase), "forwarded handle with extra class/attr order missing");

        // 3f) NodeParser: legacy ss 含 /、sing-box 非数字 alter_id、Clash 扩展字段、insecure 归一化
        var legacySs = "ss://" + Convert.ToBase64String(Encoding.UTF8.GetBytes("aes-256-gcm:pa?ssword@example.com:443")) + "#legacy";
        Assert(NodeParser.IsCleanNodeUri(legacySs), "legacy ss with / should be clean");
        Assert(NodeParser.GetDedupKey(legacySs)?.Contains("example.com:443", StringComparison.Ordinal) == true, "legacy ss dedup key missing host");

        var singbox = """{"outbounds":[{"type":"vmess","server":"198.51.100.1","server_port":443,"uuid":"11111111-1111-1111-1111-111111111111","alter_id":"0","tag":"a"},{"type":"vless","server":"198.51.100.2","server_port":443,"uuid":"22222222-2222-2222-2222-222222222222","tag":"b"}]}""";
        Assert(NodeParser.SplitNodeLines(singbox).Count == 2, "singbox outbounds should both parse");

        var clashYaml = """
            proxies:
              - name: vless-hu
                type: vless
                server: 198.51.100.5
                port: 443
                uuid: 55555555-5555-5555-5555-555555555555
                tls: true
                servername: ""
                sni: sni.example.com
                alpn: [h2, http/1.1]
                network: httpupgrade
                httpupgrade-opts:
                  path: /hu
                  headers:
                    Host: hu.example.com
              - name: ss-plugin
                type: ss
                server: 198.51.100.6
                port: 443
                cipher: aes-256-gcm
                password: pass
                plugin: obfs
                plugin-opts:
                  mode: tls
                  host: obfs.example.com
            """;
        var clashLines = NodeParser.SplitNodeLines(clashYaml);
        Assert(clashLines.Any(x => x.StartsWith("vless://", StringComparison.Ordinal) && x.Contains("type=httpupgrade", StringComparison.Ordinal) && x.Contains("path=%2Fhu", StringComparison.Ordinal) && x.Contains("host=hu.example.com", StringComparison.Ordinal) && x.Contains("sni=sni.example.com", StringComparison.Ordinal) && x.Contains("alpn=h2%2Chttp%2F1.1", StringComparison.Ordinal)), "clash httpupgrade/alpn/sni extraction mismatch");
        var ssLine = clashLines.FirstOrDefault(x => x.StartsWith("ss://", StringComparison.Ordinal));
        Assert(ssLine is not null && ssLine.Contains("plugin=obfs", StringComparison.Ordinal), "clash ss plugin missing");
        var ssUserinfo = ssLine is null ? "" : ssLine[5..ssLine.IndexOf('@')];
        Assert(!ssUserinfo.Contains('/') && !ssUserinfo.Contains('+') && !ssUserinfo.Contains('='), "ss userinfo not URL-safe");

        var insecure1 = NodeParser.GetDedupKey("vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls&allowInsecure=True");
        var insecure2 = NodeParser.GetDedupKey("vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls&allowInsecure=tRuE");
        Assert(insecure1 is not null && insecure1 == insecure2, "insecure normalization mismatch");

        // 3f2) N04: query 含裸 @ 时去重键仍取 authority 主机
        var atPathKey = NodeParser.GetDedupKey("vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls&path=/@foo#a");
        Assert(atPathKey is not null && atPathKey.Contains("198.51.100.1:443", StringComparison.Ordinal), "dedup key broken by @ in path query");
        var atSniKey = NodeParser.GetDedupKey("vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls&sni=user@example.com:443#a");
        Assert(atSniKey is not null && atSniKey.Contains("198.51.100.1:443", StringComparison.Ordinal) && !atSniKey.Contains("example.com:443", StringComparison.Ordinal), "dedup key host polluted by @ in sni query");
        var encodedAtKey = NodeParser.GetDedupKey("vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls&path=%2F%40foo#a");
        Assert(encodedAtKey is not null && encodedAtKey.Contains("198.51.100.1:443", StringComparison.Ordinal), "encoded @ query dedup key broken");
        var rawQCredKey = NodeParser.GetDedupKey("trojan://pa?ss@198.51.100.1:443#a");
        Assert(rawQCredKey is not null && rawQCredKey.Contains("198.51.100.1:443", StringComparison.Ordinal), "dedup key broken by raw ? in credential");
        var rawQCredQueryKey = NodeParser.GetDedupKey("trojan://pa?ss@198.51.100.1:443?security=tls#a");
        Assert(rawQCredQueryKey is not null && rawQCredQueryKey.Contains("198.51.100.1:443", StringComparison.Ordinal), "dedup key broken by raw ? in credential with query");

        // 3f2b) N05: authority 无 @ 的 hysteria 不被 query 中 @host:port 覆盖；缺端口畸形 URI 返回 null
        var hysteriaKey = NodeParser.GetDedupKey("hysteria://198.51.100.1:443?auth=user@example.com:443");
        Assert(hysteriaKey is not null && hysteriaKey.Contains("198.51.100.1:443", StringComparison.Ordinal) && !hysteriaKey.Contains("example.com:443", StringComparison.Ordinal), "hysteria query @ polluted host");
        var missingPortKey = NodeParser.GetDedupKey("vless://11111111-1111-1111-1111-111111111111@198.51.100.1?security=tls&sni=user@example.com:443");
        Assert(missingPortKey is null, "missing port URI should return null dedup key");
        Assert(NodeParser.GetDedupKey("vless://11111111-1111-1111-1111-111111111111@[2001:db8::1]") is null, "missing port IPv6 URI should return null dedup key");
        Assert(NodeParser.GetDedupKey("vless://11111111-1111-1111-1111-111111111111@[2001:db8::1]?security=tls") is null, "missing port IPv6 URI with query should return null dedup key");
        Assert(NodeParser.GetDedupKey("vless://11111111-1111-1111-1111-111111111111@[2001:db8::1]:443?security=tls") is not null, "valid IPv6 URI dedup key missing");

        // 3f3) N12: reality 空 pbk 不算 clean
        Assert(!NodeParser.IsCleanNodeUri("vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=reality&pbk=&sid=abc#a"), "empty reality pbk must not be clean");
        Assert(!NodeParser.IsCleanNodeUri("vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=reality&sid=abc#a"), "missing reality pbk must not be clean");
        Assert(NodeParser.IsCleanNodeUri("vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=reality&pbk=ABCDEFGHIJKLMNOP&sid=abc#a"), "non-empty reality pbk should be clean");

        var snellYaml = """
            proxies:
              - name: snell
                type: snell
                server: 198.51.100.8
                port: 443
            """;
        Assert(NodeParser.CountNodes(snellYaml) == 0, "unsupported clash type should count 0");

        // 3g) 种子来源/冷却/机器人判定
        var seedChannels = new Dictionary<string, TgChannelRecord>(StringComparer.OrdinalIgnoreCase);
        var seedFile = Path.Combine(Path.GetTempPath(), $"tg_seeds_selftest_{Guid.NewGuid():N}.json");
        File.WriteAllText(seedFile, """{"channels":[{"handle":"seed_channel"}]}""");
        try { SyncSeeds(seedChannels, new Dictionary<string, long>(), seedFile); } finally { File.Delete(seedFile); }
        Assert(seedChannels.TryGetValue("seed_channel", out var seedRec) && seedRec.Source == "seed", "seed source mismatch");

        // 3g0) N01: PrunePools 移除的频道不会被残留 legacy 游标复活
        var pruneChannels = new Dictionary<string, TgChannelRecord>(StringComparer.OrdinalIgnoreCase)
        {
            ["keep_chan"] = new TgChannelRecord { Status = "active", Source = "builtin", LastOkEpoch = 100 },
            ["deadchan2"] = new TgChannelRecord { Status = "dead", Source = "search", LastOkEpoch = 100, LastFailEpoch = 50, LastPostId = 100 }
        };
        PrunePools(pruneChannels, 1_000_000_000);
        Assert(!pruneChannels.ContainsKey("deadchan2"), "PrunePools should remove stale dead channel");
        SyncSeeds(pruneChannels, new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase) { ["deadchan2"] = 100 }, null);
        Assert(!pruneChannels.ContainsKey("deadchan2"), "pruned channel resurrected by legacy cursor");
        var legacyMigrate = new Dictionary<string, TgChannelRecord>(StringComparer.OrdinalIgnoreCase);
        SyncSeeds(legacyMigrate, new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase) { ["legacychan"] = 25 }, null);
        Assert(legacyMigrate.TryGetValue("legacychan", out var legacyRec) && legacyRec.Status == "active" && legacyRec.Source == "builtin" && legacyRec.LastPostId == 25, "first-run legacy cursor migration broken");
        var nullSeedChannels = new Dictionary<string, TgChannelRecord>(StringComparer.OrdinalIgnoreCase);
        var nullSeedFile = Path.Combine(Path.GetTempPath(), $"tg_seeds_selftest_{Guid.NewGuid():N}.json");
        File.WriteAllText(nullSeedFile, """{"channels":[null,{"handle":"valid_channel"}]}""");
        try { SyncSeeds(nullSeedChannels, new Dictionary<string, long>(), nullSeedFile); } finally { File.Delete(nullSeedFile); }
        Assert(nullSeedChannels.TryGetValue("valid_channel", out var validSeed) && validSeed.Source == "seed", "null seed element broke seed loading");
        var cooledBuiltin = new Dictionary<string, TgChannelRecord>(StringComparer.OrdinalIgnoreCase)
        {
            ["v2rayng_org"] = new TgChannelRecord { Status = "candidate", Source = "builtin", LastOkEpoch = 100 }
        };
        SyncSeeds(cooledBuiltin, new Dictionary<string, long>(), null);
        Assert(cooledBuiltin["v2rayng_org"].Status == "candidate", "analyzed builtin candidate must not be promoted");
        var cooldownCh = new Dictionary<string, TgChannelRecord>(StringComparer.OrdinalIgnoreCase)
        {
            ["zero_epoch"] = new TgChannelRecord { Status = "cooldown", FailStreak = 3, LastFailEpoch = 0 }
        };
        var (act2, tri2) = SelectRoundTargets(cooldownCh, 10000);
        Assert(!act2.Contains("zero_epoch") && !tri2.Contains("zero_epoch"), "cooldown with epoch 0 must not be ready");
        Assert(!GitHubAnalyzer.IsBotCommit(new GitHubCommit { Commit = new CommitDetail { Author = new GitAuthor { Name = "faction" }, Message = "update" }, Author = new GitHubUser { Login = "faction" } }), "human with action substring misclassified as bot");
        Assert(!GitHubAnalyzer.IsBotCommit(new GitHubCommit { Commit = new CommitDetail { Author = new GitAuthor { Name = "Cronin" }, Message = "update" }, Author = new GitHubUser { Login = "cronin" } }), "human cronin misclassified as bot");
        Assert(!GitHubAnalyzer.IsBotCommit(new GitHubCommit { Commit = new CommitDetail { Author = new GitAuthor { Name = "alice" }, Message = "fix cron job" }, Author = new GitHubUser { Login = "alice" } }), "human cron message misclassified as bot");
        Assert(GitHubAnalyzer.IsBotCommit(new GitHubCommit { Commit = new CommitDetail { Author = new GitAuthor { Name = "github-actions[bot]" }, Message = "update" }, Author = new GitHubUser { Login = "github-actions[bot]" } }), "github-actions bot not detected");
        Assert(GitHubAnalyzer.IsBotCommit(new GitHubCommit { Commit = new CommitDetail { Author = new GitAuthor { Name = "dependabot[bot]" }, Message = "bump" }, Author = new GitHubUser { Login = "dependabot[bot]" } }), "dependabot bot not detected");

        // 3g2) N02: 增量抓取只把 ID > prevMax 的帖子计入 fresh
        var incHtml = """
            <div data-post="ch/100"><div class="tgme_widget_message_text">vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443#old</div></div>
            <div data-post="ch/200"><div class="tgme_widget_message_text">vless://22222222-2222-2222-2222-222222222222@198.51.100.2:443#new</div></div>
            """;
        var (incAll, incFresh) = ExtractPostNodesByCursor(incHtml, 150);
        Assert(incAll.Count == 2 && incFresh.Count == 1 && incFresh[0].Contains("198.51.100.2:443", StringComparison.Ordinal), "incremental post classification failed");
        var (incAllZero, incFreshZero) = ExtractPostNodesByCursor(incHtml, 200);
        Assert(incAllZero.Count == 2 && incFreshZero.Count == 0, "old posts counted as fresh");
        var (incAllFirst, incFreshFirst) = ExtractPostNodesByCursor(incHtml, 0);
        Assert(incAllFirst.Count == 2 && incFreshFirst.Count == 2, "first fetch should treat all posts fresh");

        // 3g3) N01: prevMax > 0 的 trial 用第 0 页全部节点作为活跃度证据
        var trialOldZero = EvaluateTrial(false, 0.1, 150, 0, 0, 10, 10, 0);
        Assert(trialOldZero.Promote && trialOldZero.Raw == 10 && trialOldZero.Nodes == 10, "prevMax>0 trial with old page nodes should promote");
        Assert(EvaluateTrial(false, 0.1, 150, 4, 4, 10, 10, 0).Promote, "prevMax>0 trial with 1-4 fresh nodes should promote");
        Assert(!EvaluateTrial(false, 0.1, 150, 0, 0, 4, 4, 0).Promote, "prevMax>0 trial with <5 total nodes should not promote");
        Assert(!EvaluateTrial(false, 0.1, 0, 4, 4, 10, 10, 0).Promote, "new trial with <5 fresh nodes should not promote");
        Assert(EvaluateTrial(false, 0.1, 0, 5, 5, 10, 10, 0).Promote, "new trial with >=5 fresh nodes should promote");
        var trialNew = EvaluateTrial(false, 0.1, 0, 4, 4, 10, 10, 0);
        Assert(trialNew.Raw == 4 && trialNew.Nodes == 4, "new trial should use fresh nodes");

        // 3g4) N02: 回复预览块不计入节点/fresh/订阅链接/BFS mention
        var replyHtml = """
            <div data-post="ch/200">
              <a class="tgme_widget_message_reply" href="https://t.me/ch/100">
                <div class="tgme_widget_message_text js-message_reply_text">vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443#quoted https://example.org/api/v1/client/subscribe?token=quoted @QuotedChannel</div>
              </a>
              <div class="tgme_widget_message_text">vless://22222222-2222-2222-2222-222222222222@198.51.100.2:443#real</div>
            </div>
            """;
        var (replyAll, replyFresh) = ExtractPostNodesByCursor(replyHtml, 150);
        Assert(replyAll.Count == 1 && replyAll[0].Contains("198.51.100.2:443", StringComparison.Ordinal) && !replyAll.Any(x => x.Contains("198.51.100.1:443", StringComparison.Ordinal)), "reply preview node leaked");
        Assert(replyFresh.Count == 1 && replyFresh[0].Contains("198.51.100.2:443", StringComparison.Ordinal), "reply preview node counted fresh");
        var (replyKnown, replyThird) = ExtractSubUrls(replyHtml);
        Assert(!replyKnown.Concat(replyThird).Any(u => u.Contains("token=quoted", StringComparison.Ordinal)), "reply preview sub URL leaked");
        Assert(!ExtractBfsHandles(replyHtml, "self").Contains("QuotedChannel", StringComparer.OrdinalIgnoreCase), "reply preview mention leaked");
        var replyOnlyHtml = """<a class="tgme_widget_message_reply" href="https://t.me/ch/100"><div class="tgme_widget_message_text js-message_reply_text">vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443#quoted</div></a>""";
        Assert(ExtractMessageNodes(replyOnlyHtml).Count == 0, "reply preview-only block extracted as message");
        var nestedReplyHtml = """<a class="tgme_widget_message_reply" href="https://t.me/ch/100"><div class="tgme_widget_message_author"><a href="https://t.me/ch">Channel</a></div><div class="tgme_widget_message_text">vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443#quoted</div></a>""";
        Assert(ExtractMessageNodes(nestedReplyHtml).Count == 0, "nested-anchor reply preview block extracted as message");

        // 3h) 损坏状态/特征库可恢复，原子写无残留 tmp
        var tempDir = Path.Combine(Path.GetTempPath(), $"collector_selftest_{Guid.NewGuid():N}");
        try
        {
            Directory.CreateDirectory(tempDir);
            File.WriteAllText(Path.Combine(tempDir, "features.json"), "{bad");
            var lib = new FeatureLibrary(tempDir);
            Assert(lib.Get("x") is null, "corrupt feature library should reset");
            Assert(Directory.GetFiles(tempDir, "features.json.corrupt-*").Length == 1, "corrupt feature library backup missing");
            File.WriteAllText(Path.Combine(tempDir, "features.json"), "{bad2");
            var lib2 = new FeatureLibrary(tempDir);
            Assert(lib2.Get("x") is null, "second corrupt feature library should reset");
            Assert(Directory.GetFiles(tempDir, "features.json.corrupt-*").Length == 2, "same-second feature library backups not unique");

            File.WriteAllText(Path.Combine(tempDir, "collector_state.json"), "{bad");
            var store = new CollectorStateStore(tempDir, new DiscoverySettings());
            Assert(store.State.Settings.RepoCount == 10, "corrupt collector state should reset to defaults");
            Assert(Directory.GetFiles(tempDir, "collector_state.json.corrupt-*").Length == 1, "corrupt collector state backup missing");
            File.WriteAllText(Path.Combine(tempDir, "collector_state.json"), "{bad2");
            var store2 = new CollectorStateStore(tempDir, new DiscoverySettings());
            Assert(store2.State.Settings.RepoCount == 10, "second corrupt collector state should reset to defaults");
            Assert(Directory.GetFiles(tempDir, "collector_state.json.corrupt-*").Length == 2, "same-second collector state backups not unique");

            var atomicPath = Path.Combine(tempDir, "atomic.txt");
            AtomicFile.Write(atomicPath, "one");
            AtomicFile.Write(atomicPath, "two");
            Assert(File.ReadAllText(atomicPath) == "two", "atomic file content mismatch");
            Assert(Directory.GetFiles(tempDir, "*.tmp").Length == 0, "atomic file left tmp behind");
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }

        var partialDir = Path.Combine(Path.GetTempPath(), $"collector_state_selftest_{Guid.NewGuid():N}");
        try
        {
            Directory.CreateDirectory(partialDir);
            var partialJson = """{"Settings":{"RepoCount":10,"InactiveDays":7,"AnalysisConcurrency":1,"SkipSearched":false,"SkipFavorites":false,"SearchHistoryDays":1,"DownloadMirror":""},"Current":{"GeneratedAt":"2026-01-01T00:00:00Z","Repositories":[{"FullName":"a/b","Links":null}],"Subscriptions":null},"Favorites":[],"History":[]}""";
            File.WriteAllText(Path.Combine(partialDir, "collector_state.json"), partialJson);
            var partialStore = new CollectorStateStore(partialDir, new DiscoverySettings());
            partialStore.FinishRun(
                new DiscoverySnapshot(DateTimeOffset.UtcNow, [new RepoInfo { FullName = "c/d", Links = new() }], ["https://example.org/sub"]),
                new RunHistory(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, true, 1, null, []),
                null, merge: true);
            Assert(partialStore.State.Current is not null && partialStore.State.Current.Repositories.Any(r => r.FullName == "c/d"), "merge with partial state failed");
        }
        finally
        {
            try { Directory.Delete(partialDir, true); } catch { }
        }

        var nullSettingsDir = Path.Combine(Path.GetTempPath(), $"collector_state_selftest_{Guid.NewGuid():N}");
        try
        {
            Directory.CreateDirectory(nullSettingsDir);
            File.WriteAllText(Path.Combine(nullSettingsDir, "collector_state.json"), """{"Settings":null,"Current":null,"Favorites":[],"History":[]}""");
            var nullSettingsStore = new CollectorStateStore(nullSettingsDir, new DiscoverySettings());
            Assert(nullSettingsStore.State.Settings.RepoCount == 10, "null settings should reset to defaults");
            Assert(Directory.GetFiles(nullSettingsDir, "collector_state.json.corrupt-*").Length == 1, "null settings backup missing");
        }
        finally
        {
            try { Directory.Delete(nullSettingsDir, true); } catch { }
        }

        // 4) 分级缓存 + 轮换限额
        Assert(ComputeRollingCap(new TgChannelRecord { LastUniqueNew = 250 }) == RollingCapHigh, "high cap mismatch");
        Assert(ComputeRollingCap(new TgChannelRecord { ZeroNewStreak = 4, LastRaw = 10 }) == RollingCapLow, "low cap mismatch");
        Assert(ComputeRollingCap(new TgChannelRecord { LastUniqueNew = 20 }) == RollingCapMid, "mid cap mismatch");

        var synth = new Dictionary<string, TgChannelRecord>(StringComparer.Ordinal);
        for (var i = 0; i < 160; i++)
            synth[$"active_{i:D3}"] = new TgChannelRecord { Status = "active", DensityScore = 160 - i, LastOkEpoch = 100 };
        for (var i = 0; i < 50; i++)
            synth[$"cand_{i:D3}"] = new TgChannelRecord { Status = "candidate", Source = "search" };
        synth["dead_ch"] = new TgChannelRecord { Status = "dead" };
        var (act, tri) = SelectRoundTargets(synth, 10000);
        Assert(act.Count == ActivePerRound && tri.Count == TrialCandidatesPerRound, $"unexpected round sizes: {act.Count}/{tri.Count}");
        Assert(!act.Contains("dead_ch") && !tri.Contains("dead_ch"), "dead channel must be excluded");

        // 3i) N02: L3 NotNodeRepo 保留 L1 有效链接且不拉黑；无 L1 时仍标 NotNodeRepo
        var n02Dir = Path.Combine(Path.GetTempPath(), $"collector_n02_selftest_{Guid.NewGuid():N}");
        try
        {
            Directory.CreateDirectory(n02Dir);
            var n02Lib = new FeatureLibrary(n02Dir);
            n02Lib.Save(new RepoFeature { FullName = "test/nonnode", KnownSubPaths = ["sub.txt"], AnalysisCount = 3 });
            var treeJson = """{"tree":[{"path":"main.go","type":"blob"},{"path":"Dockerfile","type":"blob"},{"path":"package.json","type":"blob"}]}""";
            var apiStub = new StubHttpHandler(req =>
            {
                if (req.RequestUri!.AbsolutePath.Contains("/git/trees/", StringComparison.Ordinal))
                    return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(treeJson) };
                return new HttpResponseMessage(HttpStatusCode.NotFound);
            });
            var rawStub = new StubHttpHandler(req =>
            {
                var u = req.RequestUri!.AbsoluteUri;
                if (u.EndsWith("/sub.txt", StringComparison.Ordinal))
                    return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls#a") };
                if (u.EndsWith("/README.md", StringComparison.Ordinal))
                    return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("panel deploy script") };
                return new HttpResponseMessage(HttpStatusCode.NotFound);
            });
            using var n02Github = new GitHubService(null, false, apiStub, rawStub);
            var kept = SubscriptionFinder.FindLinksAsync(n02Github, "test/nonnode", branch: "main", library: n02Lib).GetAwaiter().GetResult();
            Assert(kept.Count == 1 && kept[0].NodeCount > 0, "L1 valid links lost when L3 classifies NotNodeRepo");
            Assert(n02Lib.Get("test/nonnode")?.Category != RepoCategory.NotNodeRepo, "repo with valid L1 links must not be marked NotNodeRepo");
            var empty = SubscriptionFinder.FindLinksAsync(n02Github, "test/nonnode2", branch: "main", library: n02Lib).GetAwaiter().GetResult();
            Assert(empty.Count == 0, "NotNodeRepo without L1 links should return empty");
            Assert(n02Lib.Get("test/nonnode2")?.Category == RepoCategory.NotNodeRepo, "NotNodeRepo without L1 links should be marked");
        }
        finally
        {
            try { Directory.Delete(n02Dir, true); } catch { }
        }

        // 3j) N03: registry 大小写重复键合并 + null 过滤
        var n03Dir = Path.Combine(Path.GetTempPath(), $"collector_n03_selftest_{Guid.NewGuid():N}");
        try
        {
            Directory.CreateDirectory(n03Dir);
            var gzPath = Path.Combine(n03Dir, "source_registry.json.gz");
            var legacyPath = Path.Combine(n03Dir, "sub_health.json");
            var registryJson = """{"Version":2,"Subscriptions":{"https://a":{"LastOkEpoch":1},"https://b":null},"TgCursors":{"Chan":100,"chan":200},"TgChannels":{"V2rayng_Org":{"Status":"active","LastOkEpoch":100,"LastPostId":5},"v2rayng_org":{"Status":"candidate","LastOkEpoch":50,"LastPostId":9},"nullch":null},"DerivedSubscriptions":{"https://raw.githubusercontent.com/o/r/main/sub.txt":0,"https://invalid.example/a":0,"":0}}""";
            using (var fs = File.Create(gzPath))
            using (var gz = new GZipStream(fs, CompressionLevel.Optimal))
            using (var writer = new StreamWriter(gz, Encoding.UTF8))
                writer.Write(registryJson);
            var loadMethod = typeof(Program).GetMethod("LoadRegistry", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static);
            Assert(loadMethod is not null, "LoadRegistry not found");
            var reg = loadMethod!.Invoke(null, [gzPath, legacyPath]);
            Assert(reg is not null, "LoadRegistry returned null");
            var subs = (System.Collections.IDictionary)reg!.GetType().GetProperty("Subscriptions")!.GetValue(reg)!;
            var cursors = (System.Collections.IDictionary)reg.GetType().GetProperty("TgCursors")!.GetValue(reg)!;
            var tgChannels = (System.Collections.IDictionary)reg.GetType().GetProperty("TgChannels")!.GetValue(reg)!;
            Assert(subs.Count == 1, "registry subscriptions null not filtered");
            Assert(cursors.Count == 1 && cursors.Values.Cast<long>().Single() == 200, "registry tg cursors case duplicate not merged");
            Assert(tgChannels.Count == 1, "registry tg channels case duplicate not merged");
            var mergedChannel = tgChannels.Values.Cast<TgChannelRecord>().Single();
            Assert(mergedChannel.Status == "active" && mergedChannel.LastPostId == 9, "registry tg channel merge picked wrong record");
            var derivedSubs = (System.Collections.IDictionary)reg.GetType().GetProperty("DerivedSubscriptions")!.GetValue(reg)!;
            Assert(derivedSubs.Count == 1 && derivedSubs.Contains("https://raw.githubusercontent.com/o/r/main/sub.txt"), "registry derived subscriptions not normalized");
        }
        finally
        {
            try { Directory.Delete(n03Dir, true); } catch { }
        }

        // 3j2) N06: 大小写重复频道键合并保留失败/密度/状态等字段
        var normalizeMethod = typeof(Program).GetMethod("NormalizeTgChannels", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static);
        Assert(normalizeMethod is not null, "NormalizeTgChannels not found");
        var dupChannels = new Dictionary<string, TgChannelRecord>(StringComparer.Ordinal)
        {
            ["V2rayng_Org"] = new TgChannelRecord { Status = "active", LastOkEpoch = 100, LastFailEpoch = 50, LastPostId = 5, FailStreak = 2, ZeroNewStreak = 3, DensityScore = 10, RollingCap = 3000, LastRaw = 40, LastSubLinks = 2, LastPagesScanned = 4, HitPageCap = true },
            ["v2rayng_org"] = new TgChannelRecord { Status = "candidate", LastOkEpoch = 200, LastFailEpoch = 150, LastPostId = 9, FailStreak = 1, ZeroNewStreak = 1, DensityScore = 0, RollingCap = 1000, LastRaw = 10, LastSubLinks = 1, LastPagesScanned = 2, HitPageCap = false }
        };
        var normalized = (Dictionary<string, TgChannelRecord>)normalizeMethod!.Invoke(null, [dupChannels])!;
        Assert(normalized.Count == 1, "NormalizeTgChannels duplicate keys not merged");
        var mergedDup = normalized.Values.Single();
        Assert(mergedDup.Status == "active", "NormalizeTgChannels downgraded active status");
        Assert(mergedDup.FailStreak == 2 && mergedDup.ZeroNewStreak == 3 && mergedDup.DensityScore == 10 && mergedDup.RollingCap == 3000, "NormalizeTgChannels lost health fields");
        Assert(mergedDup.LastRaw == 40 && mergedDup.LastSubLinks == 2 && mergedDup.LastPagesScanned == 4 && mergedDup.HitPageCap, "NormalizeTgChannels lost activity fields");
        Assert(mergedDup.LastPostId == 9, "NormalizeTgChannels lost max LastPostId");
        Assert(mergedDup.LastOkEpoch == 200 && mergedDup.LastFailEpoch == 150, "NormalizeTgChannels lost max epochs");
        var dupCooldown = new Dictionary<string, TgChannelRecord>(StringComparer.Ordinal)
        {
            ["a"] = new TgChannelRecord { Status = "cooldown", LastOkEpoch = 100, FailStreak = 1 },
            ["A"] = new TgChannelRecord { Status = "cooldown", LastFailEpoch = 200, FailStreak = 1 }
        };
        var normCooldown = ((Dictionary<string, TgChannelRecord>)normalizeMethod.Invoke(null, [dupCooldown])!).Values.Single();
        Assert(normCooldown.LastOkEpoch == 100 && normCooldown.LastFailEpoch == 200, "NormalizeTgChannels cooldown lost LastOkEpoch/LastFailEpoch");
        var dupDead = new Dictionary<string, TgChannelRecord>(StringComparer.Ordinal)
        {
            ["d"] = new TgChannelRecord { Status = "dead", LastOkEpoch = 100 },
            ["D"] = new TgChannelRecord { Status = "", LastOkEpoch = 50 }
        };
        var normDead = ((Dictionary<string, TgChannelRecord>)normalizeMethod.Invoke(null, [dupDead])!).Values.Single();
        Assert(normDead.Status == "dead", "NormalizeTgChannels unknown status overwrote dead");
        var dupEmpty = new Dictionary<string, TgChannelRecord>(StringComparer.Ordinal)
        {
            ["x"] = new TgChannelRecord { Status = "", LastOkEpoch = 100 },
            ["X"] = new TgChannelRecord { Status = "dead", LastOkEpoch = 50 }
        };
        var normEmpty = ((Dictionary<string, TgChannelRecord>)normalizeMethod.Invoke(null, [dupEmpty])!).Values.Single();
        Assert(normEmpty.Status == "dead", "NormalizeTgChannels empty status not normalized");
        var singleEmpty = new Dictionary<string, TgChannelRecord>(StringComparer.Ordinal)
        {
            ["y"] = new TgChannelRecord { Status = "" }
        };
        var normSingleEmpty = ((Dictionary<string, TgChannelRecord>)normalizeMethod.Invoke(null, [singleEmpty])!).Values.Single();
        Assert(normSingleEmpty.Status == "dead", "NormalizeTgChannels single empty status not normalized");

        // 3k) N10: IOException 被下载/条件请求捕获并返回空结果
        var ioStub = new StubHttpHandler(_ => throw new IOException("simulated io failure"));
        using (var ioGithub = new GitHubService(null, false, ioStub, ioStub))
        {
            var ioContent = ioGithub.GetUrlAsync("https://example.org/sub.txt").GetAwaiter().GetResult();
            Assert(ioContent is null, "GetUrlAsync should swallow IOException");
            var ioCond = ioGithub.GetUrlConditionalAsync("https://example.org/sub.txt", null, null).GetAwaiter().GetResult();
            Assert(ioCond.Content is null && !ioCond.NotModified, "GetUrlConditionalAsync should swallow IOException");
        }

        // 3k2) N08: 受限模式镜像失败后回退直连
        var mirrorStub = new StubHttpHandler(req =>
        {
            var host = req.RequestUri!.Host;
            if (host == "cdn.jsdelivr.net") throw new HttpRequestException("mirror down");
            if (host == "raw.githubusercontent.com")
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("mirror-fallback-ok") };
            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });
        using (var mirrorGithub = new GitHubService(null, true, mirrorStub, mirrorStub))
        {
            mirrorGithub.CurrentProxy = GitHubService.PublicMirrors.First(p => p.Name == "jsDelivr (cdn)");
            var mirrorContent = mirrorGithub.GetUrlAsync("https://raw.githubusercontent.com/owner/repo/main/sub.txt").GetAwaiter().GetResult();
            Assert(mirrorContent == "mirror-fallback-ok", "restricted mirror failure should fall back to direct");
            var condFallback = mirrorGithub.GetUrlConditionalAsync("https://raw.githubusercontent.com/owner/repo/main/sub.txt", null, null).GetAwaiter().GetResult();
            Assert(condFallback.Content == "mirror-fallback-ok" && !condFallback.NotModified, "conditional mirror failure should fall back to direct");
        }

        // 3k3) N10: 频道页响应体超过上限时失败
        var bigStub = new StubHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(new string('a', TgMaxPageBytes + 1024)) });
        using (var limitedHttp = CreateTgPageClient(bigStub))
        {
            var oversizedRejected = false;
            try
            {
                using var resp = limitedHttp.GetAsync("https://t.me/s/selftest").GetAwaiter().GetResult();
            }
            catch (HttpRequestException)
            {
                oversizedRejected = true;
            }
            Assert(oversizedRejected, "oversized TG page should be rejected");
        }

        // 3k4) N04: meta 派生订阅合并与归一化
        var mergedSubUrls = Program.MergeSubscriptionUrls(
            ["https://raw.githubusercontent.com/o/r/main/a.txt"],
            new Dictionary<string, byte>(StringComparer.Ordinal)
            {
                ["https://raw.githubusercontent.com/o/r/main/a.txt"] = 0,
                ["https://raw.githubusercontent.com/o/r/main/b.txt"] = 0,
                ["http://invalid.example/sub.txt"] = 0
            });
        Assert(mergedSubUrls.Count == 2 && mergedSubUrls[0].EndsWith("/a.txt", StringComparison.Ordinal) && mergedSubUrls[1].EndsWith("/b.txt", StringComparison.Ordinal), "derived subscription merge failed");

        // 3l) N08: 多源计数使用轻量数组并限制追踪来源数
        var multiSource = new Program.UniqueEntry { Key = default, Uri = "vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443#a", Proto = "vless", Source = "a", SeenCount = 1 };
        Assert(!Program.RegisterSource(multiSource, "a") && multiSource.SeenCount == 1, "same source should not increment SeenCount");
        Assert(Program.RegisterSource(multiSource, "b") && multiSource.SeenCount == 2, "second source should increment SeenCount");
        Assert(!Program.RegisterSource(multiSource, "b") && multiSource.SeenCount == 2, "duplicate second source should not increment SeenCount");
        Assert(Program.RegisterSource(multiSource, "c") && multiSource.SeenCount == 3, "third source should increment SeenCount");
        for (var i = 0; i < 20; i++) Program.RegisterSource(multiSource, $"extra_{i}");
        Assert(multiSource.SeenCount <= 9, "tracked source count should be capped");

        // 3m) S3-01..S3-18 回归自测
        {
            // S3-01: 深层嵌套与 YAML 别名炸弹须安全返回空列表
            var deepYaml = "proxies:\n  - " + string.Concat(Enumerable.Repeat("[", 24)) + "x" + string.Concat(Enumerable.Repeat("]", 24));
            Assert(NodeParser.CountNodes(deepYaml) == 0, "deep YAML nesting should return 0 nodes");
            var bombSb = new StringBuilder();
            bombSb.AppendLine("proxies:");
            bombSb.AppendLine("  - &a { name: n, type: trojan, server: 198.51.100.1, port: 443, password: p }");
            bombSb.AppendLine("x0: &x0 [*a, *a]");
            for (var bi = 1; bi <= 20; bi++)
                bombSb.AppendLine($"x{bi}: &x{bi} [*x{bi - 1}, *x{bi - 1}]");
            Assert(NodeParser.CountNodes(bombSb.ToString()) == 0, "YAML alias bomb should return 0 nodes");

            // S3-02: LoadSeenKeys 对重复 16 字节全零块有界终止
            var zeroKeysPath = Path.Combine(Path.GetTempPath(), $"seen_zero_selftest_{Guid.NewGuid():N}.bin.gz");
            try
            {
                using (var zfs = File.Create(zeroKeysPath))
                using (var zgz = new GZipStream(zfs, CompressionLevel.Fastest))
                {
                    var zeroBlock = new byte[16];
                    for (var zi = 0; zi < 200; zi++) zgz.Write(zeroBlock);
                }
                var loadedZeros = Program.LoadSeenKeys(zeroKeysPath, maxKeys: 10);
                Assert(loadedZeros.Count == 1, $"LoadSeenKeys should dedup zero blocks and terminate (got {loadedZeros.Count})");
            }
            finally { try { File.Delete(zeroKeysPath); } catch { } }

            // S3-03: 分页中途被打断时不得推进 LastPostId 游标
            Assert(NextLastPostId(0, 1000, true) == 0, "aborted first scan must not advance cursor");
            Assert(NextLastPostId(500, 1000, true) == 500, "aborted incremental scan must not advance cursor");
            Assert(NextLastPostId(0, 1000, false) == 1000, "clean first scan should set cursor");
            Assert(NextLastPostId(500, 1000, false) == 1000, "clean incremental scan should advance cursor");
            Assert(NextLastPostId(500, 400, false) == 500, "cursor must never move backwards");

            // S3-06: 凭据含裸 '?' 在 IsPlausibleNodeLine / IsCleanNodeUri / GetDedupKey 一致
            const string qCredUri = "trojan://pa?ss@198.51.100.1:443?security=tls#q";
            Assert(NodeParser.IsPlausibleNodeLine(qCredUri), "IsPlausibleNodeLine should accept raw ? in credential");
            Assert(NodeParser.IsCleanNodeUri(qCredUri), "IsCleanNodeUri should accept raw ? in credential");
            Assert(NodeParser.GetDedupKey(qCredUri)?.Contains("198.51.100.1:443", StringComparison.Ordinal) == true, "GetDedupKey should accept raw ? in credential");

            // S3-08: 订阅 URL 边界与 RawUrl 路径段校验
            Assert(GitHubService.IsAllowedSubscription("https://nodes.udptoos.com/subscriptions/base64.txt"), "udptoos subscription URL should pass");
            Assert(!GitHubService.IsAllowedSubscription("https://nodes.udptoos.com/admin"), "udptoos non-subscription path must be rejected");
            Assert(!GitHubService.IsAllowedSubscription("https://raw.githubusercontent.com/o/r/main"), "3-segment raw URL must be rejected");
            Assert(!GitHubService.IsAllowedSubscription("https://raw.githubusercontent.com/o/r/main/.."), "trailing /.. must be rejected");
            Assert(!GitHubService.IsAllowedSubscription("https://raw.githubusercontent.com/o/r/main/a%5cb"), "encoded backslash must be rejected");
            Assert(GitHubService.RawUrl("o/r", "../secret", "main") == "", "RawUrl must reject .. segment");
            Assert(GitHubService.RawUrl("o/r", "a\\b", "main") == "", "RawUrl must reject backslash");

            // S3-10: 冷却频道达到 MaxCooldownCycles 后转为 dead
            var repCool = new Dictionary<string, TgChannelRecord>(StringComparer.OrdinalIgnoreCase)
            {
                ["repeat_cool"] = new TgChannelRecord { Status = "cooldown", Source = "seed", FailStreak = 0, LastOkEpoch = 100, CooldownCycles = MaxCooldownCycles - 1 }
            };
            SelectRoundTargets(repCool, 100 + (CooldownZeroHours + 1) * 3600L);
            Assert(repCool["repeat_cool"].Status == "dead", "repeated cooldown channel should become dead");

            // S3-11: UTF-8 BOM 订阅正常解析
            var bomB64 = "\uFEFF" + Convert.ToBase64String(Encoding.UTF8.GetBytes("vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443#bom"));
            Assert(NodeParser.CountNodes(bomB64) == 1, "BOM-prefixed base64 should parse");
            var bomJson = "\uFEFF" + """{"outbounds":[{"type":"trojan","server":"198.51.100.1","server_port":443,"password":"pw","tag":"t"}]}""";
            Assert(NodeParser.CountNodes(bomJson) == 1, "BOM-prefixed sing-box JSON should parse");

            // S3-12: ss:// GetDedupKey 校验有效端口
            Assert(NodeParser.GetDedupKey("ss://aes-256-gcm:pw@example.com:notaport#bad") is null, "ss invalid port must return null dedup key");

            // S3-17: vmess tls/alpn/fp/type、sing-box 字段保真与 ssr obfsparam/protoparam 区分
            var vm1 = "vmess://" + Convert.ToBase64String(Encoding.UTF8.GetBytes("""{"v":"2","add":"198.51.100.1","port":"443","id":"11111111-1111-1111-1111-111111111111","net":"tcp","type":"http","tls":"1","alpn":"h2","fp":"chrome"}"""));
            var vm2 = "vmess://" + Convert.ToBase64String(Encoding.UTF8.GetBytes("""{"v":"2","add":"198.51.100.1","port":"443","id":"11111111-1111-1111-1111-111111111111","net":"tcp","type":"http","tls":"tls","alpn":"h2","fp":"chrome"}"""));
            var vm3 = "vmess://" + Convert.ToBase64String(Encoding.UTF8.GetBytes("""{"v":"2","add":"198.51.100.1","port":"443","id":"11111111-1111-1111-1111-111111111111","net":"tcp","type":"none","tls":"tls","alpn":"h2","fp":"chrome"}"""));
            Assert(NodeParser.GetDedupKey(vm1) == NodeParser.GetDedupKey(vm2), "vmess tls 1 and tls should match");
            Assert(NodeParser.GetDedupKey(vm2) != NodeParser.GetDedupKey(vm3), "vmess different header type should differ");

            var sbRich = """{"outbounds":[{"type":"hysteria2","server":"198.51.100.1","server_port":443,"password":"pw","obfs":{"type":"salamander","password":"op"},"server_ports":["20000:30000"],"tls":{"enabled":true,"alpn":["h3"]},"tag":"h"},{"type":"tuic","server":"198.51.100.2","server_port":443,"uuid":"11111111-1111-1111-1111-111111111111","password":"pw","congestion_control":"bbr","udp_relay_mode":"native","tls":{"enabled":true,"alpn":["h3"]},"tag":"u"},{"type":"shadowsocks","server":"198.51.100.3","server_port":8388,"method":"aes-256-gcm","password":"pw","plugin":"obfs-local","plugin_opts":"obfs=tls","tag":"s"}]}""";
            var sbParsed = NodeParser.SplitNodeLines(sbRich);
            Assert(sbParsed.Any(u => u.StartsWith("hy2://", StringComparison.Ordinal) && u.Contains("obfs=salamander", StringComparison.Ordinal) && u.Contains("mport=20000%3A30000", StringComparison.Ordinal) && u.Contains("alpn=h3", StringComparison.Ordinal)), "sing-box hy2 fields lost");
            Assert(sbParsed.Any(u => u.StartsWith("tuic://", StringComparison.Ordinal) && u.Contains("congestion_control=bbr", StringComparison.Ordinal) && u.Contains("udp_relay_mode=native", StringComparison.Ordinal)), "sing-box tuic fields lost");
            Assert(sbParsed.Any(u => u.StartsWith("ss://", StringComparison.Ordinal) && u.Contains("plugin=obfs-local", StringComparison.Ordinal)), "sing-box ss plugin lost");

            var ssr1 = "ssr://" + Convert.ToBase64String(Encoding.UTF8.GetBytes("198.51.100.1:443:origin:aes-256-cfb:plain:cGFzcw/?obfsparam=YQ"));
            var ssr2 = "ssr://" + Convert.ToBase64String(Encoding.UTF8.GetBytes("198.51.100.1:443:origin:aes-256-cfb:plain:cGFzcw/?obfsparam=Yg"));
            Assert(NodeParser.GetDedupKey(ssr1) != NodeParser.GetDedupKey(ssr2), "ssr different obfsparam should differ");

            // S3-18: FeatureLibrary 候选文件过滤误命中
            Assert(!SubscriptionFinder.IsCandidateNodeFile("speedtest_nodes.txt"), "speedtest_nodes.txt must be excluded");
            Assert(!SubscriptionFinder.IsCandidateNodeFile("assets.txt"), "assets.txt must not match ss");
            Assert(!SubscriptionFinder.IsCandidateNodeFile("install.txt"), "install.txt must not match all");
            Assert(!SubscriptionFinder.IsCandidateNodeFile("repair.txt"), "repair.txt must not match air");
            Assert(SubscriptionFinder.IsCandidateNodeFile("sub.txt"), "sub.txt must match");
            Assert(SubscriptionFinder.IsCandidateNodeFile("all.yaml"), "all.yaml must match");
            Assert(SubscriptionFinder.IsCandidateNodeFile("BLACK_SS+All_RUS.txt"), "BLACK_SS+All_RUS.txt must match");
        }

        Console.WriteLine("TelegramCollector self-test PASSED (SSRF / BFS / pre-wrap / base64 / cap / rotation).");
    }
}
