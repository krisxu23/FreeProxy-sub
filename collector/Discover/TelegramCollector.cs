using System.Collections.Concurrent;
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
    internal const int TgSubTimeoutSec = 8;
    internal const int Tg429BackoffThreshold = 3;
    internal const int Tg429StopThreshold = 10;
    internal const int CooldownFailHours = 48;
    internal const int CooldownZeroHours = 72;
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

    private static readonly string[] SubBlockSubstrings =
    [
        "t.me/", "telegram.org", "telesco.pe", "youtu", "google.com", "twitter.com",
        "x.com", "instagram.com", "facebook.com", "tiktok.com", "reddit.com", "discord",
        ".apk", ".zip", ".rar", ".7z", ".mp4", ".mkv", ".avi", ".jpg", ".jpeg", ".png",
        ".gif", ".webp", ".svg", ".pdf", ".exe", ".msi", ".dmg", ".css", ".js"
    ];

    private static readonly Regex TgUriRegex = new(
        @"(?:vmess|vless|trojan|ss|ssr|hy2|hysteria2|hysteria|tuic|anytls)://[^\s""'<>\\`<]+",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex TgPostIdRegex = new(
        @"data-post=""[^/""]+/(\d+)""",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex MsgTextBlockRegex = new(
        @"<div class=""tgme_widget_message_text[^""]*""[^>]*>(.*?)</div>",
        RegexOptions.IgnoreCase | RegexOptions.Singleline | RegexOptions.Compiled);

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

    private static readonly Regex ForwardedHandleRegex = new(
        @"tgme_widget_message_forwarded_from_name""[^>]*href=""https?://t\.me/([A-Za-z][A-Za-z0-9_]{4,31})(?:/|""|\?)",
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

    private static readonly Regex DocBlockRegex = new(
        @"<a class=""tgme_widget_message_document_wrap""[^>]*href=""(https://[^""]+)""[^>]*>.*?tgme_widget_message_document_title""[^>]*>([^<]+)</div>.*?tgme_widget_message_document_extra""[^>]*>([^<]+)</div>",
        RegexOptions.IgnoreCase | RegexOptions.Singleline | RegexOptions.Compiled);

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

        foreach (var ch in BuiltinChannels)
        {
            if (!channels.TryGetValue(ch, out var rec))
            {
                channels[ch] = new TgChannelRecord { Status = "active", Source = "builtin" };
            }
            else if (rec.Status == "candidate")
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
                    var h = item.Handle?.Trim();
                    if (string.IsNullOrEmpty(h) || !IsValidHandle(h)) continue;
                    if (!channels.ContainsKey(h))
                    {
                        channels[h] = new TgChannelRecord { Status = "candidate", Source = "search" };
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
            if (rec.Status == "cooldown" && rec.FailStreak == 0 && rec.LastOkEpoch > 0 && rec.LastOkEpoch < deadCutoff)
                rec.Status = "dead";
        }

        var active = channels
            .Where(kv => kv.Value.Status == "active")
            .OrderByDescending(kv => kv.Value.DensityScore)
            .ThenByDescending(kv => kv.Value.LastOkEpoch)
            .ToList();
        for (var i = MaxActivePool; i < active.Count; i++)
        {
            if (active[i].Value.Source != "builtin")
                active[i].Value.Status = "candidate";
        }

        var candidates = channels
            .Where(kv => kv.Value.Status == "candidate")
            .OrderByDescending(kv => kv.Value.Source == "search" ? 1 : 0)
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
                    ? rec.LastFailEpoch < failCutoff
                    : rec.LastOkEpoch < zeroCutoff;
                if (ready)
                    rec.Status = rec.DensityScore > 0 ? "active" : "candidate";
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
            .ThenByDescending(kv => kv.Value.Source == "search" ? 1 : 0)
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

    internal static int ComputePageBudget(TgChannelRecord rec, bool isTrial)
    {
        if (isTrial) return 1;
        if (rec.LastPostId <= 0) return InitialPagesAfterPromotion;
        if (rec.HitPageCap) return IncrementalHighPages;
        if (rec.ZeroNewStreak >= 3) return IncrementalLowPages;
        return IncrementalBasePages;
    }

    internal static List<string> ExtractMessageNodes(string html)
    {
        var results = new List<string>();
        var matches = MsgTextBlockRegex.Matches(html);
        if (matches.Count == 0)
        {
            var decoded = WebUtility.HtmlDecode(html);
            foreach (Match m in TgUriRegex.Matches(decoded))
            {
                var uri = m.Value.TrimEnd('.', ',', ';', '\'', '"', ')');
                if (uri.Length > 12) results.Add(uri);
            }
            return results;
        }

        foreach (Match bm in matches)
        {
            var inner = bm.Groups[1].Value;
            // 1) 在 <pre>/<code> 内拼回被换行打断的长 URI
            foreach (Match cm in CodeBlockRegex.Matches(inner))
            {
                var codeText = WebUtility.HtmlDecode(HtmlTagRegex.Replace(cm.Groups[1].Value, ""));
                var compact = Regex.Replace(codeText, @"\s+", "");
                foreach (Match um in TgUriRegex.Matches(compact))
                {
                    var uri = um.Value.TrimEnd('.', ',', ';', '\'', '"', ')');
                    if (uri.Length > 12) results.Add(uri);
                }
            }

            // 2) 正常清洗正文并调用 NodeParser.SplitNodeLines (覆盖 URI / 整块 Base64 / Clash YAML / sing-box JSON)
            var normalized = HtmlBreakRegex.Replace(inner, "\n");
            var plain = WebUtility.HtmlDecode(HtmlTagRegex.Replace(normalized, ""));
            if (plain.Length == 0) continue;

            foreach (var line in NodeParser.SplitNodeLines(plain))
            {
                if (line.Length > 12) results.Add(line);
            }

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

        foreach (Match fm in ForwardedHandleRegex.Matches(html))
        {
            var h = fm.Groups[1].Value;
            if (!h.Equals(selfHandle, StringComparison.OrdinalIgnoreCase) && IsValidHandle(h))
                found.Add(h);
        }

        foreach (Match bm in MsgTextBlockRegex.Matches(html))
        {
            var plain = WebUtility.HtmlDecode(HtmlTagRegex.Replace(HtmlBreakRegex.Replace(bm.Groups[1].Value, "\n"), ""));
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

        foreach (Match bm in MsgTextBlockRegex.Matches(html))
        {
            var plain = WebUtility.HtmlDecode(HtmlTagRegex.Replace(HtmlBreakRegex.Replace(bm.Groups[1].Value, "\n"), ""));
            foreach (Match um in HttpsUrlRegex.Matches(plain))
            {
                var u = um.Value.TrimEnd('.', ',', ';', ')', ']', '>', '\'', '"', '`');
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

        var host = uri.Host.ToLowerInvariant();
        if (host.Length < 4 || host is "localhost" || host.EndsWith(".local", StringComparison.Ordinal) || host.EndsWith(".internal", StringComparison.Ordinal))
            return false;
        if (IPAddress.TryParse(host, out _)) return false;

        var lower = value.ToLowerInvariant();
        if (SubBlockSubstrings.Any(b => lower.Contains(b, StringComparison.Ordinal))) return false;
        return SubShapeTokens.Any(tok => lower.Contains(tok, StringComparison.Ordinal));
    }

    internal static bool IsPublicIpAddress(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any) || ip.Equals(IPAddress.None))
            return false;
        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = ip.GetAddressBytes();
            if (b[0] is 0 or 10 or 127) return false;
            if (b[0] == 169 && b[1] == 254) return false;
            if (b[0] == 172 && b[1] is >= 16 and <= 31) return false;
            if (b[0] == 192 && b[1] == 168) return false;
            if (b[0] == 100 && b[1] is >= 64 and <= 127) return false;
            if (b[0] == 192 && b[1] == 0 && b[2] is 0 or 2) return false;
            if (b[0] == 198 && b[1] is 18 or 19) return false;
            if (b[0] == 198 && b[1] == 51 && b[2] == 100) return false;
            if (b[0] == 203 && b[1] == 0 && b[2] == 113) return false;
            if (b[0] >= 224) return false;
            return true;
        }
        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            var b = ip.GetAddressBytes();
            if (ip.IsIPv6LinkLocal || ip.IsIPv6Multicast || ip.IsIPv6SiteLocal) return false;
            if ((b[0] & 0xfe) == 0xfc) return false; // fc00::/7 ULA
            if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0d && b[3] == 0xb8) return false; // doc
            return true;
        }
        return false;
    }

    private static HttpClient CreateSafeHttpClient(int timeoutSec)
    {
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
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
                var socket = new Socket(addrs[0].AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                try
                {
                    await socket.ConnectAsync(addrs[0], context.DnsEndPoint.Port, ct);
                    return new NetworkStream(socket, ownsSocket: true);
                }
                catch
                {
                    socket.Dispose();
                    throw;
                }
            }
        };
        var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(timeoutSec) };
        client.DefaultRequestHeaders.Add("User-Agent", "Mozilla/5.0 (compatible; FreeProxy-sub/2.0)");
        return client;
    }

    internal static async Task<string?> FetchSafeTextAsync(
        HttpClient client, string url, Func<string, bool> validator, int maxBytes, CancellationToken ct)
    {
        var current = url;
        for (var hop = 0; hop <= 2; hop++)
        {
            if (!validator(current)) return null;
            using var req = new HttpRequestMessage(HttpMethod.Get, current);
            using var resp = await client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct);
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

            await using var stream = await resp.Content.ReadAsStreamAsync(ct);
            using var ms = new MemoryStream(Math.Min(maxBytes, 65536));
            var buf = new byte[16384];
            var total = 0;
            while (true)
            {
                var n = await stream.ReadAsync(buf, ct);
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
        var lower = html.ToLowerInvariant();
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

        void RecordFailure(string ch, string reason)
        {
            Interlocked.Increment(ref failCount);
            if (failedSamples.Count < 20)
                failedSamples.Enqueue($"{ch}: {reason}");
        }

        using var http = new HttpClient(new SocketsHttpHandler
        {
            AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate | DecompressionMethods.Brotli,
            ConnectTimeout = TimeSpan.FromSeconds(5),
        })
        { Timeout = TimeSpan.FromSeconds(TgPageTimeoutSec) };
        http.DefaultRequestHeaders.Add("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36");

        using var safeClient = CreateSafeHttpClient(TgSubTimeoutSec);
        using var limit = new SemaphoreSlim(conc, conc);
        using var halfLimitGate = new SemaphoreSlim(Math.Max(2, conc / 2), Math.Max(2, conc / 2));

        await Task.WhenAll(targets.Select(async ch =>
        {
            if (Volatile.Read(ref stopAll) == 1) return;
            var useHalf = Volatile.Read(ref backedOff) == 1;
            var gate = useHalf ? halfLimitGate : limit;
            await gate.WaitAsync(ct);
            // C4: 等待期间可能已触发 429 退避 — 拿到闸后重新评估, 占着全量闸的再补拿半量闸, 真正把并发压半
            SemaphoreSlim? extraGate = null;
            try
            {
                if (!useHalf && Volatile.Read(ref backedOff) == 1)
                {
                    await halfLimitGate.WaitAsync(ct);
                    extraGate = halfLimitGate; // 仅在成功拿到后记录, 等待被取消时 finally 不会误 Release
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
                var subCountThisCh = 0;
                var pagesScanned = 0;
                var hitPageCap = false;
                var spamFlag = false;
                var noPostsSeen = false;

                for (var page = 0; page < maxPages; page++)
                {
                    if (Volatile.Read(ref stopAll) == 1) break;
                    var url = beforeId is null ? $"https://t.me/s/{ch}" : $"https://t.me/s/{ch}?before={beforeId}";
                    string? html = null;
                    var statusCode = 0;
                    for (var attempt = 0; attempt < 2; attempt++)
                    {
                        try
                        {
                            using var resp = await http.GetAsync(url, ct);
                            statusCode = (int)resp.StatusCode;
                            if (statusCode == 200)
                            {
                                html = await resp.Content.ReadAsStringAsync(ct);
                                break;
                            }
                            if (statusCode == 404)
                                break;
                            if (statusCode == 429)
                            {
                                var c429 = Interlocked.Increment(ref count429);
                                if (c429 >= Tg429BackoffThreshold && Interlocked.Exchange(ref backedOff, 1) == 0)
                                {
                                    log($"[tg] 触发 HTTP 429 降速（累计 {c429} 次），退避 15s 并将并发压半至 {Math.Max(2, conc / 2)}");
                                    await Task.Delay(TimeSpan.FromSeconds(15), ct);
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
                    }

                    if (statusCode == 404)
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
                    if (statusCode == 429)
                    {
                        lock (channels)
                        {
                            rec.LastFailEpoch = nowEpoch;
                            rec.LastError = "HTTP 429";
                        }
                        RecordFailure(ch, "HTTP 429");
                        return;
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
                        break;
                    }

                    pagesScanned++;
                    if (page == 0 && LooksLikeSpam(html)) spamFlag = true;

                    var postMatches = TgPostIdRegex.Matches(html);
                    if (postMatches.Count == 0)
                    {
                        if (page == 0 && html.Length > 1000)
                        {
                            noPostsSeen = true;
                            RecordFailure(ch, "no data-post (private or layout change)");
                        }
                        break;
                    }

                    var pageNodes = ExtractMessageNodes(html);
                    collected.AddRange(pageNodes);

                    if (followSubs)
                    {
                        var (kSubs, tSubs) = ExtractSubUrls(html);
                        foreach (var u in kSubs)
                        {
                            if (knownSubs.TryAdd(u, 1)) subCountThisCh++;
                        }
                        foreach (var u in tSubs)
                        {
                            if (thirdPartySubs.Count < TgSubExpandMaxUrls && thirdPartySubs.TryAdd(u, 1))
                                subCountThisCh++;
                        }
                    }

                    // A2: t.me 引用自举扩散
                    if (bfsDiscovered.Count < TgBfsMaxNewPerRound)
                    {
                        foreach (var bh in ExtractBfsHandles(html, ch))
                        {
                            lock (channels)
                            {
                                if (channels.ContainsKey(bh)) continue;
                            }
                            if (bfsDiscovered.Count < TgBfsMaxNewPerRound)
                                bfsDiscovered.TryAdd(bh, 1);
                        }
                    }

                    // B1: 小体积文本/配置附件
                    foreach (var docUrl in ExtractAttachmentUrls(html))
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
                                    Interlocked.Increment(ref docsOk);
                                }
                            }
                        }
                        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
                        catch (Exception) { }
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
                var dupRatio = collected.Count > 0 ? 1.0 - (double)dedupCollected.Count / collected.Count : 0.0;
                Interlocked.Increment(ref okCount);

                lock (channels)
                {
                    rec.FailStreak = 0;
                    rec.LastOkEpoch = nowEpoch;
                    rec.LastError = "";
                    rec.LastRaw = collected.Count;
                    rec.LastSubLinks = subCountThisCh;
                    rec.LastPagesScanned = pagesScanned;
                    rec.HitPageCap = hitPageCap;
                    if (maxSeen > prevMax) rec.LastPostId = maxSeen;
                    if (isTrial)
                    {
                        var promote = !spamFlag && dupRatio < 0.95 && (dedupCollected.Count >= 5 || subCountThisCh >= 1);
                        if (promote)
                        {
                            rec.Status = "active";
                            rec.DensityScore = ComputeDensityScore(0, collected.Count, dedupCollected.Count, subCountThisCh);
                        }
                        else if (spamFlag)
                        {
                            rec.Status = "dead";
                            rec.LastError = "spam";
                        }
                        else
                        {
                            rec.Status = "cooldown";
                            rec.LastError = "low density";
                        }
                    }
                }

                if (dedupCollected.Count > 0)
                {
                    channelNodes[srcLabel] = dedupCollected;
                    freshNodes[srcLabel] = dedupCollected;
                    Interlocked.Add(ref totalFetched, collected.Count);
                    Interlocked.Add(ref freshTotal, dedupCollected.Count);
                }

                string statStatus;
                double statScore;
                lock (channels)
                {
                    statStatus = rec.Status;
                    statScore = rec.DensityScore;
                }
                roundStats[ch] = new TgChannelRoundStat(
                    ch, collected.Count, dedupCollected.Count, 0, subCountThisCh,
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
                extraGate?.Release();
                gate.Release();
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

    internal static void RunSelfTest()
    {
        static void Assert(bool cond, string msg)
        {
            if (!cond) throw new InvalidOperationException($"[TG-SELF-TEST FAIL] {msg}");
        }

        // 1) SSRF / IP 校验
        Assert(IsPublicIpAddress(IPAddress.Parse("1.1.1.1")), "1.1.1.1 should be public");
        Assert(IsPublicIpAddress(IPAddress.Parse("2606:4700:4700::1111")), "CF v6 should be public");
        foreach (var badIp in new[] { "127.0.0.1", "10.0.0.5", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "::1", "fe80::1", "fc00::1", "::ffff:127.0.0.1" })
            Assert(!IsPublicIpAddress(IPAddress.Parse(badIp)), $"{badIp} must be blocked");

        Assert(IsAllowedTgSubUrl("https://example.org/api/v1/client/subscribe?token=abc"), "valid sub URL should pass");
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

        Console.WriteLine("TelegramCollector self-test PASSED (SSRF / BFS / pre-wrap / base64 / cap / rotation).");
    }
}
