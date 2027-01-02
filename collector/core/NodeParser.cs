using System;
using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using YamlDotNet.Core;
using YamlDotNet.Core.Events;
using YamlDotNet.RepresentationModel;

namespace ProxyNodeHub;

/// <summary>16 字节定长规范化去重键（零堆字符串分配）。</summary>
public readonly record struct NodeKey(ulong Hi, ulong Lo) : IComparable<NodeKey>
{
    public int CompareTo(NodeKey other)
    {
        var hiCmp = Hi.CompareTo(other.Hi);
        return hiCmp != 0 ? hiCmp : Lo.CompareTo(other.Lo);
    }

    public static NodeKey FromUtf8Hash(ReadOnlySpan<char> canonical)
    {
        var byteCount = Encoding.UTF8.GetByteCount(canonical);
        Span<byte> buf = byteCount <= 1024 ? stackalloc byte[byteCount] : new byte[byteCount];
        Encoding.UTF8.GetBytes(canonical, buf);
        Span<byte> digest = stackalloc byte[32];
        SHA256.HashData(buf, digest);
        return new NodeKey(
            BinaryPrimitives.ReadUInt64BigEndian(digest[..8]),
            BinaryPrimitives.ReadUInt64BigEndian(digest[8..16]));
    }
}

/// <summary>节点 URI 解析 / 计数 / 去重合并 (支持 URI / Base64 / Clash YAML / sing-box JSON)</summary>
public static class NodeParser
{
    private static readonly string[] Protocols =
    {
        "vmess://", "vless://", "trojan://", "ss://", "ssr://",
        "hy2://", "hysteria2://", "hysteria://", "tuic://", "anytls://",
        "socks5://", "socks5h://"
    };

    private static readonly Regex InlineUriRegex = new(
        @"(?:vmess|vless|trojan|ss|ssr|hy2|hysteria2|hysteria|tuic|anytls|socks5h?|https)://[^\s""'<>\\`]+",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex MarkdownSuffixRegex = new(
        @"\]\((?:[a-z][a-z0-9+.-]*:|//|[a-z0-9][a-z0-9.-]*\.[a-z]{2,})",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private const int MaxContentLength = 24 * 1024 * 1024;
    private const int MaxYamlDepth = 16;
    private const int MaxYamlAnchors = 50;
    private const int MaxYamlAliases = 2_000;
    private const long MaxYamlExpandedNodes = 800_000;
    private const int MaxYamlProxies = 20_000;
    private const int MaxYamlScalarLength = 65_536;
    private const int MaxYamlEvents = 800_000;

    private sealed class YamlFrame
    {
        public bool IsMapping;
        public bool ExpectKey;
        public bool InProxiesSeq;
        public string? PendingKey;
        public string? Anchor;
        public long Weight = 1;
    }

    private static bool IsYamlWithinBounds(string content)
    {
        try
        {
            using var reader = new StringReader(content);
            var parser = new Parser(reader);
            var frames = new Stack<YamlFrame>(MaxYamlDepth);
            var openAnchors = new HashSet<string>(StringComparer.Ordinal);
            var anchorWeights = new Dictionary<string, long>(StringComparer.Ordinal);
            var docCount = 0;
            var eventCount = 0;
            var anchorCount = 0;
            var aliasCount = 0;
            var proxiesCount = 0;
            long expandedNodes = 0;

            static void AddWeight(Stack<YamlFrame> stack, long w)
            {
                if (stack.Count == 0) return;
                var top = stack.Peek();
                top.Weight = Math.Min(top.Weight + w, MaxYamlExpandedNodes + 1);
            }

            while (parser.MoveNext())
            {
                if (++eventCount > MaxYamlEvents) return false;
                var ev = parser.Current;
                if (ev is null) continue;

                switch (ev)
                {
                    case DocumentStart:
                        if (++docCount > 1) return false;
                        break;

                    case MappingStart ms:
                    {
                        if (frames.Count >= MaxYamlDepth) return false;
                        if (frames.Count > 0 && frames.Peek().InProxiesSeq && ++proxiesCount > MaxYamlProxies) return false;
                        string? mapAnchor = null;
                        if (!ms.Anchor.IsEmpty && ms.Anchor.Value is { Length: > 0 } ma)
                        {
                            if (++anchorCount > MaxYamlAnchors || !openAnchors.Add(ma)) return false;
                            mapAnchor = ma;
                        }
                        frames.Push(new YamlFrame { IsMapping = true, ExpectKey = true, Anchor = mapAnchor });
                        break;
                    }

                    case SequenceStart ss:
                    {
                        if (frames.Count >= MaxYamlDepth) return false;
                        var isProxiesSeq = false;
                        if (frames.Count > 0)
                        {
                            var parent = frames.Peek();
                            if (parent.InProxiesSeq && ++proxiesCount > MaxYamlProxies) return false;
                            isProxiesSeq = frames.Count == 1 && parent.IsMapping && !parent.ExpectKey &&
                                           string.Equals(parent.PendingKey, "proxies", StringComparison.OrdinalIgnoreCase);
                        }
                        string? seqAnchor = null;
                        if (!ss.Anchor.IsEmpty && ss.Anchor.Value is { Length: > 0 } sa)
                        {
                            if (++anchorCount > MaxYamlAnchors || !openAnchors.Add(sa)) return false;
                            seqAnchor = sa;
                        }
                        frames.Push(new YamlFrame { IsMapping = false, InProxiesSeq = isProxiesSeq, Anchor = seqAnchor });
                        break;
                    }

                    case Scalar sc:
                    {
                        if (sc.Value.Length > MaxYamlScalarLength) return false;
                        if (!sc.Anchor.IsEmpty && sc.Anchor.Value is { Length: > 0 } sca)
                        {
                            if (++anchorCount > MaxYamlAnchors) return false;
                            anchorWeights[sca] = 1;
                        }
                        if (frames.Count > 0)
                        {
                            var parent = frames.Peek();
                            if (parent.InProxiesSeq && ++proxiesCount > MaxYamlProxies) return false;
                            AddWeight(frames, 1);
                            if (parent.IsMapping)
                            {
                                if (parent.ExpectKey)
                                {
                                    parent.PendingKey = sc.Value;
                                    parent.ExpectKey = false;
                                }
                                else
                                {
                                    parent.PendingKey = null;
                                    parent.ExpectKey = true;
                                }
                            }
                        }
                        break;
                    }

                    case AnchorAlias aa:
                    {
                        if (++aliasCount > MaxYamlAliases) return false;
                        if (aa.Value.IsEmpty || aa.Value.Value is not { Length: > 0 } aliasName) return false;
                        if (openAnchors.Contains(aliasName)) return false;
                        var w = anchorWeights.TryGetValue(aliasName, out var aw) ? aw : 1L;
                        expandedNodes += w;
                        if (expandedNodes > MaxYamlExpandedNodes) return false;
                        if (frames.Count > 0)
                        {
                            var parent = frames.Peek();
                            if (parent.InProxiesSeq && ++proxiesCount > MaxYamlProxies) return false;
                            AddWeight(frames, w);
                            if (parent.IsMapping)
                            {
                                parent.ExpectKey = !parent.ExpectKey;
                                parent.PendingKey = null;
                            }
                        }
                        break;
                    }

                    case MappingEnd:
                    case SequenceEnd:
                    {
                        if (frames.Count == 0) return false;
                        var closed = frames.Pop();
                        if (closed.Anchor is { } ca)
                        {
                            openAnchors.Remove(ca);
                            anchorWeights[ca] = closed.Weight;
                        }
                        if (frames.Count > 0)
                        {
                            var parent = frames.Peek();
                            AddWeight(frames, closed.Weight);
                            if (parent.IsMapping)
                            {
                                parent.ExpectKey = !parent.ExpectKey;
                                parent.PendingKey = null;
                            }
                        }
                        break;
                    }
                }
            }
            return frames.Count == 0;
        }
        catch
        {
            return false;
        }
    }

    public static string TrimNodeUri(string raw, bool wrapped = false)
    {
        if (string.IsNullOrEmpty(raw)) return raw;
        var md = MarkdownSuffixRegex.Match(raw);
        if (md.Success) raw = raw[..md.Index];
        if (raw.Length == 0) return raw;
        var hasQuery = raw.Contains('?');
        var hasFrag = raw.Contains('#');
        if (raw[^1] == ']')
        {
            var hasOpen = raw.Contains('[');
            if (wrapped || (!hasOpen && !hasQuery && !hasFrag))
                raw = raw[..^1];
        }
        else if (raw[^1] == '}')
        {
            if (wrapped || (!raw.Contains('{') && !raw.Contains('?')))
                raw = raw[..^1];
        }
        if (!hasFrag)
        {
            if (hasQuery)
            {
                raw = raw.TrimEnd('.', ',', ';');
                if (raw.Length > 0 && raw[^1] == ')' && (wrapped || !raw.Contains('(')))
                    raw = raw.TrimEnd(')');
            }
            else
            {
                raw = raw.TrimEnd('.', ',', ';', '\'', '"', ')');
            }
        }
        else if (raw.Length > 0 && raw[^1] == ')' && (wrapped || !raw.Contains('(')))
        {
            raw = raw[..^1];
        }
        return raw;
    }

    /// <summary>统计内容中的节点数 (支持 URI / Base64 / Clash YAML / sing-box JSON)</summary>
    public static int CountNodes(string? content)
    {
        if (string.IsNullOrEmpty(content) || content.Length > MaxContentLength) return 0;
        // Match YAML's printable-character boundary used by subs-check's Go parser.
        if (content.Any(c => char.IsControl(c) && c is not ('\t' or '\n' or '\r' or '\u0085'))) return 0;
        return SplitNodeLines(content).Count;
    }

    private static string? YamlScalar(YamlMappingNode node, string key) =>
        node.Children.TryGetValue(new YamlScalarNode(key), out var value) && value is YamlScalarNode scalar ? scalar.Value : null;

    private static YamlMappingNode? YamlMap(YamlMappingNode node, string key) =>
        node.Children.TryGetValue(new YamlScalarNode(key), out var value) && value is YamlMappingNode map ? map : null;

    private static string? YamlSeqFirst(YamlMappingNode node, string key) =>
        node.Children.TryGetValue(new YamlScalarNode(key), out var value) && value is YamlSequenceNode seq
            ? seq.Children.OfType<YamlScalarNode>().FirstOrDefault()?.Value
            : null;

    private static string? YamlSeqJoin(YamlMappingNode node, string key) =>
        node.Children.TryGetValue(new YamlScalarNode(key), out var value) && value is YamlSequenceNode seq
            ? string.Join(",", seq.Children.OfType<YamlScalarNode>().Select(s => s.Value).Where(v => !string.IsNullOrEmpty(v)))
            : null;

    /// <summary>把文本拆成节点 URI 行列表 (自动处理 Base64 / Clash YAML / sing-box JSON / 内嵌 URI)</summary>
    public static List<string> SplitNodeLines(string content)
    {
        var result = new List<string>();
        if (string.IsNullOrWhiteSpace(content) || content.Length > MaxContentLength) return result;
        var text = content.Trim().TrimStart('\uFEFF').Trim();

        // 1) 尝试解码整块 Base64
        if (!Protocols.Any(p => text.Contains(p, StringComparison.OrdinalIgnoreCase))
            && !text.Contains("proxies:", StringComparison.OrdinalIgnoreCase)
            && !text.Contains("\"outbounds\"", StringComparison.OrdinalIgnoreCase)
            && LooksLikeBase64(text))
        {
            var decoded = TryDecodeBase64(text);
            if (decoded != null) text = decoded.TrimStart('\uFEFF');
        }

        // 2) 逐行识别标准 URI (或从 Markdown/混杂文本提取内嵌 URI)
        foreach (var rawLine in text.Split('\n'))
        {
            var line = rawLine.Trim();
            if (line.Length <= 10 || !line.Contains("://", StringComparison.Ordinal)) continue;
            foreach (Match m in InlineUriRegex.Matches(line))
            {
                var wrapped = m.Index > 0 && line[m.Index - 1] is '[' or '{' or '(';
                var clean = TrimNodeUri(m.Value, wrapped);
                if (clean.Length > 12 && IsPlausibleNodeLine(clean)) result.Add(clean);
            }
        }
        // 3) 尝试 Clash YAML proxies -> URI（混合正文不因少量内嵌 URI 短路丢失结构化节点）
        var clashNodes = ExtractClashUris(text);
        if (clashNodes.Count > 0) result.AddRange(clashNodes);

        // 4) 尝试 sing-box JSON outbounds -> URI
        var singboxNodes = ExtractSingboxUris(text);
        if (singboxNodes.Count > 0) result.AddRange(singboxNodes);

        return result.Count > 1 ? result.Distinct(StringComparer.Ordinal).ToList() : result;
    }

    private static string FormatHostPort(string server, int port) =>
        server.Contains(':') && !server.StartsWith('[') ? $"[{server}]:{port}" : $"{server}:{port}";

    private static string BuildQuery(Dictionary<string, string?> kv)
    {
        var pairs = kv
            .Where(x => !string.IsNullOrEmpty(x.Value))
            .Select(x => $"{Uri.EscapeDataString(x.Key)}={Uri.EscapeDataString(x.Value!)}");
        return string.Join("&", pairs);
    }

    private static List<string> ExtractClashUris(string content)
    {
        var list = new List<string>();
        content = content.TrimStart('\uFEFF');
        if (content.Length > MaxContentLength || !content.Contains("proxies", StringComparison.OrdinalIgnoreCase)) return list;
        if (!IsYamlWithinBounds(content)) return list;
        try
        {
            var yaml = new YamlStream();
            using (var reader = new StringReader(content))
                yaml.Load(reader);
            if (yaml.Documents.Count != 1 || yaml.Documents[0].RootNode is not YamlMappingNode root ||
                !root.Children.TryGetValue(new YamlScalarNode("proxies"), out var value) || value is not YamlSequenceNode proxies)
                return list;

            var proxyCount = 0;
            foreach (var proxy in proxies.Children.OfType<YamlMappingNode>())
            {
                if (++proxyCount > MaxYamlProxies) return new List<string>();
                var type = (YamlScalar(proxy, "type") ?? "").Trim().ToLowerInvariant();
                var server = (YamlScalar(proxy, "server") ?? "").Trim();
                var name = (YamlScalar(proxy, "name") ?? "node").Trim();
                if (string.IsNullOrEmpty(type) || string.IsNullOrEmpty(server) ||
                    !int.TryParse(YamlScalar(proxy, "port"), NumberStyles.None, CultureInfo.InvariantCulture, out var port) || port is < 1 or > 65535)
                    continue;

                var hp = FormatHostPort(server, port);
                var frag = Uri.EscapeDataString(name);
                var net = (YamlScalar(proxy, "network") ?? "tcp").Trim().ToLowerInvariant();
                var tls = (YamlScalar(proxy, "tls") ?? "").Equals("true", StringComparison.OrdinalIgnoreCase);
                var sni = YamlScalar(proxy, "servername");
                if (string.IsNullOrEmpty(sni)) sni = YamlScalar(proxy, "sni");
                var skipCert = (YamlScalar(proxy, "skip-cert-verify") ?? "").Equals("true", StringComparison.OrdinalIgnoreCase);
                var fp = YamlScalar(proxy, "client-fingerprint");
                var alpn = YamlSeqJoin(proxy, "alpn");

                string? path = null, host = null, svc = null;
                if (net == "ws" && YamlMap(proxy, "ws-opts") is { } wsOpts)
                {
                    path = YamlScalar(wsOpts, "path");
                    if (YamlMap(wsOpts, "headers") is { } hdrs) host = YamlScalar(hdrs, "Host") ?? YamlScalar(hdrs, "host");
                }
                else if (net == "grpc" && YamlMap(proxy, "grpc-opts") is { } grpcOpts)
                {
                    svc = YamlScalar(grpcOpts, "grpc-service-name");
                }
                else if (net == "h2" && YamlMap(proxy, "h2-opts") is { } h2Opts)
                {
                    path = YamlScalar(h2Opts, "path");
                    host = YamlSeqFirst(h2Opts, "host");
                }
                else if (net == "httpupgrade" && YamlMap(proxy, "httpupgrade-opts") is { } huOpts)
                {
                    path = YamlScalar(huOpts, "path");
                    host = YamlScalar(huOpts, "host");
                    if (YamlMap(huOpts, "headers") is { } huHdrs)
                        host ??= YamlScalar(huHdrs, "Host") ?? YamlScalar(huHdrs, "host");
                }
                else if (net == "http" && YamlMap(proxy, "http-opts") is { } httpOpts)
                {
                    path = YamlSeqFirst(httpOpts, "path");
                    if (YamlMap(httpOpts, "headers") is { } hHdrs)
                        host = YamlSeqFirst(hHdrs, "Host") ?? YamlSeqFirst(hHdrs, "host");
                }
                else if (net is "xhttp" or "splithttp")
                {
                    var xOpts = YamlMap(proxy, "xhttp-opts") ?? YamlMap(proxy, "splithttp-opts");
                    if (xOpts is not null)
                    {
                        path = YamlScalar(xOpts, "path");
                        host = YamlScalar(xOpts, "host");
                        if (YamlMap(xOpts, "headers") is { } xHdrs)
                            host ??= YamlScalar(xHdrs, "Host") ?? YamlScalar(xHdrs, "host");
                    }
                }

                if (type == "ss")
                {
                    var cipher = YamlScalar(proxy, "cipher");
                    var pw = YamlScalar(proxy, "password");
                    if (IsMissingOrFakeCred(cipher) || IsMissingOrFakeCred(pw)) continue;
                    var userinfo = ToUrlSafeBase64($"{cipher}:{pw}");
                    string? plugin = null;
                    var pluginName = YamlScalar(proxy, "plugin");
                    if (!string.IsNullOrEmpty(pluginName))
                    {
                        var sb = new StringBuilder(pluginName);
                        if (YamlMap(proxy, "plugin-opts") is { } pluginOpts)
                        {
                            foreach (var kv in pluginOpts.Children)
                            {
                                if (kv.Key is YamlScalarNode ks && kv.Value is YamlScalarNode vs && !string.IsNullOrEmpty(vs.Value))
                                    sb.Append(';').Append(ks.Value).Append('=').Append(vs.Value);
                            }
                        }
                        plugin = sb.ToString();
                    }
                    var q = BuildQuery(new() { ["plugin"] = plugin });
                    list.Add($"ss://{userinfo}@{hp}" + (q.Length > 0 ? $"?{q}" : "") + $"#{frag}");
                }
                else if (type == "trojan")
                {
                    var pw = YamlScalar(proxy, "password");
                    if (IsMissingOrFakeCred(pw)) continue;
                    var q = BuildQuery(new()
                    {
                        ["sni"] = sni,
                        ["type"] = net,
                        ["path"] = path,
                        ["host"] = host,
                        ["serviceName"] = svc,
                        ["allowInsecure"] = skipCert ? "1" : null,
                        ["fp"] = fp,
                        ["alpn"] = alpn
                    });
                    list.Add($"trojan://{Uri.EscapeDataString(pw)}@{hp}" + (q.Length > 0 ? $"?{q}" : "") + $"#{frag}");
                }
                else if (type == "vless")
                {
                    var uuid = YamlScalar(proxy, "uuid");
                    if (IsMissingOrFakeCred(uuid)) continue;
                    var reality = YamlMap(proxy, "reality-opts");
                    var pbk = reality != null ? YamlScalar(reality, "public-key") : null;
                    var sid = reality != null ? YamlScalar(reality, "short-id") : null;
                    var sec = !string.IsNullOrEmpty(pbk) ? "reality" : (tls ? "tls" : "none");
                    var q = BuildQuery(new()
                    {
                        ["encryption"] = "none",
                        ["security"] = sec,
                        ["type"] = net,
                        ["sni"] = sni,
                        ["flow"] = YamlScalar(proxy, "flow"),
                        ["pbk"] = pbk,
                        ["sid"] = sid,
                        ["fp"] = fp,
                        ["alpn"] = alpn,
                        ["path"] = path,
                        ["host"] = host,
                        ["serviceName"] = svc,
                        ["allowInsecure"] = skipCert ? "1" : null
                    });
                    list.Add($"vless://{Uri.EscapeDataString(uuid)}@{hp}?{q}#{frag}");
                }
                else if (type == "vmess")
                {
                    var uuid = YamlScalar(proxy, "uuid");
                    if (IsMissingOrFakeCred(uuid)) continue;
                    var aid = YamlScalar(proxy, "alterId") ?? "0";
                    var scy = YamlScalar(proxy, "cipher") ?? "auto";
                    var vmessHeaderType = net == "http" ? "http" : (YamlScalar(proxy, "header-type") ?? "none");
                    var obj = new Dictionary<string, string>
                    {
                        ["v"] = "2",
                        ["ps"] = name,
                        ["add"] = server,
                        ["port"] = port.ToString(CultureInfo.InvariantCulture),
                        ["id"] = uuid,
                        ["aid"] = aid,
                        ["scy"] = scy,
                        ["net"] = net,
                        ["type"] = vmessHeaderType,
                        ["host"] = host ?? "",
                        ["path"] = svc ?? path ?? "",
                        ["tls"] = tls ? "tls" : "",
                        ["sni"] = sni ?? ""
                    };
                    if (!string.IsNullOrEmpty(alpn)) obj["alpn"] = alpn;
                    if (!string.IsNullOrEmpty(fp)) obj["fp"] = fp;
                    if (skipCert) obj["allowInsecure"] = "1";
                    var b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(obj)));
                    list.Add($"vmess://{b64}");
                }
                else if (type is "hysteria2" or "hy2")
                {
                    var pw = YamlScalar(proxy, "password");
                    if (IsMissingOrFakeCred(pw)) continue;
                    var q = BuildQuery(new()
                    {
                        ["sni"] = sni,
                        ["insecure"] = skipCert ? "1" : null,
                        ["obfs"] = YamlScalar(proxy, "obfs"),
                        ["obfs-password"] = YamlScalar(proxy, "obfs-password"),
                        ["mport"] = YamlScalar(proxy, "ports"),
                        ["alpn"] = alpn
                    });
                    list.Add($"hy2://{Uri.EscapeDataString(pw)}@{hp}" + (q.Length > 0 ? $"?{q}" : "") + $"#{frag}");
                }
                else if (type == "tuic")
                {
                    var uuid = YamlScalar(proxy, "uuid");
                    var pw = YamlScalar(proxy, "password");
                    if (IsMissingOrFakeCred(uuid) || IsMissingOrFakeCred(pw)) continue;
                    var q = BuildQuery(new()
                    {
                        ["sni"] = sni,
                        ["congestion_control"] = YamlScalar(proxy, "congestion-controller"),
                        ["udp_relay_mode"] = YamlScalar(proxy, "udp-relay-mode"),
                        ["alpn"] = alpn,
                        ["allow_insecure"] = skipCert ? "1" : null
                    });
                    list.Add($"tuic://{Uri.EscapeDataString(uuid)}:{Uri.EscapeDataString(pw)}@{hp}" + (q.Length > 0 ? $"?{q}" : "") + $"#{frag}");
                }
                else if (type == "anytls")
                {
                    var pw = YamlScalar(proxy, "password");
                    if (IsMissingOrFakeCred(pw)) continue;
                    var q = BuildQuery(new()
                    {
                        ["sni"] = sni,
                        ["insecure"] = skipCert ? "1" : null,
                        ["alpn"] = alpn
                    });
                    list.Add($"anytls://{Uri.EscapeDataString(pw)}@{hp}" + (q.Length > 0 ? $"?{q}" : "") + $"#{frag}");
                }
                else if (type == "http" && tls)
                {
                    var user = YamlScalar(proxy, "username");
                    var pw = YamlScalar(proxy, "password");
                    if ((user is not null && IsMissingOrFakeCred(user)) || (pw is not null && IsMissingOrFakeCred(pw))) continue;
                    var hasUser = !string.IsNullOrEmpty(user);
                    var hasPw = !string.IsNullOrEmpty(pw);
                    if (hasUser != hasPw) continue;
                    var auth = hasUser ? $"{Uri.EscapeDataString(user!)}:{Uri.EscapeDataString(pw!)}@" : "";
                    var q = BuildQuery(new()
                    {
                        ["sni"] = sni,
                        ["insecure"] = skipCert ? "1" : null
                    });
                    list.Add($"https://{auth}{hp}" + (q.Length > 0 ? $"?{q}" : "") + $"#{frag}");
                }
                else if (type == "socks5")
                {
                    var user = YamlScalar(proxy, "username");
                    var pw = YamlScalar(proxy, "password");
                    if ((user is not null && IsMissingOrFakeCred(user)) || (pw is not null && IsMissingOrFakeCred(pw))) continue;
                    var hasUser = !string.IsNullOrEmpty(user);
                    var hasPw = !string.IsNullOrEmpty(pw);
                    if (hasUser != hasPw) continue;
                    var auth = hasUser ? $"{Uri.EscapeDataString(user!)}:{Uri.EscapeDataString(pw!)}@" : "";
                    var q = BuildQuery(new()
                    {
                        ["tls"] = tls ? "1" : null,
                        ["sni"] = tls ? sni : null,
                        ["insecure"] = (tls && skipCert) ? "1" : null
                    });
                    list.Add($"socks5://{auth}{hp}" + (q.Length > 0 ? $"?{q}" : "") + $"#{frag}");
                }
            }
        }
        catch { }
        return list;
    }

    private static bool IsMissingOrFakeCred([System.Diagnostics.CodeAnalysis.NotNullWhen(false)] string? value) =>
        string.IsNullOrWhiteSpace(value) || value.Trim().Equals("null", StringComparison.OrdinalIgnoreCase);

    private static string ToUrlSafeBase64(string value) =>
        Convert.ToBase64String(Encoding.UTF8.GetBytes(value)).Replace('+', '-').Replace('/', '_').TrimEnd('=');

    private static string? JsonStr(JsonElement el, string name) =>
        el.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static int? JsonInt(JsonElement el, string name)
    {
        if (!el.TryGetProperty(name, out var v)) return null;
        if (v.ValueKind == JsonValueKind.Number && v.TryGetInt32(out var i)) return i;
        if (v.ValueKind == JsonValueKind.String && int.TryParse(v.GetString(), NumberStyles.None, CultureInfo.InvariantCulture, out var s)) return s;
        return null;
    }

    private static List<string> ExtractSingboxUris(string content)
    {
        var list = new List<string>();
        content = content.TrimStart('\uFEFF');
        if (content.Length > MaxContentLength || !content.Contains("\"outbounds\"", StringComparison.OrdinalIgnoreCase)) return list;
        try
        {
            using var doc = JsonDocument.Parse(content);
            if (!doc.RootElement.TryGetProperty("outbounds", out var outbounds) || outbounds.ValueKind != JsonValueKind.Array)
                return list;

            foreach (var ob in outbounds.EnumerateArray())
            {
                if (ob.ValueKind != JsonValueKind.Object) continue;
                try
                {
                    var type = JsonStr(ob, "type")?.ToLowerInvariant();
                    var server = JsonStr(ob, "server");
                    var port = JsonInt(ob, "server_port") ?? 0;
                    var tag = JsonStr(ob, "tag") ?? "node";
                    if (string.IsNullOrEmpty(type) || string.IsNullOrEmpty(server) || port is < 1 or > 65535)
                        continue;

                    var hp = FormatHostPort(server, port);
                    var frag = Uri.EscapeDataString(tag);

                    JsonElement tlsEl = default;
                    var hasTls = ob.TryGetProperty("tls", out tlsEl) && tlsEl.ValueKind == JsonValueKind.Object &&
                                 tlsEl.TryGetProperty("enabled", out var enEl) && enEl.ValueKind == JsonValueKind.True;
                    var sni = hasTls ? JsonStr(tlsEl, "server_name") : null;
                    var insecure = hasTls && tlsEl.TryGetProperty("insecure", out var insEl) && insEl.ValueKind == JsonValueKind.True;
                    string? pbk = null, sid = null, fp = null, alpn = null;
                    if (hasTls && tlsEl.TryGetProperty("reality", out var realEl) && realEl.ValueKind == JsonValueKind.Object &&
                        realEl.TryGetProperty("enabled", out var rEn) && rEn.ValueKind == JsonValueKind.True)
                    {
                        pbk = JsonStr(realEl, "public_key");
                        sid = JsonStr(realEl, "short_id");
                    }
                    if (hasTls && tlsEl.TryGetProperty("utls", out var utlsEl) && utlsEl.ValueKind == JsonValueKind.Object)
                        fp = JsonStr(utlsEl, "fingerprint");
                    if (hasTls && tlsEl.TryGetProperty("alpn", out var alpnEl) && alpnEl.ValueKind == JsonValueKind.Array)
                    {
                        var joinedAlpn = string.Join(",", alpnEl.EnumerateArray()
                            .Where(e => e.ValueKind == JsonValueKind.String)
                            .Select(e => e.GetString())
                            .Where(s => !string.IsNullOrEmpty(s)));
                        if (joinedAlpn.Length > 0) alpn = joinedAlpn;
                    }

                    var net = "tcp";
                    string? path = null, host = null, svc = null;
                    if (ob.TryGetProperty("transport", out var trEl) && trEl.ValueKind == JsonValueKind.Object)
                    {
                        net = JsonStr(trEl, "type") ?? "tcp";
                        path = JsonStr(trEl, "path");
                        svc = JsonStr(trEl, "service_name");
                        if (trEl.TryGetProperty("headers", out var hEl) && hEl.ValueKind == JsonValueKind.Object)
                            host = JsonStr(hEl, "Host") ?? JsonStr(hEl, "host");
                    }

                    if (type == "shadowsocks")
                    {
                        var method = JsonStr(ob, "method");
                        var pw = JsonStr(ob, "password");
                        if (IsMissingOrFakeCred(method) || IsMissingOrFakeCred(pw)) continue;
                        var userinfo = ToUrlSafeBase64($"{method}:{pw}");
                        string? plugin = null;
                        var pluginName = JsonStr(ob, "plugin");
                        if (!string.IsNullOrEmpty(pluginName))
                        {
                            var pluginOpts = JsonStr(ob, "plugin_opts");
                            plugin = string.IsNullOrEmpty(pluginOpts) ? pluginName : $"{pluginName};{pluginOpts}";
                        }
                        var q = BuildQuery(new() { ["plugin"] = plugin });
                        list.Add($"ss://{userinfo}@{hp}" + (q.Length > 0 ? $"?{q}" : "") + $"#{frag}");
                    }
                    else if (type == "trojan")
                    {
                        var pw = JsonStr(ob, "password");
                        if (IsMissingOrFakeCred(pw)) continue;
                        var q = BuildQuery(new()
                        {
                            ["sni"] = sni, ["type"] = net, ["path"] = path, ["host"] = host,
                            ["serviceName"] = svc, ["allowInsecure"] = insecure ? "1" : null, ["fp"] = fp, ["alpn"] = alpn
                        });
                        list.Add($"trojan://{Uri.EscapeDataString(pw)}@{hp}" + (q.Length > 0 ? $"?{q}" : "") + $"#{frag}");
                    }
                    else if (type == "vless")
                    {
                        var uuid = JsonStr(ob, "uuid");
                        if (IsMissingOrFakeCred(uuid)) continue;
                        var flow = JsonStr(ob, "flow");
                        var sec = !string.IsNullOrEmpty(pbk) ? "reality" : (hasTls ? "tls" : "none");
                        var q = BuildQuery(new()
                        {
                            ["encryption"] = "none", ["security"] = sec, ["type"] = net, ["sni"] = sni,
                            ["flow"] = flow, ["pbk"] = pbk, ["sid"] = sid, ["fp"] = fp, ["alpn"] = alpn,
                            ["path"] = path, ["host"] = host, ["serviceName"] = svc,
                            ["allowInsecure"] = insecure ? "1" : null
                        });
                        list.Add($"vless://{Uri.EscapeDataString(uuid)}@{hp}?{q}#{frag}");
                    }
                    else if (type == "vmess")
                    {
                        var uuid = JsonStr(ob, "uuid");
                        if (IsMissingOrFakeCred(uuid)) continue;
                        var aid = (JsonInt(ob, "alter_id") ?? 0).ToString(CultureInfo.InvariantCulture);
                        var scy = JsonStr(ob, "security") ?? "auto";
                        var obj = new Dictionary<string, string>
                        {
                            ["v"] = "2", ["ps"] = tag, ["add"] = server, ["port"] = port.ToString(CultureInfo.InvariantCulture),
                            ["id"] = uuid, ["aid"] = aid, ["scy"] = scy, ["net"] = net, ["type"] = "none",
                            ["host"] = host ?? "", ["path"] = svc ?? path ?? "",
                            ["tls"] = hasTls ? "tls" : "", ["sni"] = sni ?? ""
                        };
                        if (!string.IsNullOrEmpty(alpn)) obj["alpn"] = alpn;
                        if (!string.IsNullOrEmpty(fp)) obj["fp"] = fp;
                        if (insecure) obj["allowInsecure"] = "1";
                        var b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(obj)));
                        list.Add($"vmess://{b64}");
                    }
                    else if (type == "hysteria2")
                    {
                        var pw = JsonStr(ob, "password");
                        if (IsMissingOrFakeCred(pw)) continue;
                        string? obfsType = null, obfsPw = null, mport = null;
                        if (ob.TryGetProperty("obfs", out var obfsEl) && obfsEl.ValueKind == JsonValueKind.Object)
                        {
                            obfsType = JsonStr(obfsEl, "type");
                            obfsPw = JsonStr(obfsEl, "password");
                        }
                        if (ob.TryGetProperty("server_ports", out var spEl))
                        {
                            if (spEl.ValueKind == JsonValueKind.Array)
                            {
                                var joinedPorts = string.Join(",", spEl.EnumerateArray()
                                    .Where(e => e.ValueKind == JsonValueKind.String)
                                    .Select(e => e.GetString())
                                    .Where(s => !string.IsNullOrEmpty(s)));
                                if (joinedPorts.Length > 0) mport = joinedPorts;
                            }
                            else if (spEl.ValueKind == JsonValueKind.String)
                            {
                                mport = spEl.GetString();
                            }
                        }
                        var q = BuildQuery(new()
                        {
                            ["sni"] = sni, ["insecure"] = insecure ? "1" : null,
                            ["obfs"] = obfsType, ["obfs-password"] = obfsPw,
                            ["mport"] = mport, ["alpn"] = alpn
                        });
                        list.Add($"hy2://{Uri.EscapeDataString(pw)}@{hp}" + (q.Length > 0 ? $"?{q}" : "") + $"#{frag}");
                    }
                    else if (type == "tuic")
                    {
                        var uuid = JsonStr(ob, "uuid");
                        var pw = JsonStr(ob, "password");
                        if (IsMissingOrFakeCred(uuid) || IsMissingOrFakeCred(pw)) continue;
                        var q = BuildQuery(new()
                        {
                            ["sni"] = sni,
                            ["congestion_control"] = JsonStr(ob, "congestion_control"),
                            ["udp_relay_mode"] = JsonStr(ob, "udp_relay_mode"),
                            ["alpn"] = alpn,
                            ["allow_insecure"] = insecure ? "1" : null
                        });
                        list.Add($"tuic://{Uri.EscapeDataString(uuid)}:{Uri.EscapeDataString(pw)}@{hp}" + (q.Length > 0 ? $"?{q}" : "") + $"#{frag}");
                    }
                    else if (type == "anytls")
                    {
                        var pw = JsonStr(ob, "password");
                        if (IsMissingOrFakeCred(pw)) continue;
                        var q = BuildQuery(new() { ["sni"] = sni, ["insecure"] = insecure ? "1" : null, ["alpn"] = alpn });
                        list.Add($"anytls://{Uri.EscapeDataString(pw)}@{hp}" + (q.Length > 0 ? $"?{q}" : "") + $"#{frag}");
                    }
                    else if (type == "http" && hasTls)
                    {
                        var user = JsonStr(ob, "username");
                        var pw = JsonStr(ob, "password");
                        if ((user is not null && IsMissingOrFakeCred(user)) || (pw is not null && IsMissingOrFakeCred(pw))) continue;
                        var hasUser = !string.IsNullOrEmpty(user);
                        var hasPw = !string.IsNullOrEmpty(pw);
                        if (hasUser != hasPw) continue;
                        var auth = hasUser ? $"{Uri.EscapeDataString(user!)}:{Uri.EscapeDataString(pw!)}@" : "";
                        var q = BuildQuery(new() { ["sni"] = sni, ["insecure"] = insecure ? "1" : null });
                        list.Add($"https://{auth}{hp}" + (q.Length > 0 ? $"?{q}" : "") + $"#{frag}");
                    }
                    else if (type == "socks")
                    {
                        var ver = JsonStr(ob, "version") ?? JsonInt(ob, "version")?.ToString();
                        if (!string.IsNullOrEmpty(ver) && ver != "5") continue;
                        var user = JsonStr(ob, "username");
                        var pw = JsonStr(ob, "password");
                        if ((user is not null && IsMissingOrFakeCred(user)) || (pw is not null && IsMissingOrFakeCred(pw))) continue;
                        var hasUser = !string.IsNullOrEmpty(user);
                        var hasPw = !string.IsNullOrEmpty(pw);
                        if (hasUser != hasPw) continue;
                        var auth = hasUser ? $"{Uri.EscapeDataString(user!)}:{Uri.EscapeDataString(pw!)}@" : "";
                        var q = BuildQuery(new()
                        {
                            ["tls"] = hasTls ? "1" : null,
                            ["sni"] = hasTls ? sni : null,
                            ["insecure"] = (hasTls && insecure) ? "1" : null
                        });
                        list.Add($"socks5://{auth}{hp}" + (q.Length > 0 ? $"?{q}" : "") + $"#{frag}");
                    }
                }
                catch { }
            }
        }
        catch { }
        return list;
    }

    private static string ShortHash(string s)
    {
        var maxBytes = Encoding.UTF8.GetMaxByteCount(s.Length);
        byte[]? rented = null;
        Span<byte> buf = maxBytes <= 1024 ? stackalloc byte[1024] : (rented = ArrayPool<byte>.Shared.Rent(maxBytes));
        try
        {
            var written = Encoding.UTF8.GetBytes(s, buf);
            Span<byte> digest = stackalloc byte[32];
            SHA256.HashData(buf[..written], digest);
            return Convert.ToHexString(digest[..6]);
        }
        finally
        {
            if (rented is not null) ArrayPool<byte>.Shared.Return(rented);
        }
    }

    private static readonly HashSet<string> DisplayOnlyQueryKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "remarks", "remark", "name", "group", "ps", "tag", "title"
    };

    private static string SafeUnescape(string value)
    {
        if (string.IsNullOrEmpty(value) || !value.Contains('%')) return value;
        try { return Uri.UnescapeDataString(value); }
        catch (UriFormatException) { return value; }
    }

    private static string? GetQueryValue(string query, string key)
    {
        foreach (var raw in query.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var eq = raw.IndexOf('=');
            var k = eq >= 0 ? raw[..eq] : raw;
            if (!k.Equals(key, StringComparison.OrdinalIgnoreCase)) continue;
            return eq >= 0 ? SafeUnescape(raw[(eq + 1)..]).Trim() : "";
        }
        return null;
    }

    private static string NormalizeQuery(string query)
    {
        if (string.IsNullOrEmpty(query)) return "";
        var pairs = new List<string>();
        foreach (var raw in query.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var eq = raw.IndexOf('=');
            var key = (eq >= 0 ? raw[..eq] : raw).Trim().ToLowerInvariant();
            if (key.Length == 0 || DisplayOnlyQueryKeys.Contains(key)) continue;
            var val = eq >= 0 ? SafeUnescape(raw[(eq + 1)..]).Trim() : "";
            if (key is "allowinsecure" or "insecure" or "allow_insecure")
            {
                key = "insecure";
                var lowerVal = val.ToLowerInvariant();
                val = lowerVal is "1" or "true" or "yes" or "on" ? "1" : "0";
            }
            else if (key is "sni" or "host" or "type" or "security" or "fp" or "alpn" or "obfs" or "congestion_control" or "udp_relay_mode" or "encryption" or "flow")
            {
                val = val.ToLowerInvariant();
            }
            pairs.Add($"{key}={Uri.EscapeDataString(val)}");
        }
        pairs.Sort(StringComparer.Ordinal);
        return string.Join("&", pairs);
    }

    public static string GetProtocol(string uri)
    {
        if (string.IsNullOrWhiteSpace(uri)) return "other";
        var trimmed = uri.Trim();
        var schemeIdx = trimmed.IndexOf("://", StringComparison.Ordinal);
        if (schemeIdx <= 0) return "other";
        var proto = trimmed[..schemeIdx].ToLowerInvariant();
        return proto == "hysteria2" ? "hy2" : proto;
    }

    public static string HashFragmentless(string uri)
    {
        var noFrag = uri.Split('#', 2)[0].Trim();
        return ShortHash(noFrag);
    }

    /// <summary>生成 16 字节定长去重键（与 GetDedupKey 规范化语义 100% 一致，零 hex 字符串分配）。</summary>
    public static NodeKey GetNodeKey(string uri)
    {
        var key = GetDedupKey(uri);
        if (key is not null) return NodeKey.FromUtf8Hash(key);
        var withoutFrag = uri.Split('#', 2)[0].Trim();
        return NodeKey.FromUtf8Hash(withoutFrag);
    }

    private static readonly string[] NonProxyHostPrefixes =
    {
        "github.", "gitlab.", "bitbucket.", "codeberg.", "git.", "raw.githubusercontent.", "api."
    };
    private static readonly string[] NonProxyHostSuffixes =
    {
        ".local", ".internal", ".localhost", ".arpa", ".lan"
    };

    private static bool IsDottedQuadIpv4(ReadOnlySpan<char> host)
    {
        var parts = 0;
        var digits = 0;
        foreach (var ch in host)
        {
            if (ch == '.')
            {
                if (digits == 0) return false;
                parts++;
                digits = 0;
            }
            else if (ch is >= '0' and <= '9')
            {
                digits++;
                if (digits > 3) return false;
            }
            else
            {
                return false;
            }
        }
        return digits > 0 && parts == 3;
    }

    // 统一公网 IP 校验: 拒绝回环/私网/链路本地/CGNAT/组播/保留地址
    public static bool IsPublicIpAddress(System.Net.IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        if (System.Net.IPAddress.IsLoopback(ip) || ip.Equals(System.Net.IPAddress.Any) || ip.Equals(System.Net.IPAddress.IPv6Any) || ip.Equals(System.Net.IPAddress.None))
            return false;
        if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
        {
            var b = ip.GetAddressBytes();
            if (b[0] is 0 or 10 or 127) return false;
            if (b[0] == 169 && b[1] == 254) return false;
            if (b[0] == 172 && b[1] is >= 16 and <= 31) return false;
            if (b[0] == 192 && b[1] == 168) return false;
            if (b[0] == 100 && b[1] is >= 64 and <= 127) return false;
            if (b[0] == 192 && b[1] == 0 && b[2] is 0 or 2) return false;
            if (b[0] == 192 && b[1] == 88 && b[2] == 99) return false; // 192.88.99.0/24 6to4 relay anycast
            if (b[0] == 198 && b[1] is 18 or 19) return false;
            if (b[0] == 198 && b[1] == 51 && b[2] == 100) return false;
            if (b[0] == 203 && b[1] == 0 && b[2] == 113) return false;
            if (b[0] >= 224) return false;
            return true;
        }
        if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
        {
            var b = ip.GetAddressBytes();
            if (ip.IsIPv6LinkLocal || ip.IsIPv6Multicast || ip.IsIPv6SiteLocal) return false;
            if ((b[0] & 0xfe) == 0xfc) return false; // fc00::/7 ULA
            if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0d && b[3] == 0xb8) return false; // 2001:db8::/32 doc
            if (b[0] == 0 && b[1] == 0 && b[2] == 0 && b[3] == 0 && b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] == 0 && b[8] == 0 && b[9] == 0 && b[10] == 0 && b[11] == 0)
                return false; // ::/96 IPv4-compatible
            if (b[0] == 0 && b[1] == 0 && b[2] == 0 && b[3] == 0 && b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] == 0 && b[8] == 0xff && b[9] == 0xff && b[10] == 0 && b[11] == 0)
                return false; // ::ffff:0:0:0/96 IPv4-translated
            if (b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xff && b[3] == 0x9b) return false; // 64:ff9b::/96 + 64:ff9b:1::/48 NAT64
            if (b[0] == 0x20 && b[1] == 0x02) return false; // 2002::/16 6to4
            if (b[0] == 0x01 && b[1] == 0x00 && b[2] == 0 && b[3] == 0 && b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] == 0)
                return false; // 100::/64 discard
            if (b[0] == 0x01 && b[1] == 0x00 && b[2] == 0 && b[3] == 0 && b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] == 1)
                return false; // 100:0:0:1::/64 Dummy IPv6 Prefix
            if (b[0] == 0x20 && b[1] == 0x01 && (b[2] & 0xfe) == 0x00)
                return false; // 2001::/23 IETF Protocol Assignments (覆盖 Teredo/ORCHID/benchmarking/AMT/PCP/AS112 等)
            if (b[0] == 0x3f && b[1] == 0xff && (b[2] & 0xf0) == 0x00) return false; // 3fff::/20 doc
            if (b[0] == 0x5f && b[1] == 0x00) return false; // 5f00::/16 SRv6
            return true;
        }
        return false;
    }

    // R5: 无凭据 https 仅允许规范公网 IP 字面量主机 (避免普通 https 网页链接与内网地址被当作代理节点)
    private static bool IsIpLiteralHost(ReadOnlySpan<char> hp)
    {
        var slash = hp.IndexOf('/');
        if (slash >= 0) hp = hp[..slash];
        var colon = hp.LastIndexOf(':');
        if (colon <= 0) return false;
        var host = hp[..colon];
        if (host.Length >= 2 && host[0] == '[' && host[^1] == ']')
        {
            if (!System.Net.IPAddress.TryParse(host[1..^1], out var v6)) return false;
            if (v6.AddressFamily != System.Net.Sockets.AddressFamily.InterNetworkV6) return false;
            return IsPublicIpAddress(v6);
        }
        if (!IsDottedQuadIpv4(host)) return false;
        if (!System.Net.IPAddress.TryParse(host, out var v4)) return false;
        if (v4.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) return false;
        return IsPublicIpAddress(v4);
    }

    // 带凭据 https 主机合理性判定: IP 必须公网; 域名须含 '.' 且排除非代理前缀/内网后缀
    private static bool IsPlausibleHttpsHost(ReadOnlySpan<char> hp)
    {
        var slash = hp.IndexOf('/');
        if (slash >= 0) hp = hp[..slash];
        if (hp.IsEmpty) return false;
        if (hp[0] == '[') return IsIpLiteralHost(hp);
        var colon = hp.LastIndexOf(':');
        if (colon <= 0 || colon + 1 >= hp.Length) return false;
        var hostSpan = hp[..colon];
        if (hostSpan.IndexOfAny(" \t@/") >= 0) return false;
        if (IsDottedQuadIpv4(hostSpan)) return IsIpLiteralHost(hp);
        var host = hostSpan.ToString().ToLowerInvariant().TrimEnd('.');
        if (host.Length == 0 || !host.Contains('.')) return false;
        if (System.Net.IPAddress.TryParse(host, out _)) return false;
        foreach (var prefix in NonProxyHostPrefixes)
            if (host.StartsWith(prefix, StringComparison.Ordinal)) return false;
        foreach (var suffix in NonProxyHostSuffixes)
            if (host.EndsWith(suffix, StringComparison.Ordinal)) return false;
        return true;
    }

    private static bool HasValidHostPort(ReadOnlySpan<char> hp)
    {
        var slash = hp.IndexOf('/');
        if (slash >= 0) hp = hp[..slash];
        if (hp.IsEmpty) return false;
        if (hp[0] == '[')
        {
            var close = hp.IndexOf(']');
            if (close <= 1 || close + 2 >= hp.Length || hp[close + 1] != ':') return false;
            return int.TryParse(hp[(close + 2)..], NumberStyles.None, CultureInfo.InvariantCulture, out var v6p) && v6p is >= 1 and <= 65535;
        }
        var colon = hp.LastIndexOf(':');
        if (colon <= 0 || colon + 1 >= hp.Length) return false;
        var host = hp[..colon];
        if (host.IndexOfAny(" \t@/") >= 0) return false;
        return int.TryParse(hp[(colon + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out var port) && port is >= 1 and <= 65535;
    }

    /// <summary>拆分 authority 与 query，兼容凭据中出现裸 '?' 的非标准 URI。</summary>
    private static (string AuthPart, string Query, int AtIndex) SplitAuthorityAndQuery(string rest)
    {
        var qIdx = rest.IndexOf('?');
        var authPart = qIdx >= 0 ? rest[..qIdx] : rest;
        var query = qIdx >= 0 ? rest[(qIdx + 1)..] : "";
        var atIdx = authPart.LastIndexOf('@');
        var hpCheck = atIdx >= 0 ? authPart[(atIdx + 1)..] : authPart;
        var slashIdx = hpCheck.IndexOf('/');
        if (slashIdx >= 0) hpCheck = hpCheck[..slashIdx];
        if (!HasValidHostPort(hpCheck) && qIdx >= 0)
        {
            for (var search = qIdx; ;)
            {
                var candidateAt = rest.IndexOf('@', search);
                if (candidateAt < 0) break;
                if (rest.AsSpan(qIdx, candidateAt - qIdx).Contains('='))
                    break;
                var after = rest[(candidateAt + 1)..];
                var nextQ = after.IndexOf('?');
                var candHp = nextQ >= 0 ? after[..nextQ] : after;
                var slash = candHp.IndexOf('/');
                if (slash >= 0) candHp = candHp[..slash];
                if (HasValidHostPort(candHp))
                {
                    atIdx = candidateAt;
                    authPart = nextQ >= 0 ? rest[..(candidateAt + 1 + nextQ)] : rest;
                    query = nextQ >= 0 ? after[(nextQ + 1)..] : "";
                    break;
                }
                search = candidateAt + 1;
            }
        }
        return (authPart, query, atIdx);
    }

    public static bool IsPlausibleNodeLine(string line)
    {
        if (line.Length <= 10 || line.Any(char.IsWhiteSpace)) return false;
        var schemeIdx = line.IndexOf("://", StringComparison.Ordinal);
        if (schemeIdx <= 0) return false;
        var proto = line[..schemeIdx].ToLowerInvariant();
        var rest = line[(schemeIdx + 3)..];
        var withoutFrag = rest.Split('#', 2)[0];
        if (proto == "vmess")
        {
            var json = TryDecodeBase64(withoutFrag);
            if (json is null || !json.TrimStart().StartsWith('{')) return false;
            try
            {
                using var doc = JsonDocument.Parse(json);
                var root = doc.RootElement;
                if (root.ValueKind != JsonValueKind.Object) return false;
                if (!root.TryGetProperty("add", out var addEl) || addEl.ValueKind != JsonValueKind.String || string.IsNullOrWhiteSpace(addEl.GetString()))
                    return false;
                if (!root.TryGetProperty("port", out var portEl)) return false;
                return portEl.ValueKind switch
                {
                    JsonValueKind.Number => portEl.TryGetInt32(out var pn) && pn is >= 1 and <= 65535,
                    JsonValueKind.String => int.TryParse(portEl.GetString(), NumberStyles.None, CultureInfo.InvariantCulture, out var ps) && ps is >= 1 and <= 65535,
                    _ => false
                };
            }
            catch { return false; }
        }
        if (proto == "ssr")
        {
            var decoded = TryDecodeBase64(withoutFrag);
            return decoded is not null && decoded.Contains(':');
        }
        if (proto == "ss")
        {
            var (authPart, _, atIdx) = SplitAuthorityAndQuery(withoutFrag);
            if (atIdx > 0) return HasValidHostPort(authPart.AsSpan(atIdx + 1));
            var raw = SafeUnescape(authPart);
            var dec = TryDecodeBase64(raw);
            if ((dec is null || !dec.Contains('@')) && raw.Contains('/'))
            {
                var slash = raw.IndexOf('/');
                if (slash > 0) dec = TryDecodeBase64(raw[..slash]);
            }
            if (dec is null) return false;
            var dAt = dec.LastIndexOf('@');
            return dAt > 0 && HasValidHostPort(dec.AsSpan(dAt + 1));
        }
        if (proto == "hysteria")
        {
            var (authPart, _, atIdx) = SplitAuthorityAndQuery(withoutFrag);
            var hp = atIdx >= 0 ? authPart[(atIdx + 1)..] : authPart;
            return HasValidHostPort(hp);
        }
        if (proto is "vless" or "trojan" or "hy2" or "hysteria2" or "tuic" or "anytls")
        {
            var (authPart, _, atIdx) = SplitAuthorityAndQuery(withoutFrag);
            return atIdx > 0 && HasValidHostPort(authPart.AsSpan(atIdx + 1));
        }
        if (proto is "socks5" or "socks5h" or "https")
        {
            var (authPart, _, atIdx) = SplitAuthorityAndQuery(withoutFrag);
            var hp = atIdx >= 0 ? authPart[(atIdx + 1)..] : authPart;
            // R5: 无凭据的 https 仅接受 IP:PORT 字面量, 过滤普通网页链接
            if (proto == "https" && !(atIdx >= 0 ? IsPlausibleHttpsHost(hp) : IsIpLiteralHost(hp))) return false;
            if (hp.EndsWith('/')) hp = hp[..^1];
            if (hp.Contains('/')) return false;
            return HasValidHostPort(hp);
        }
        return false;
    }

    /// <summary>零网络开销 RFC 3986 结构合法性体检（用于 high-signal 分流，不影响 all-nodes 归档）。</summary>
    public static bool IsCleanNodeUri(string uri)
    {
        if (string.IsNullOrWhiteSpace(uri) || uri.Length < 12) return false;
        var withoutFrag = uri.Split('#', 2)[0].Trim();
        var schemeIdx = withoutFrag.IndexOf("://", StringComparison.Ordinal);
        if (schemeIdx <= 0) return false;
        var proto = withoutFrag[..schemeIdx].ToLowerInvariant();
        if (proto is "ssr" or "hysteria") return false;
        var rest = withoutFrag[(schemeIdx + 3)..];

        if (proto == "vmess")
        {
            var json = TryDecodeBase64(rest);
            if (json is null || !json.TrimStart().StartsWith('{')) return false;
            try
            {
                using var doc = JsonDocument.Parse(json);
                var root = doc.RootElement;
                if (root.ValueKind != JsonValueKind.Object) return false;
                if (!root.TryGetProperty("add", out var addEl) || addEl.ValueKind != JsonValueKind.String || string.IsNullOrWhiteSpace(addEl.GetString()))
                    return false;
                // C5: vmess 必须带合法 UUID 的 id (非空且为 8-4-4-4-12 十六进制格式), 否则是无效节点
                if (!root.TryGetProperty("id", out var idEl) || idEl.ValueKind != JsonValueKind.String) return false;
                var vmessId = (idEl.GetString() ?? "").Trim();
                if (vmessId.Length != 36) return false;
                for (var i = 0; i < vmessId.Length; i++)
                {
                    var ch = vmessId[i];
                    if (i is 8 or 13 or 18 or 23)
                    {
                        if (ch != '-') return false;
                    }
                    else if (!Uri.IsHexDigit(ch)) return false;
                }
                if (!root.TryGetProperty("port", out var portEl)) return false;
                var portOk = portEl.ValueKind switch
                {
                    JsonValueKind.Number => portEl.TryGetInt32(out var pn) && pn is >= 1 and <= 65535,
                    JsonValueKind.String => int.TryParse(portEl.GetString(), NumberStyles.None, CultureInfo.InvariantCulture, out var ps) && ps is >= 1 and <= 65535,
                    _ => false
                };
                return portOk;
            }
            catch { return false; }
        }

        if (proto == "ss")
        {
            var (authPart, _, atIdx) = SplitAuthorityAndQuery(rest);
            if (atIdx > 0)
            {
                var credRaw = SafeUnescape(authPart[..atIdx]);
                var cred = credRaw.Contains(':') ? credRaw : TryDecodeBase64(credRaw);
                if (string.IsNullOrEmpty(cred)) return false;
                var colon = cred.IndexOf(':');
                if (colon <= 0 || colon + 1 >= cred.Length) return false;
                return HasValidHostPort(authPart.AsSpan(atIdx + 1));
            }
            var rawAuth = SafeUnescape(authPart);
            var dec = TryDecodeBase64(rawAuth);
            if ((dec is null || !dec.Contains('@')) && rawAuth.Contains('/'))
            {
                var slash = rawAuth.IndexOf('/');
                if (slash > 0) dec = TryDecodeBase64(rawAuth[..slash]);
            }
            if (dec is null) return false;
            var dAt = dec.LastIndexOf('@');
            if (dAt <= 0) return false;
            var dCred = dec[..dAt];
            var dColon = dCred.IndexOf(':');
            return dColon > 0 && dColon + 1 < dCred.Length && HasValidHostPort(dec.AsSpan(dAt + 1));
        }

        if (proto is "vless" or "trojan" or "hy2" or "hysteria2" or "tuic" or "anytls")
        {
            var (authPart, query, atIdx) = SplitAuthorityAndQuery(rest);
            if (atIdx <= 0) return false;
            if (!HasValidHostPort(authPart.AsSpan(atIdx + 1))) return false;
            if (proto == "vless" && string.Equals(GetQueryValue(query, "security"), "reality", StringComparison.OrdinalIgnoreCase))
            {
                var pbk = GetQueryValue(query, "pbk");
                if (string.IsNullOrWhiteSpace(pbk)) return false;
            }
            return true;
        }
        if (proto is "socks5" or "socks5h" or "https")
        {
            var (authPart, _, atIdx) = SplitAuthorityAndQuery(rest);
            if (atIdx >= 0)
            {
                var cred = SafeUnescape(authPart[..atIdx]);
                var colon = cred.IndexOf(':');
                if (colon <= 0) return false;
                if (IsMissingOrFakeCred(cred[..colon]) || IsMissingOrFakeCred(cred[(colon + 1)..])) return false;
            }
            var hp = atIdx >= 0 ? authPart[(atIdx + 1)..] : authPart;
            // R5: 无凭据的 https 仅接受 IP:PORT 字面量, 过滤普通网页链接
            if (proto == "https" && !(atIdx >= 0 ? IsPlausibleHttpsHost(hp) : IsIpLiteralHost(hp))) return false;
            if (hp.EndsWith('/')) hp = hp[..^1];
            if (hp.Contains('/')) return false;
            return HasValidHostPort(hp);
        }
        return false;
    }

    /// <summary>提取严格规范化去重键 (剥离备注、排序并解码 query、补全 vmess/ss 关键传输字段)。</summary>
    public static string? GetDedupKey(string uri)
    {
        try
        {
            uri = uri.Trim();
            var withoutFrag = uri.Split('#', 2)[0].Trim();
            var schemeIdx = withoutFrag.IndexOf("://", StringComparison.Ordinal);
            if (schemeIdx <= 0) return null;
            var proto = withoutFrag[..schemeIdx].ToLowerInvariant();
            if (proto == "hysteria2") proto = "hy2";
            if (proto == "socks5h") proto = "socks5";

            if (proto == "vmess")
            {
                var json = TryDecodeBase64(withoutFrag[8..]);
                if (json == null) return null;
                using var doc = JsonDocument.Parse(json);
                var root = doc.RootElement;
                static string PropStr(JsonElement el, string name, string fallback = "")
                {
                    if (!el.TryGetProperty(name, out var v)) return fallback;
                    return v.ValueKind switch
                    {
                        JsonValueKind.String => (v.GetString() ?? fallback).Trim(),
                        JsonValueKind.Number => v.GetRawText().Trim(),
                        JsonValueKind.True => "true",
                        JsonValueKind.False => "false",
                        _ => fallback
                    };
                }
                var add = PropStr(root, "add").ToLowerInvariant();
                var port = PropStr(root, "port");
                if (string.IsNullOrEmpty(add) || string.IsNullOrEmpty(port)) return null;
                var id = PropStr(root, "id").ToLowerInvariant();
                var net = PropStr(root, "net", "tcp").ToLowerInvariant();
                var headerType = PropStr(root, "type", "none").ToLowerInvariant();
                var tlsRaw = PropStr(root, "tls").ToLowerInvariant();
                var tls = tlsRaw is "tls" or "1" or "true" ? "tls" : "";
                var sni = PropStr(root, "sni").ToLowerInvariant();
                var host = PropStr(root, "host").ToLowerInvariant();
                var path = SafeUnescape(PropStr(root, "path"));
                var scy = PropStr(root, "scy", "auto").ToLowerInvariant();
                var aid = PropStr(root, "aid", "0");
                var alpn = PropStr(root, "alpn").ToLowerInvariant();
                var fp = PropStr(root, "fp").ToLowerInvariant();
                return $"{proto}|{add}:{port}|{ShortHash($"{id}|{net}|{headerType}|{tls}|{sni}|{host}|{path}|{scy}|{aid}|{alpn}|{fp}")}";
            }

            if (proto is "vless" or "trojan" or "hy2" or "hysteria" or "tuic" or "anytls" or "socks5" or "https")
            {
                var rest = withoutFrag[(schemeIdx + 3)..];
                var (authPart, rawQuery, atIdx) = SplitAuthorityAndQuery(rest);
                var hostPort = atIdx >= 0 ? authPart[(atIdx + 1)..] : authPart;
                var slashIdx = hostPort.IndexOf('/');
                if (slashIdx >= 0) hostPort = hostPort[..slashIdx];
                var cred = atIdx >= 0 ? SafeUnescape(authPart[..atIdx]) : "";
                var query = rawQuery.Length > 0 ? NormalizeQuery(rawQuery) : "";
                if (!HasValidHostPort(hostPort)) return null;
                return $"{proto}|{hostPort.ToLowerInvariant()}|{ShortHash($"{cred}|{query}")}";
            }

            if (proto == "ss")
            {
                var rest = withoutFrag[5..];
                var (mainPart, rawQuery, atIdx) = SplitAuthorityAndQuery(rest);
                var pluginQuery = rawQuery.Length > 0 ? NormalizeQuery(rawQuery) : "";
                if (atIdx > 0)
                {
                    var credRaw = SafeUnescape(mainPart[..atIdx]);
                    var decodedCred = credRaw.Contains(':') ? credRaw : (TryDecodeBase64(credRaw) ?? credRaw);
                    var colonIdx = decodedCred.IndexOf(':');
                    if (colonIdx > 0)
                        decodedCred = $"{decodedCred[..colonIdx].ToLowerInvariant()}:{decodedCred[(colonIdx + 1)..]}";
                    var hostPort = mainPart[(atIdx + 1)..].Split('/')[0];
                    if (HasValidHostPort(hostPort))
                        return $"{proto}|{hostPort.ToLowerInvariant()}|{ShortHash($"{decodedCred}|{pluginQuery}")}";
                }
                else
                {
                    // Legacy ss://base64(method:password@host:port)
                    var rawMain = SafeUnescape(mainPart);
                    var decoded = TryDecodeBase64(rawMain);
                    if ((decoded is null || !decoded.Contains('@')) && rawMain.Contains('/'))
                    {
                        var slash = rawMain.IndexOf('/');
                        if (slash > 0) decoded = TryDecodeBase64(rawMain[..slash]);
                    }
                    if (decoded != null && decoded.Contains('@'))
                    {
                        var dAt = decoded.LastIndexOf('@');
                        var credRaw = decoded[..dAt];
                        var colonIdx = credRaw.IndexOf(':');
                        if (colonIdx > 0)
                            credRaw = $"{credRaw[..colonIdx].ToLowerInvariant()}:{credRaw[(colonIdx + 1)..]}";
                        var hostPort = decoded[(dAt + 1)..].Trim();
                        if (HasValidHostPort(hostPort))
                            return $"{proto}|{hostPort.ToLowerInvariant()}|{ShortHash($"{credRaw}|{pluginQuery}")}";
                    }
                }
                return null;
            }

            if (proto == "ssr")
            {
                var decoded = TryDecodeBase64(withoutFrag[6..]);
                if (decoded != null)
                {
                    var splitIdx = decoded.IndexOf("/?", StringComparison.Ordinal);
                    var mainPart = splitIdx >= 0 ? decoded[..splitIdx] : decoded;
                    var ssrQuery = splitIdx >= 0 ? decoded[(splitIdx + 2)..] : "";
                    var parts = mainPart.Split(':');
                    if (parts.Length >= 6)
                    {
                        parts[0] = parts[0].ToLowerInvariant();
                        var obfsParam = GetQueryValue(ssrQuery, "obfsparam") ?? "";
                        var protoParam = GetQueryValue(ssrQuery, "protoparam") ?? "";
                        return $"{proto}|{parts[0]}:{parts[1]}|{ShortHash($"{string.Join(":", parts.Take(6))}|{obfsParam}|{protoParam}")}";
                    }
                }
            }
        }
        catch { }
        return null;
    }

    /// <summary>合并多个订阅内容: 解析 → 精确去重 → 输出</summary>
    public static (string plain, string base64, int total, int unique) MergeNodes(List<string> contents)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var nodes = new List<string>();
        int total = 0;

        foreach (var content in contents)
        {
            if (string.IsNullOrEmpty(content)) continue;
            foreach (var line in SplitNodeLines(content))
            {
                total++;
                var key = GetDedupKey(line) ?? "h:" + HashFragmentless(line);
                if (seen.Add(key))
                    nodes.Add(line);
            }
        }

        var plain = string.Join("\n", nodes);
        var b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(plain));
        return (plain, b64, total, nodes.Count);
    }

    public static bool LooksLikeBase64(string text)
    {
        if (string.IsNullOrWhiteSpace(text)) return false;
        var trimmed = text.Trim().TrimStart('\uFEFF');
        var count = 0;
        foreach (var c in trimmed)
        {
            if (char.IsWhiteSpace(c)) continue;
            if (!(c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '+' or '/' or '=' or '-' or '_'))
                return false;
            count++;
        }
        return count >= 16 && count % 4 != 1;
    }

    private static string? TryDecodeBase64(string s)
    {
        try
        {
            s = new string(s.Where(c => !char.IsWhiteSpace(c)).ToArray()).Replace("-", "+").Replace("_", "/");
            if (s.Length == 0) return null;
            switch (s.Length % 4)
            {
                case 2: s += "=="; break;
                case 3: s += "="; break;
                case 1: return null;
            }
            return Encoding.UTF8.GetString(Convert.FromBase64String(s));
        }
        catch { return null; }
    }
}
