using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using YamlDotNet.Core;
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
        "hy2://", "hysteria2://", "hysteria://", "tuic://", "anytls://"
    };

    private static readonly Regex InlineUriRegex = new(
        @"(?:vmess|vless|trojan|ss|ssr|hy2|hysteria2|hysteria|tuic|anytls)://[^\s""'<>\\`]+",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    /// <summary>统计内容中的节点数 (支持 URI / Base64 / Clash YAML / sing-box JSON)</summary>
    public static int CountNodes(string? content)
    {
        if (string.IsNullOrEmpty(content)) return 0;
        // Match YAML's printable-character boundary used by subs-check's Go parser.
        if (content.Any(c => char.IsControl(c) && c is not ('\t' or '\n' or '\r' or '\u0085'))) return 0;
        var lines = SplitNodeLines(content);
        if (lines.Count > 0) return lines.Count;
        try
        {
            if (content.Length > 24 * 1024 * 1024) return 0;
            var yaml = new YamlStream();
            yaml.Load(new System.IO.StringReader(content));
            if (yaml.Documents.Count != 1 || yaml.Documents[0].RootNode is not YamlMappingNode root ||
                !root.Children.TryGetValue(new YamlScalarNode("proxies"), out var value) || value is not YamlSequenceNode proxies)
                return 0;

            return proxies.Children.OfType<YamlMappingNode>().Count(proxy =>
                !string.IsNullOrWhiteSpace(YamlScalar(proxy, "name")) &&
                !string.IsNullOrWhiteSpace(YamlScalar(proxy, "type")) &&
                !string.IsNullOrWhiteSpace(YamlScalar(proxy, "server")) &&
                int.TryParse(YamlScalar(proxy, "port"), out var port) && port is >= 1 and <= 65535);
        }
        catch (Exception ex) when (ex is YamlException or InvalidOperationException) { return 0; }
    }

    private static string? YamlScalar(YamlMappingNode node, string key) =>
        node.Children.TryGetValue(new YamlScalarNode(key), out var value) && value is YamlScalarNode scalar ? scalar.Value : null;

    private static YamlMappingNode? YamlMap(YamlMappingNode node, string key) =>
        node.Children.TryGetValue(new YamlScalarNode(key), out var value) && value is YamlMappingNode map ? map : null;

    private static string? YamlSeqFirst(YamlMappingNode node, string key) =>
        node.Children.TryGetValue(new YamlScalarNode(key), out var value) && value is YamlSequenceNode seq
            ? seq.Children.OfType<YamlScalarNode>().FirstOrDefault()?.Value
            : null;

    /// <summary>把文本拆成节点 URI 行列表 (自动处理 Base64 / Clash YAML / sing-box JSON / 内嵌 URI)</summary>
    public static List<string> SplitNodeLines(string content)
    {
        var result = new List<string>();
        if (string.IsNullOrWhiteSpace(content)) return result;
        var text = content.Trim();

        // 1) 尝试解码整块 Base64
        if (!Protocols.Any(p => text.Contains(p, StringComparison.OrdinalIgnoreCase))
            && !text.Contains("proxies:", StringComparison.OrdinalIgnoreCase)
            && !text.Contains("\"outbounds\"", StringComparison.OrdinalIgnoreCase))
        {
            var decoded = TryDecodeBase64(text);
            if (decoded != null) text = decoded;
        }

        // 2) 逐行识别标准 URI (或从 Markdown/混杂文本提取内嵌 URI)
        foreach (var rawLine in text.Split('\n'))
        {
            var line = rawLine.Trim();
            if (line.Length > 10 && Protocols.Any(p => line.StartsWith(p, StringComparison.OrdinalIgnoreCase)))
            {
                result.Add(line);
            }
            else if (line.Contains("://", StringComparison.Ordinal))
            {
                foreach (Match m in InlineUriRegex.Matches(line))
                {
                    var clean = m.Value.TrimEnd('.', ',', ';', '\'', '"', ')');
                    if (clean.Length > 12) result.Add(clean);
                }
            }
        }
        if (result.Count > 0) return result;

        // 3) 尝试 Clash YAML proxies -> URI
        var clashNodes = ExtractClashUris(text);
        if (clashNodes.Count > 0) return clashNodes;

        // 4) 尝试 sing-box JSON outbounds -> URI
        return ExtractSingboxUris(text);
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
        if (!content.Contains("proxies", StringComparison.OrdinalIgnoreCase)) return list;
        try
        {
            var yaml = new YamlStream();
            yaml.Load(new System.IO.StringReader(content));
            if (yaml.Documents.Count != 1 || yaml.Documents[0].RootNode is not YamlMappingNode root ||
                !root.Children.TryGetValue(new YamlScalarNode("proxies"), out var value) || value is not YamlSequenceNode proxies)
                return list;

            foreach (var proxy in proxies.Children.OfType<YamlMappingNode>())
            {
                var type = (YamlScalar(proxy, "type") ?? "").Trim().ToLowerInvariant();
                var server = (YamlScalar(proxy, "server") ?? "").Trim();
                var name = (YamlScalar(proxy, "name") ?? "node").Trim();
                if (string.IsNullOrEmpty(type) || string.IsNullOrEmpty(server) ||
                    !int.TryParse(YamlScalar(proxy, "port"), out var port) || port is < 1 or > 65535)
                    continue;

                var hp = FormatHostPort(server, port);
                var frag = Uri.EscapeDataString(name);
                var net = (YamlScalar(proxy, "network") ?? "tcp").Trim().ToLowerInvariant();
                var tls = (YamlScalar(proxy, "tls") ?? "").Equals("true", StringComparison.OrdinalIgnoreCase);
                var sni = YamlScalar(proxy, "servername") ?? YamlScalar(proxy, "sni");
                var skipCert = (YamlScalar(proxy, "skip-cert-verify") ?? "").Equals("true", StringComparison.OrdinalIgnoreCase);
                var fp = YamlScalar(proxy, "client-fingerprint");
                var alpn = YamlSeqFirst(proxy, "alpn");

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

                if (type == "ss")
                {
                    var cipher = YamlScalar(proxy, "cipher");
                    var pw = YamlScalar(proxy, "password");
                    if (string.IsNullOrEmpty(cipher) || string.IsNullOrEmpty(pw)) continue;
                    var userinfo = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{cipher}:{pw}"));
                    list.Add($"ss://{userinfo}@{hp}#{frag}");
                }
                else if (type == "trojan")
                {
                    var pw = YamlScalar(proxy, "password");
                    if (string.IsNullOrEmpty(pw)) continue;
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
                    if (string.IsNullOrEmpty(uuid)) continue;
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
                    if (string.IsNullOrEmpty(uuid)) continue;
                    var aid = YamlScalar(proxy, "alterId") ?? "0";
                    var scy = YamlScalar(proxy, "cipher") ?? "auto";
                    var obj = new Dictionary<string, string>
                    {
                        ["v"] = "2",
                        ["ps"] = name,
                        ["add"] = server,
                        ["port"] = port.ToString(),
                        ["id"] = uuid,
                        ["aid"] = aid,
                        ["scy"] = scy,
                        ["net"] = net,
                        ["type"] = "none",
                        ["host"] = host ?? "",
                        ["path"] = svc ?? path ?? "",
                        ["tls"] = tls ? "tls" : "",
                        ["sni"] = sni ?? ""
                    };
                    var b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(obj)));
                    list.Add($"vmess://{b64}");
                }
                else if (type is "hysteria2" or "hy2")
                {
                    var pw = YamlScalar(proxy, "password");
                    if (string.IsNullOrEmpty(pw)) continue;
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
                    if (string.IsNullOrEmpty(uuid) || string.IsNullOrEmpty(pw)) continue;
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
                    if (string.IsNullOrEmpty(pw)) continue;
                    var q = BuildQuery(new()
                    {
                        ["sni"] = sni,
                        ["insecure"] = skipCert ? "1" : null,
                        ["alpn"] = alpn
                    });
                    list.Add($"anytls://{Uri.EscapeDataString(pw)}@{hp}" + (q.Length > 0 ? $"?{q}" : "") + $"#{frag}");
                }
            }
        }
        catch { }
        return list;
    }

    private static List<string> ExtractSingboxUris(string content)
    {
        var list = new List<string>();
        if (!content.Contains("\"outbounds\"", StringComparison.OrdinalIgnoreCase)) return list;
        try
        {
            using var doc = JsonDocument.Parse(content);
            if (!doc.RootElement.TryGetProperty("outbounds", out var outbounds) || outbounds.ValueKind != JsonValueKind.Array)
                return list;

            foreach (var ob in outbounds.EnumerateArray())
            {
                if (ob.ValueKind != JsonValueKind.Object) continue;
                var type = ob.TryGetProperty("type", out var tEl) ? tEl.GetString()?.ToLowerInvariant() : null;
                var server = ob.TryGetProperty("server", out var sEl) ? sEl.GetString() : null;
                var port = ob.TryGetProperty("server_port", out var pEl) && pEl.TryGetInt32(out var pv) ? pv : 0;
                var tag = ob.TryGetProperty("tag", out var tagEl) ? tagEl.GetString() ?? "node" : "node";
                if (string.IsNullOrEmpty(type) || string.IsNullOrEmpty(server) || port is < 1 or > 65535)
                    continue;

                var hp = FormatHostPort(server, port);
                var frag = Uri.EscapeDataString(tag);

                var hasTls = ob.TryGetProperty("tls", out var tlsEl) && tlsEl.ValueKind == JsonValueKind.Object &&
                             tlsEl.TryGetProperty("enabled", out var enEl) && enEl.ValueKind == JsonValueKind.True;
                var sni = hasTls && tlsEl.TryGetProperty("server_name", out var sniEl) ? sniEl.GetString() : null;
                var insecure = hasTls && tlsEl.TryGetProperty("insecure", out var insEl) && insEl.ValueKind == JsonValueKind.True;
                string? pbk = null, sid = null, fp = null;
                if (hasTls && tlsEl.TryGetProperty("reality", out var realEl) && realEl.ValueKind == JsonValueKind.Object &&
                    realEl.TryGetProperty("enabled", out var rEn) && rEn.ValueKind == JsonValueKind.True)
                {
                    pbk = realEl.TryGetProperty("public_key", out var pbkEl) ? pbkEl.GetString() : null;
                    sid = realEl.TryGetProperty("short_id", out var sidEl) ? sidEl.GetString() : null;
                }
                if (hasTls && tlsEl.TryGetProperty("utls", out var utlsEl) && utlsEl.ValueKind == JsonValueKind.Object)
                    fp = utlsEl.TryGetProperty("fingerprint", out var fpEl) ? fpEl.GetString() : null;

                var net = "tcp";
                string? path = null, host = null, svc = null;
                if (ob.TryGetProperty("transport", out var trEl) && trEl.ValueKind == JsonValueKind.Object)
                {
                    net = trEl.TryGetProperty("type", out var ttEl) ? ttEl.GetString() ?? "tcp" : "tcp";
                    path = trEl.TryGetProperty("path", out var paEl) ? paEl.GetString() : null;
                    svc = trEl.TryGetProperty("service_name", out var svEl) ? svEl.GetString() : null;
                    if (trEl.TryGetProperty("headers", out var hEl) && hEl.ValueKind == JsonValueKind.Object &&
                        hEl.TryGetProperty("Host", out var hhEl))
                        host = hhEl.GetString();
                }

                if (type == "shadowsocks")
                {
                    var method = ob.TryGetProperty("method", out var mEl) ? mEl.GetString() : null;
                    var pw = ob.TryGetProperty("password", out var pwEl) ? pwEl.GetString() : null;
                    if (string.IsNullOrEmpty(method) || string.IsNullOrEmpty(pw)) continue;
                    var userinfo = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{method}:{pw}"));
                    list.Add($"ss://{userinfo}@{hp}#{frag}");
                }
                else if (type == "trojan")
                {
                    var pw = ob.TryGetProperty("password", out var pwEl) ? pwEl.GetString() : null;
                    if (string.IsNullOrEmpty(pw)) continue;
                    var q = BuildQuery(new()
                    {
                        ["sni"] = sni, ["type"] = net, ["path"] = path, ["host"] = host,
                        ["serviceName"] = svc, ["allowInsecure"] = insecure ? "1" : null, ["fp"] = fp
                    });
                    list.Add($"trojan://{Uri.EscapeDataString(pw)}@{hp}" + (q.Length > 0 ? $"?{q}" : "") + $"#{frag}");
                }
                else if (type == "vless")
                {
                    var uuid = ob.TryGetProperty("uuid", out var uEl) ? uEl.GetString() : null;
                    if (string.IsNullOrEmpty(uuid)) continue;
                    var flow = ob.TryGetProperty("flow", out var fEl) ? fEl.GetString() : null;
                    var sec = !string.IsNullOrEmpty(pbk) ? "reality" : (hasTls ? "tls" : "none");
                    var q = BuildQuery(new()
                    {
                        ["encryption"] = "none", ["security"] = sec, ["type"] = net, ["sni"] = sni,
                        ["flow"] = flow, ["pbk"] = pbk, ["sid"] = sid, ["fp"] = fp,
                        ["path"] = path, ["host"] = host, ["serviceName"] = svc,
                        ["allowInsecure"] = insecure ? "1" : null
                    });
                    list.Add($"vless://{Uri.EscapeDataString(uuid)}@{hp}?{q}#{frag}");
                }
                else if (type == "vmess")
                {
                    var uuid = ob.TryGetProperty("uuid", out var uEl) ? uEl.GetString() : null;
                    if (string.IsNullOrEmpty(uuid)) continue;
                    var aid = ob.TryGetProperty("alter_id", out var aEl) ? aEl.GetInt32().ToString() : "0";
                    var scy = ob.TryGetProperty("security", out var scEl) ? scEl.GetString() ?? "auto" : "auto";
                    var obj = new Dictionary<string, string>
                    {
                        ["v"] = "2", ["ps"] = tag, ["add"] = server, ["port"] = port.ToString(),
                        ["id"] = uuid, ["aid"] = aid, ["scy"] = scy, ["net"] = net, ["type"] = "none",
                        ["host"] = host ?? "", ["path"] = svc ?? path ?? "",
                        ["tls"] = hasTls ? "tls" : "", ["sni"] = sni ?? ""
                    };
                    var b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(obj)));
                    list.Add($"vmess://{b64}");
                }
                else if (type == "hysteria2")
                {
                    var pw = ob.TryGetProperty("password", out var pwEl) ? pwEl.GetString() : null;
                    if (string.IsNullOrEmpty(pw)) continue;
                    var q = BuildQuery(new() { ["sni"] = sni, ["insecure"] = insecure ? "1" : null });
                    list.Add($"hy2://{Uri.EscapeDataString(pw)}@{hp}" + (q.Length > 0 ? $"?{q}" : "") + $"#{frag}");
                }
                else if (type == "tuic")
                {
                    var uuid = ob.TryGetProperty("uuid", out var uEl) ? uEl.GetString() : null;
                    var pw = ob.TryGetProperty("password", out var pwEl) ? pwEl.GetString() : null;
                    if (string.IsNullOrEmpty(uuid) || string.IsNullOrEmpty(pw)) continue;
                    var q = BuildQuery(new() { ["sni"] = sni, ["allow_insecure"] = insecure ? "1" : null });
                    list.Add($"tuic://{Uri.EscapeDataString(uuid)}:{Uri.EscapeDataString(pw)}@{hp}" + (q.Length > 0 ? $"?{q}" : "") + $"#{frag}");
                }
                else if (type == "anytls")
                {
                    var pw = ob.TryGetProperty("password", out var pwEl) ? pwEl.GetString() : null;
                    if (string.IsNullOrEmpty(pw)) continue;
                    var q = BuildQuery(new() { ["sni"] = sni, ["insecure"] = insecure ? "1" : null });
                    list.Add($"anytls://{Uri.EscapeDataString(pw)}@{hp}" + (q.Length > 0 ? $"?{q}" : "") + $"#{frag}");
                }
            }
        }
        catch { }
        return list;
    }

    private static string ShortHash(string s)
    {
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(s));
        return Convert.ToHexString(bytes)[..12];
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
                val = val is "1" or "true" or "TRUE" or "True" ? "1" : "0";
            }
            else if (key is "sni" or "host" or "type" or "security" or "fp" or "alpn" or "obfs" or "congestion_control" or "udp_relay_mode" or "encryption" or "flow")
            {
                val = val.ToLowerInvariant();
            }
            if (val.Length > 0) pairs.Add($"{key}={val}");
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

        static bool HasValidHostPort(ReadOnlySpan<char> hp)
        {
            var slash = hp.IndexOf('/');
            if (slash >= 0) hp = hp[..slash];
            if (hp.IsEmpty) return false;
            if (hp[0] == '[')
            {
                var close = hp.IndexOf(']');
                if (close <= 1 || close + 2 >= hp.Length || hp[close + 1] != ':') return false;
                return int.TryParse(hp[(close + 2)..], out var v6p) && v6p is >= 1 and <= 65535;
            }
            var colon = hp.LastIndexOf(':');
            if (colon <= 0 || colon + 1 >= hp.Length) return false;
            var host = hp[..colon];
            if (host.IndexOfAny(" \t@/") >= 0) return false;
            return int.TryParse(hp[(colon + 1)..], out var port) && port is >= 1 and <= 65535;
        }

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
                    JsonValueKind.String => int.TryParse(portEl.GetString(), out var ps) && ps is >= 1 and <= 65535,
                    _ => false
                };
                return portOk;
            }
            catch { return false; }
        }

        if (proto == "ss")
        {
            var authPart = rest.Split('?', 2)[0];
            var atIdx = authPart.LastIndexOf('@');
            if (atIdx > 0)
            {
                var credRaw = SafeUnescape(authPart[..atIdx]);
                var cred = credRaw.Contains(':') ? credRaw : TryDecodeBase64(credRaw);
                if (string.IsNullOrEmpty(cred)) return false;
                var colon = cred.IndexOf(':');
                if (colon <= 0 || colon + 1 >= cred.Length) return false;
                return HasValidHostPort(authPart.AsSpan(atIdx + 1));
            }
            var dec = TryDecodeBase64(SafeUnescape(authPart.Split('/')[0]));
            if (dec is null) return false;
            var dAt = dec.LastIndexOf('@');
            if (dAt <= 0) return false;
            var dCred = dec[..dAt];
            var dColon = dCred.IndexOf(':');
            return dColon > 0 && dColon + 1 < dCred.Length && HasValidHostPort(dec.AsSpan(dAt + 1));
        }

        if (proto is "vless" or "trojan" or "hy2" or "hysteria2" or "tuic" or "anytls")
        {
            var qIdx = rest.IndexOf('?');
            var authPart = qIdx >= 0 ? rest[..qIdx] : rest;
            var query = qIdx >= 0 ? rest[(qIdx + 1)..] : "";
            var atIdx = authPart.LastIndexOf('@');
            if (atIdx <= 0) return false;
            if (!HasValidHostPort(authPart.AsSpan(atIdx + 1))) return false;
            if (proto == "vless" && query.Contains("security=reality", StringComparison.OrdinalIgnoreCase)
                && !query.Contains("pbk=", StringComparison.OrdinalIgnoreCase))
                return false;
            return true;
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
                var tls = PropStr(root, "tls").ToLowerInvariant() == "tls" ? "tls" : "";
                var sni = PropStr(root, "sni").ToLowerInvariant();
                var host = PropStr(root, "host").ToLowerInvariant();
                var path = SafeUnescape(PropStr(root, "path"));
                var scy = PropStr(root, "scy", "auto").ToLowerInvariant();
                var aid = PropStr(root, "aid", "0");
                return $"{proto}|{add}:{port}|{ShortHash($"{id}|{net}|{tls}|{sni}|{host}|{path}|{scy}|{aid}")}";
            }

            if (proto is "vless" or "trojan" or "hy2" or "hysteria" or "tuic" or "anytls")
            {
                var rest = withoutFrag[(schemeIdx + 3)..];
                var atIdx = rest.LastIndexOf('@');
                var cred = atIdx >= 0 ? SafeUnescape(rest[..atIdx]) : "";
                var hostAndQuery = atIdx >= 0 ? rest[(atIdx + 1)..] : rest;
                var qIdx = hostAndQuery.IndexOf('?');
                var hostPort = qIdx >= 0 ? hostAndQuery[..qIdx] : hostAndQuery;
                var query = qIdx >= 0 ? NormalizeQuery(hostAndQuery[(qIdx + 1)..]) : "";
                var slashIdx = hostPort.IndexOf('/');
                if (slashIdx >= 0) hostPort = hostPort[..slashIdx];
                if (!hostPort.Contains(':')) return null;
                return $"{proto}|{hostPort.ToLowerInvariant()}|{ShortHash($"{cred}|{query}")}";
            }

            if (proto == "ss")
            {
                var rest = withoutFrag[5..];
                var qIdx = rest.IndexOf('?');
                var pluginQuery = qIdx >= 0 ? NormalizeQuery(rest[(qIdx + 1)..]) : "";
                var mainPart = qIdx >= 0 ? rest[..qIdx] : rest;
                if (mainPart.Contains('@'))
                {
                    var atIdx = mainPart.LastIndexOf('@');
                    var credRaw = SafeUnescape(mainPart[..atIdx]);
                    var decodedCred = credRaw.Contains(':') ? credRaw : (TryDecodeBase64(credRaw) ?? credRaw);
                    var colonIdx = decodedCred.IndexOf(':');
                    if (colonIdx > 0)
                        decodedCred = $"{decodedCred[..colonIdx].ToLowerInvariant()}:{decodedCred[(colonIdx + 1)..]}";
                    var hostPort = mainPart[(atIdx + 1)..].Split('/')[0];
                    if (hostPort.Contains(':'))
                        return $"{proto}|{hostPort.ToLowerInvariant()}|{ShortHash($"{decodedCred}|{pluginQuery}")}";
                }
                else
                {
                    // Legacy ss://base64(method:password@host:port)
                    var decoded = TryDecodeBase64(SafeUnescape(mainPart.Split('/')[0]));
                    if (decoded != null && decoded.Contains('@'))
                    {
                        var atIdx = decoded.LastIndexOf('@');
                        var credRaw = decoded[..atIdx];
                        var colonIdx = credRaw.IndexOf(':');
                        if (colonIdx > 0)
                            credRaw = $"{credRaw[..colonIdx].ToLowerInvariant()}:{credRaw[(colonIdx + 1)..]}";
                        var hostPort = decoded[(atIdx + 1)..].Trim();
                        if (hostPort.Contains(':'))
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
                    var mainPart = decoded.Split("/?", 2)[0];
                    var parts = mainPart.Split(':');
                    if (parts.Length >= 6)
                    {
                        parts[0] = parts[0].ToLowerInvariant();
                        return $"{proto}|{parts[0]}:{parts[1]}|{ShortHash(string.Join(":", parts.Take(6)))}";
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

    private static string? TryDecodeBase64(string s)
    {
        try
        {
            s = s.Trim().Replace("-", "+").Replace("_", "/");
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
