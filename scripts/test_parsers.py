#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""单元自测: 全协议解析器 + Mihomo -t 配置合法性 + VPN Gate 安全消毒 + 链式家宽分类"""
import os, sys, json

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import main_v2 as mv
import vpngate_source as vgs

BASEDIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_mh_name = "mihomo.exe" if os.name == "nt" else "mihomo"
MH = os.path.join(BASEDIR, "runtime", _mh_name)  # 与 main_v2 运行时同一内核

# ══════════ 测试样本 (覆盖用户全部协议) ══════════
SAMPLES = {
    # VLESS + Reality + Vision (最高误杀率的协议组合)
    "vless_reality_vision": "vless://b831381d-6324-4d53-ad4f-8cda48b30811@example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.example.com&fp=chrome&pbk=SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc&sid=0123abcd&type=tcp#TestVlessReality",
    # VLESS + WS + TLS (CDN 中转常见)
    "vless_ws_tls": "vless://b831381d-6324-4d53-ad4f-8cda48b30811@cdn.example.com:443?encryption=none&security=tls&sni=cdn.example.com&type=ws&host=cdn.example.com&path=%2Fws#TestVlessWs",
    # VLESS + grpc
    "vless_grpc": "vless://b831381d-6324-4d53-ad4f-8cda48b30811@example.com:443?encryption=none&security=tls&sni=example.com&type=grpc&serviceName=grpc-svc#TestVlessGrpc",
    # VLESS + httpupgrade
    "vless_httpupgrade": "vless://b831381d-6324-4d53-ad4f-8cda48b30811@example.com:80?encryption=none&security=none&type=httpupgrade&path=%2Fupgrade&host=example.com#TestVlessHU",
    # VLESS + h2
    "vless_h2": "vless://b831381d-6324-4d53-ad4f-8cda48b30811@example.com:443?encryption=none&security=tls&sni=example.com&type=h2&path=%2Fh2path&host=h2.example.com#TestVlessH2",
    # VMess (ws + tls)
    "vmess_ws": "vmess://" + mv.base64.b64encode(json.dumps({
        "v": "2", "ps": "TestVmess", "add": "vm.example.com", "port": "443",
        "id": "b831381d-6324-4d53-ad4f-8cda48b30811", "aid": "0",
        "scy": "auto", "net": "ws", "type": "none", "host": "vm.example.com",
        "path": "/vmws", "tls": "tls", "sni": "vm.example.com"}).encode()).decode(),
    # VMess legacy (tcp, no tls, aid>0)
    "vmess_legacy": "vmess://" + mv.base64.b64encode(json.dumps({
        "v": "2", "ps": "TestVmessLegacy", "add": "legacy.example.com", "port": "8080",
        "id": "b831381d-6324-4d53-ad4f-8cda48b30811", "aid": "64",
        "scy": "auto", "net": "tcp", "type": "none", "tls": ""}).encode()).decode(),
    # VMess grpc
    "vmess_grpc": "vmess://" + mv.base64.b64encode(json.dumps({
        "v": "2", "ps": "TestVmessGrpc", "add": "grpc.example.com", "port": "443",
        "id": "b831381d-6324-4d53-ad4f-8cda48b30811", "aid": "0",
        "scy": "auto", "net": "grpc", "path": "grpc-svc", "tls": "tls"}).encode()).decode(),
    # Trojan (sni + allowInsecure)
    "trojan": "trojan://pass%40word123@example.com:443?sni=www.example.com&allowInsecure=1&type=tcp#TestTrojan",
    # Trojan ws
    "trojan_ws": "trojan://pass123@example.com:443?sni=example.com&type=ws&path=%2Ftjws&host=example.com#TestTrojanWs",
    # SS SIP002 (明文 userinfo)
    "ss_sip002": "ss://aes-256-gcm:cGFzc3dvcmQ%3D@ss.example.com:8388#TestSS",
    # SS legacy base64
    "ss_legacy": "ss://" + mv.base64.urlsafe_b64encode(b"aes-256-gcm:pass123").decode().rstrip("=") + "@legacy-ss.example.com:8388#TestSSLegacy",
    # SS 2022 (密钥格式)
    "ss_2022": "ss://2022-blake3-aes-128-gcm:8J3gp0S5y2X0YVpDZH2YvA%3D%3D@ss2022.example.com:8388#TestSS2022",
    # Hysteria2 (sni + insecure + obfs)
    "hy2": "hy2://pass123@hy2.example.com:443?sni=hy2.example.com&insecure=1&obfs=salamander&obfs-password=obfspw#TestHy2",
    # Hysteria2 端口跳跃 (mport 区间+单端口混合)
    "hy2_hop": "hysteria2://pass123@hop.example.com:443?sni=hop.example.com&insecure=1&mport=2087-2097,443#TestHy2Hop",
    # TUIC v5
    "tuic": "tuic://b831381d-6324-4d53-ad4f-8cda48b30811:pass123@tuic.example.com:443?congestion_control=bbr&udp_relay_mode=native&alpn=h3&sni=tuic.example.com&allow_insecure=1#TestTuic",
    # AnyTLS
    "anytls": "anytls://pass123@anytls.example.com:443?sni=anytls.example.com&insecure=1#TestAnytls",
    # IPv6 字面量 (旧版正则必死的场景)
    "vless_ipv6": "vless://b831381d-6324-4d53-ad4f-8cda48b30811@[2001:db8::1]:443?encryption=none&security=tls&sni=v6.example.com&type=tcp#TestIPv6",
    # 域名含端口非常规 (解析应成功)
    "vless_path_edge": "vless://b831381d-6324-4d53-ad4f-8cda48b30811@edge.example.com:8443?encryption=none&security=none&type=ws&path=%2Fed#TestEdge",
    # RFC 3986 回归: vmess 含 #fragment / ss 与 hy2 的 query 参数含 '@'
    "vmess_fragment": "vmess://" + mv.base64.b64encode(json.dumps({
        "v": "2", "ps": "TestVmessFrag", "add": "frag.example.com", "port": "443",
        "id": "b831381d-6324-4d53-ad4f-8cda48b30811", "aid": "0",
        "scy": "auto", "net": "ws", "type": "none", "host": "frag.example.com",
        "path": "/ws", "tls": "tls", "sni": "frag.example.com"}).encode()).decode() + "#TestFrag",
    "ss_query_at": "ss://" + mv.base64.urlsafe_b64encode(b"aes-256-gcm:pass123").decode().rstrip("=") + "@ss-at.example.com:8388?path=/tg@channel#TestSSAt",
    "hy2_query_at": "hy2://pass@123@hy2-at.example.com:443?sni=hy2-at.example.com&insecure=1&obfs=salamander&obfs-password=tg@secret#TestHy2At",
}

FAIL = []

def run_test():
    print("=" * 70)
    print(f"阶段1: 协议解析器单元测试 ({len(SAMPLES)} 个样本)")
    print("=" * 70)
    outbounds = {}
    for name, uri in SAMPLES.items():
        parsed = mv.parse_node_uri(uri)
        if not parsed:
            FAIL.append(f"[PARSE-FAIL] {name}: {uri[:60]}")
            print(f"  ❌ {name}: 解析失败")
            continue
        ob, server, port, proto = parsed
        # 出口必备字段 (端口跳跃节点: server_port 被 server_ports 替代)
        if ob.get("server_port") is not None:
            assert ob["server"] == server and ob["server_port"] == port
        else:
            assert ob.get("server_ports"), "既无 server_port 也无 server_ports"
        outbounds[name] = ob
        print(f"  ✅ {name}: {proto} @ {server}:{port}")
        # 额外结构断言
        if name == "vless_reality_vision":
            assert ob.get("flow") == "xtls-rprx-vision", "flow 丢失"
            assert ob["tls"]["reality"]["public_key"], "reality pbk 丢失"
            assert ob["tls"]["utls"]["fingerprint"] == "chrome", "utls fp 丢失"
        if name == "hy2_hop":
            assert ob.get("server_ports"), "mport 端口跳跃丢失"
            # 实测约束: 不能有裸单端口
            for p in ob["server_ports"]:
                assert ":" in p, f"裸单端口 {p} 会导致 sing-box FATAL"
        if name == "tuic":
            assert ob.get("uuid") and ob.get("password") and ob.get("congestion_control")
        if name == "anytls":
            assert ob.get("password") and ob["tls"]["enabled"]
        if name == "hy2_query_at":
            assert ob["password"] == "pass@123" and ob["obfs"]["password"] == "tg@secret"
        if name == "ss_query_at":
            assert ob["method"] == "aes-256-gcm" and ob["password"] == "pass123"

    print()
    print("=" * 70)
    print(f"阶段2: Mihomo -t 配置合法性 ({len(outbounds)} 个 outbound)")
    print("=" * 70)
    import subprocess, tempfile, shutil, yaml as _yaml_chk
    if not os.path.exists(MH):
        print(f"  ⚠️ 未找到 {MH}，跳过 mihomo -t (可在有内核环境下运行)")
    else:
        for name, ob in outbounds.items():
            cfg = mv.build_test_config(ob, 53000 + (hash(name) % 500))
            if not cfg:
                FAIL.append(f"[CONFIG-NONE] {name}: build_test_config 返回空")
                continue
            home_dir = tempfile.mkdtemp(prefix="mh_test_")
            path = os.path.join(home_dir, "config.yaml")
            try:
                with open(path, "w", encoding="utf-8") as f:
                    _yaml_chk.safe_dump(cfg, f, allow_unicode=True, sort_keys=False)
                r = subprocess.run([MH, "-d", home_dir, "-t", "-f", path], capture_output=True, text=True, timeout=15)
                if r.returncode == 0:
                    print(f"  ✅ {name}: mihomo -t PASS")
                else:
                    err = (r.stderr or r.stdout or "").strip().splitlines()
                    err_short = err[-1][:120] if err else "?"
                    FAIL.append(f"[CHECK-FAIL] {name}: {err_short}")
                    print(f"  ❌ {name}: mihomo -t FAIL → {err_short}")
            finally:
                shutil.rmtree(home_dir, ignore_errors=True)

    print()
    print("=" * 70)
    print("阶段3: 网络类型分类逻辑 (离线)")
    print("=" * 70)
    cases = [
        # (ip, asn, org, 期望 net_type)
        ("104.16.1.1", 13335, "cloudflare", "cdn"),             # CF 段硬判
        ("172.67.10.1", 13335, "Cloudflare, Inc.", "cdn"),
        ("8.8.8.8", 15169, "Google LLC", "cdn"),                 # Google 公共 DNS 段
        ("23.94.10.1", 36352, "ColoCrossing", "datacenter"),    # IDC ASN
        ("211.72.35.1", 3462, "Chunghwa Telecom", "residential"),# 台湾中华电信家宽
        ("61.220.50.1", 3462, "CHT", "residential"),
        ("219.85.10.1", 17676, "Softbank BB", "residential"),   # 日本软银家宽
        ("81.19.66.1", 6679, "Skynet", "unknown"),               # 无明显特征
    ]
    for ip, asn, org, expect in cases:
        got, conf = mv.classify_network_type(ip, None, asn, org, None)
        mark = "✅" if got == expect else ("⚠️" if expect == "unknown" else "❌")
        if got != expect and expect != "unknown":
            FAIL.append(f"[CLASSIFY] {ip} {org}: 期望 {expect} 实得 {got}")
        print(f"  {mark} {ip} ({org}) → {got} conf={conf}")

    # ── 阶段4: 导出转换回归 (hy2 端口跳跃: 只有 server_ports, 没有 server_port) ──
    print("阶段4: 导出转换回归 (hy2 端口跳跃 mport → clash / v2ray)")
    ob_mport = mv.parse_hysteria2(
        "hy2://pw@1.2.3.4:443?mport=2000-3000,8443&sni=a.example.com&obfs=salamander&obfs-password=xyz")
    if not ob_mport or "server_port" in ob_mport:
        FAIL.append("[EXPORT] 端口跳跃样本解析异常 (server_port 应被移除)")
    else:
        try:
            cp = mv.outbound_to_clash(ob_mport, "t")
        except Exception as e:
            cp = None
            FAIL.append(f"[EXPORT] outbound_to_clash 抛异常: {type(e).__name__}: {e}")
        if cp:
            if cp.get("port") != 2000:
                FAIL.append(f"[EXPORT] clash port 期望 2000, 实得 {cp.get('port')}")
            elif cp.get("ports") != "2000-3000,8443-8443":
                FAIL.append(f"[EXPORT] clash ports 期望 2000-3000,8443-8443, 实得 {cp.get('ports')}")
            else:
                print(f"  ✅ 端口跳跃 → clash: port={cp.get('port')} ports={cp.get('ports')}")
        link = mv.outbound_to_v2ray_link(ob_mport, "t") or ""
        if "mport=" not in link:
            FAIL.append("[EXPORT] v2ray 链接丢失 mport")
        else:
            print("  ✅ 端口跳跃 → v2ray 链接保留 mport")

    print()
    print("=" * 70)
    print("阶段5: 去重指纹、HTTPS 活性清单与批量配置回归")
    print("=" * 70)
    if any(not u.startswith("https://") for u in mv.LIVENESS_URLS):
        FAIL.append("[SECURITY] LIVENESS_URLS 包含非 HTTPS 地址，可能绕过 MITM 校验")
    else:
        print("  ✅ LIVENESS_URLS 全部为 HTTPS")

    u1 = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@1.2.3.4:443?encryption=none&security=tls&sni=a.com&type=ws&path=%2Fws1#n1"
    u2 = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@1.2.3.4:443?encryption=none&security=tls&sni=a.com&type=ws&path=%2Fws2#n2"
    u3 = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@1.2.3.4:443?encryption=none&security=tls&sni=a.com&type=ws&path=%2Fws1#n3"
    p1, p2, p3 = mv.parse_node_uri(u1), mv.parse_node_uri(u2), mv.parse_node_uri(u3)
    fp1 = mv.cred_fingerprint(p1[0], p1[3])
    fp2 = mv.cred_fingerprint(p2[0], p2[3])
    fp3 = mv.cred_fingerprint(p3[0], p3[3])
    if fp1 == fp2:
        FAIL.append("[DEDUP] 不同 ws path 生成了相同指纹")
    elif fp1 != fp3:
        FAIL.append("[DEDUP] 仅节点备注不同却生成了不同指纹")
    else:
        print(f"  ✅ 完整去重指纹区分传输参数 ({fp1} != {fp2}, == {fp3})")

    batch_cfg = mv.build_batch_test_config([(outbounds["vless_ws_tls"], 53101), (outbounds["trojan"], 53102)])
    if len(batch_cfg.get("listeners", [])) != 2 or len(batch_cfg.get("proxies", [])) != 2:
        FAIL.append("[BATCH] build_batch_test_config listeners 或 proxies 数量错误")
    else:
        print("  ✅ Mihomo 批量探测配置结构正确 (2 listeners / 2 proxies)")

    sample_name = mv.make_node_name({"country": "US", "net_type": "datacenter", "confidence": 90, "fraud_score": 0}, 1)
    if "xiaohe" in sample_name or not sample_name.endswith("01"):
        FAIL.append(f"[NAMING] make_node_name 格式异常: {sample_name}")
    else:
        print(f"  ✅ 节点命名无后缀: {sample_name}")

    # 家宽优化回归: 商宽降级 + 短词边界 + AI 标签 + 冲突 ASN 清理
    biz_type, _ = mv.classify_network_type("211.72.35.1", None, 3462, "Chunghwa Telecom Static Business", None)
    if biz_type != "datacenter":
        FAIL.append(f"[RESIDENTIAL] 民用 ASN 下的商宽特征未降级: {biz_type}")
    elif mv._match_name_pattern("custom-network", ["cust"]):
        FAIL.append("[RESIDENTIAL] 短词边界失效: custom 误命中 cust")
    elif 45899 in mv.DATACENTER_ASNS or 45899 in mv.RESIDENTIAL_ASNS:
        FAIL.append("[RESIDENTIAL] 45899 冲突 ASN 未清理")
    else:
        ai_name = mv.make_node_name({"country": "JP", "net_type": "residential", "confidence": 85, "fraud_score": 0, "ai_tags": ["GPT", "Claude"]}, 1)
        if "(家宽·GPT+Claude)" not in ai_name:
            FAIL.append(f"[RESIDENTIAL] AI 解锁命名异常: {ai_name}")
        else:
            print(f"  ✅ 家宽商宽降级 + 短词边界 + AI 命名正常: {ai_name}")

    # Clash (MyClash) 导出回归: 动态地区分组 + 无美国时 AI 默认回退 + 规则集/DNS
    clash_cfg = mv.build_clash_config([
        {"name": "🇭🇰 中国香港 01", "type": "ss", "server": "1.1.1.1", "port": 443},
        {"name": "🇯🇵 日本 01 (家宽·GPT)", "type": "vless", "server": "2.2.2.2", "port": 443},
    ])
    clash_groups = {g["name"]: g for g in clash_cfg.get("proxy-groups", [])}
    ai_clash = clash_groups.get("AI", {}).get("proxies", [])
    if (
        "香港" not in clash_groups
        or "日本" not in clash_groups
        or "家宽节点" not in clash_groups
        or "美国" in clash_groups
        or "新加坡" in clash_groups
        or "台湾" in clash_groups
        or not ai_clash
        or ai_clash[0] != "默认代理"
        or "rule-providers" not in clash_cfg
        or "dns" not in clash_cfg
    ):
        FAIL.append(f"[EXPORT-CLASH] Clash 配置生成异常: groups={list(clash_groups.keys())}, ai={ai_clash}")
    else:
        print(f"  ✅ Clash (MyClash) 动态分组与回退正常: {list(clash_groups.keys())}")

    # Mihomo 链式家宽专线回归: 按国家分类前置 + VPN Gate dialer-proxy + #家宽落地 DNS + mihomo -t
    import base64 as _b64_vg
    malicious_ovpn = "\n".join([
        "client",
        "proto udp",
        "remote 203.0.113.50 1194",
        "cipher AES-128-CBC",
        "auth SHA1",
        "script-security 2",
        "up /tmp/pwn.sh",
        "<ca>",
        "-----BEGIN CERTIFICATE-----",
        "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA",
        "-----END CERTIFICATE-----",
        "</ca>",
    ])
    parsed_ovpn = vgs.parse_ovpn_safe(_b64_vg.b64encode(malicious_ovpn.encode()).decode())
    if not parsed_ovpn or parsed_ovpn["proto"] != "udp" or parsed_ovpn["cipher"] != "AES-128-CBC":
        FAIL.append(f"[VPNGATE-PARSE] parse_ovpn_safe 失败: {parsed_ovpn}")
    elif "up" in parsed_ovpn or "script-security" in str(parsed_ovpn):
        FAIL.append("[VPNGATE-SEC] 危险 OpenVPN 指令未被剥离")
    elif mv.resolve_hosts("203.0.113.50") != ["203.0.113.50"] or mv.resolve_hosts("") != []:
        FAIL.append(f"[VPNGATE-KNOCK] 字面量 IP/空主机解析异常: {mv.resolve_hosts('203.0.113.50')}")
    else:
        # 校验 DNS 失败负缓存与 1.8s 预检超时设置
        with mv._DNS_LOCK:
            mv._DNS_CACHE["nonexistent.invalid.test"] = []
        if mv.resolve_host("nonexistent.invalid.test") != "" or mv.PORT_KNOCK_TIMEOUT != 1.8:
            FAIL.append("[DNS-CACHE] 失败负缓存或 PORT_KNOCK_TIMEOUT=1.8 校验失败")
        vg_uri = vgs.make_vpngate_uri(parsed_ovpn, country_hint="JP")
        vg_ob = mv.parse_node_uri(vg_uri)[0]
        vg_clash = mv.outbound_to_clash(vg_ob, "🇯🇵 日本 01 (家宽)")
        vg_v2 = mv.outbound_to_v2ray_link(vg_ob, "🇯🇵 日本 01 (家宽)")
        if vg_v2 != "" or not vg_clash or vg_clash.get("dialer-proxy") or vg_clash.get("data-ciphers") != ["AES-128-CBC"]:
            FAIL.append(f"[VPNGATE-EXPORT] OpenVPN 转换异常: v2={vg_v2!r}, clash={vg_clash}")
        else:
            mh_cfg = mv.build_clash_config([vg_clash], concord=False)
            mh_groups = {g["name"]: g for g in mh_cfg.get("proxy-groups", [])}
            if (
                "前置" in mh_groups
                or any(p.get("dialer-proxy") for p in mh_cfg.get("proxies", []))
                or "家宽节点" not in mh_groups
                or clash_groups.get("香港", {}).get("proxies", [None])[0] != "香港-自动选择"
            ):
                FAIL.append(f"[RES-PURE] 纯净家宽导出异常: groups={list(mh_groups.keys())}")
            else:
                print(f"  ✅ VPN Gate 消毒 + UDP 预检放行 + 纯净家宽 YAML 正常 (无 dialer-proxy / 前置组)")

    # P0/P1/P2 回归: 反雪崩收缩保护 + 日期URL + Gemini正则 + 安全策略 + 综合评分 + 命名标签
    from datetime import datetime as _dt, timezone as _tz
    shrink_yes, _ = mv.check_shrink_guard(10, 100)
    shrink_no, _ = mv.check_shrink_guard(50, 100)
    shrink_small, _ = mv.check_shrink_guard(5, 10)
    date_urls = mv.resolve_date_url("https://example.com/{YYYY}/{MM}/{YYYYMMDD}.txt", _dt(2026, 12, 7, tzinfo=_tz.utc))
    gm_match = mv._GEMINI_REGION_RE.search('[1,null,null,12,34,"USA","en"]')
    ss_weak, _, _ = mv.assess_node_security({"type": "shadowsocks", "method": "rc4-md5"}, "ss")
    vm_old, _, _ = mv.assess_node_security({"type": "vmess", "alter_id": 1}, "vmess")
    tls_ok, tls_insec, _ = mv.assess_node_security({"type": "vless", "tls": {"enabled": True, "insecure": True}}, "vless")
    s_good = mv.compute_node_score({"latency_ms": 80, "speed_mbps": 15.0, "ai_tags": ["GPT⁺", "Gemini"], "udp_ok": True}, is_residential=True)
    s_bad = mv.compute_node_score({"latency_ms": 80, "insecure_tls": True, "fraud_score": 60}, is_residential=False)
    spd_name = mv.make_node_name({"country": "US", "net_type": "residential", "confidence": 90, "fraud_score": 0, "ai_tags": ["GPT⁺"], "speed_mbps": 12.34, "insecure_tls": True}, 1)

    if not shrink_yes or shrink_no or shrink_small:
        FAIL.append(f"[P0-SHRINK] 反雪崩判定异常: yes={shrink_yes}, no={shrink_no}, small={shrink_small}")
    elif date_urls != ["https://example.com/2026/12/20261207.txt", "https://example.com/2026/12/20261206.txt"]:
        FAIL.append(f"[P1-DATE] 日期URL解析异常: {date_urls}")
    elif not gm_match or gm_match.group(1) != "USA":
        FAIL.append("[P1-GEMINI] Gemini 地区正则匹配失败")
    elif ss_weak or vm_old or not (tls_ok and tls_insec):
        FAIL.append(f"[P2-SEC] 安全策略异常: ss_weak={ss_weak}, vm_old={vm_old}, tls=({tls_ok},{tls_insec})")
    elif not (s_good > s_bad):
        FAIL.append(f"[P2-SCORE] 综合评分排序异常: good={s_good}, bad={s_bad}")
    elif "⚡12.3M" not in spd_name or "⚠TLS" not in spd_name or "GPT⁺" not in spd_name:
        FAIL.append(f"[P1/P2-NAME] 速度/TLS/AI 命名异常: {spd_name}")
    else:
        import tempfile, base64 as _b64, yaml as _yaml
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "v2ray.txt"), "w", encoding="utf-8") as vf:
                _n_prox = len(clash_cfg.get("proxies", []))
                vf.write(_b64.b64encode("\n".join(
                    f"ss://YWVzLTI1Ni1nY206cHc=@1.1.1.{i}:443#TW{i}" for i in range(_n_prox)
                ).encode()).decode())
            with open(os.path.join(td, "clash.yaml"), "w", encoding="utf-8") as cf:
                _yaml.safe_dump(clash_cfg, cf, allow_unicode=True)
            with open(os.path.join(td, "residential-mihomo.yaml"), "w", encoding="utf-8") as mf:
                _yaml.safe_dump(mh_cfg, mf, allow_unicode=True)
            v_errs = mv.verify_output_artifacts(td)
        if v_errs:
            FAIL.append(f"[P0-VERIFY] 产物门禁校验失败: {v_errs}")
        else:
            if os.path.exists(MH):
                import subprocess, tempfile, shutil
                home_dir = tempfile.mkdtemp(prefix="mh_res_")
                p = os.path.join(home_dir, "res.yaml")
                try:
                    with open(p, "w", encoding="utf-8") as rf:
                        _yaml.safe_dump(mh_cfg, rf, allow_unicode=True, sort_keys=False)
                    r = subprocess.run([MH, "-d", home_dir, "-t", "-f", p], capture_output=True, text=True, timeout=15)
                    if r.returncode != 0:
                        FAIL.append(f"[RES-MIHOMO-CHECK] mihomo -t 失败: {r.stdout} {r.stderr}")
                    else:
                        print("  ✅ residential-mihomo.yaml 通过真实 mihomo -t 校验")
                finally:
                    shutil.rmtree(home_dir, ignore_errors=True)
            print(f"  ✅ P0/P1/P2 回归及产物门禁正常 (score={s_good}>{s_bad}, name={spd_name})")

    # 阶段6: IPPure 主权威 + 3次重试 + 分池严筛 + 测速机场优先 + IP一致性保护 + ⚠R对齐 + 策略版本化收缩保护
    print()
    print("=" * 70)
    print("阶段6: IPPure 主权威、分池严筛、测速排序与策略版本回归")
    print("=" * 70)
    from unittest.mock import patch as _patch
    import json as _json, tempfile as _tempfile

    try:
        assert mv.MIN_SPEED_MBPS == 20.0 and mv.RES_MIN_SPEED_MBPS == 0.5
        assert mv.MAX_LATENCY_MS == 800 and mv.RES_MAX_LATENCY_MS == 2000
        assert mv.MAX_FRAUD_SCORE == 70 and mv.RES_MAX_FRAUD_SCORE == 90
        assert mv.IPPURE_MAX_ATTEMPTS == 3 and mv.SPEED_PROBE_TOP_N == 0
        assert mv.TOTAL_TIME_BUDGET_SEC == 85 * 60
        assert mv.IPPURE_BUDGET_SEC == 0 and mv.SPEED_PROBE_BUDGET_SEC == 0
        assert mv._budget_deadline(0) is None and mv._budget_deadline(-5) is None
        assert mv._budget_deadline(60, 100.0) == 160.0

        # risk_tag aligned with MAX_FRAUD_SCORE (70)
        nm_r65 = mv.make_node_name({"country": "US", "net_type": "datacenter", "confidence": 90, "fraud_score": 65}, 1)
        nm_r72 = mv.make_node_name({"country": "TW", "net_type": "residential", "confidence": 90, "fraud_score": 72, "is_native": True}, 2)
        assert "R65" in nm_r65 and "⚠R" not in nm_r65, nm_r65
        assert "⚠R" in nm_r72 and "(家宽·原生)" in nm_r72, nm_r72

        # apply_ippure_info: primary authority + CDN protection + expected_ip mismatch guard
        n1 = {"net_type": "unknown", "confidence": 30, "fraud_score": -1, "country": "OTHER"}
        n2 = {"net_type": "datacenter", "confidence": 70, "fraud_score": 25, "country": "US"}
        assert mv.apply_ippure_info([n1, n2], {"ip": "211.72.35.1", "countryCode": "tw", "asn": 3462, "asOrganization": "HiNet", "isResidential": True, "isBroadcast": False, "fraudScore": 12}, expected_ip="211.72.35.1") is True
        assert n1["country"] == "TW" and n1["net_type"] == "residential" and n1["is_native"] is True and n1["fraud_score"] == 12
        assert n2["net_type"] == "residential" and n2["fraud_score"] == 12
        m_a = {"net_type": "datacenter", "confidence": 70, "fraud_score": 10}
        m_b = {"net_type": "datacenter", "confidence": 70, "fraud_score": 10}
        mv.apply_ippure_info([m_a, m_b], {"ip": "2001:db8::1", "countryCode": "JP", "isResidential": True, "isBroadcast": False, "fraudScore": 5}, expected_ip="1.2.3.4")
        assert m_a["net_type"] == "residential" and m_b["net_type"] == "datacenter", "expected_ip mismatch must only update representative"
        n_cdn = {"net_type": "cdn", "confidence": 100, "fraud_score": 0}
        assert mv.apply_ippure_info([n_cdn], {"isResidential": True, "isBroadcast": False, "fraudScore": 5}) is False and n_cdn["net_type"] == "cdn"

        # IPPure 3x retry succeeds on 3rd attempt
        attempts = {"n": 0}
        class _FakeResp:
            status_code = 200
            def json(self):
                return {"countryCode": "JP", "isResidential": True, "isBroadcast": False, "fraudScore": 8}
        class _FakeSess:
            def get(self, *args, **kwargs):
                attempts["n"] += 1
                if attempts["n"] < 3:
                    raise TimeoutError("transient")
                return _FakeResp()
        retry_n = {"outbound": {"type": "vless"}, "exit_ip": "9.9.9.9", "net_type": "unknown", "confidence": 30, "fraud_score": -1}
        with _tempfile.TemporaryDirectory() as rt, \
             _patch.object(mv, "RUNTIME_DIR", rt), \
             _patch.object(mv, "_mihomo_exe", return_value=__file__), \
             _patch.object(mv, "build_batch_test_config", return_value={"listeners": [{"port": 51234}]}), \
             _patch.object(mv, "_alloc_socks_port", return_value=51234), \
             _patch.object(mv, "_start_mihomo", return_value=object()), \
             _patch.object(mv, "_wait_ready_ports", side_effect=lambda proc, ports, **kw: list(ports)), \
             _patch.object(mv, "_stop_mihomo", return_value=None), \
             _patch.object(mv, "get_probe_session", return_value=_FakeSess()), \
             _patch.object(mv.time, "sleep", return_value=None):
            assert mv.probe_nodes_ippure([retry_n], label="phase6-retry") == 1
        assert attempts["n"] == 3 and retry_n["country"] == "JP" and retry_n["fraud_score"] == 8

        # probe_top_nodes_speed order: residential -> airport -> other (no Top 40 cutoff)
        order = []
        r_nodes = [{"outbound": {"type": "vless"}, "id": "R1"}]
        n_nodes = [{"outbound": {"type": "vless"}, "id": "O1"}, {"outbound": {"type": "vless"}, "id": "A1", "is_airport": True}]
        def _fake_spd_cfg(pairs):
            for ob, _ in pairs:
                order.append(ob.get("_tag"))
            return {"listeners": []}
        for grp in (r_nodes, n_nodes):
            for it in grp:
                it["outbound"]["_tag"] = it["id"]
        with _patch.object(mv, "_mihomo_exe", return_value=__file__), \
             _patch.object(mv, "build_batch_test_config", side_effect=_fake_spd_cfg):
            mv.probe_top_nodes_speed(r_nodes, n_nodes)
        assert order == ["R1", "A1", "O1"], f"unexpected speed probe order: {order}"

        # Policy-versioned shrink guard
        with _tempfile.TemporaryDirectory() as td:
            assert mv.check_shrink_guard(10, 100, policy_changed=False)[0] is True
            # 策略版本变更不再无条件放行: 仅把阈值放宽到 20%, 10/100 仍被拦截, 30/100 放行
            assert mv.check_shrink_guard(10, 100, policy_changed=True)[0] is True
            assert mv.check_shrink_guard(30, 100, policy_changed=True)[0] is False
            with _patch.dict(os.environ, {"FREESUB_ALLOW_SHRINK": "1"}):
                assert mv.check_shrink_guard(10, 100, policy_changed=True)[0] is False
            mv.save_filter_policy(td, exported_count=42)
            loaded = mv.load_filter_policy(td)
            assert loaded["policy_version"] == mv.FILTER_POLICY_VERSION and loaded["policy_res_max_fraud_score"] == 90

        print("  ✅ 阶段6 全部断言通过 (IPPure 3x重试 / IP一致性 / ⚠R对齐 / 测速优先 / 策略版本)")
    except AssertionError as e:
        FAIL.append(f"[PHASE6] {e}")

    # 阶段7: P0/P1/P2 回归 (多源联邦 / unknown修正 / 家宽记忆池 / 离线ASN预标 / 64批二分 / HTML验证码提取)
    print()
    print("=" * 70)
    print("阶段7: P0/P1/P2 优化回归")
    print("=" * 70)
    try:
        assert len(mv.SOURCE_URLS) >= 12 and len(mv.SOURCE_DIRECTORY_URLS) >= 1
        assert any(u.endswith("clean-high-signal.txt.gz") for u in mv.SOURCE_URLS)
        assert any(u.endswith("delta-added.txt.gz") for u in mv.SOURCE_URLS)
        assert any(u.endswith("hot.txt.gz") for u in mv.SOURCE_URLS)
        assert not any("ProxyNodeHub/main/output/" in u for u in mv.SOURCE_URLS)
        assert not any("krisxu23/ProxyNodeHub/" in u for u in mv.SOURCE_URLS)
        # FREESUB_COLLECTOR_DIR local .gz bypasses remote HTTP fetch
        import gzip as _gz
        with _tempfile.TemporaryDirectory() as td_col:
            with _gz.open(os.path.join(td_col, "clean-high-signal.txt.gz"), "wt", encoding="utf-8") as cf:
                cf.write("vless://44444444-4444-4444-4444-444444444444@198.51.100.9:443?security=tls&sni=local.example.com#local\n")
            with _patch.dict(os.environ, {"FREESUB_COLLECTOR_DIR": td_col, "FREESUB_ENABLE_VPNGATE": "0", "FREESUB_AIRPORT_POOL_RELEASE": "0"}), \
                 _patch.object(mv, "BASEDIR", td_col), \
                 _patch.object(mv, "OUTPUT_DIR", td_col), \
                 _patch.object(mv, "SOURCE_URLS", ["https://github.com/krisxu23/FreeProxy-sub/releases/download/collector-state/clean-high-signal.txt.gz"]), \
                 _patch.object(mv, "SOURCE_DIRECTORY_URLS", []), \
                 _patch.object(mv, "_get_airport_source_urls", return_value=[]), \
                 _patch.object(mv, "FREESUB_ENABLE_VPNGATE", False), \
                 _patch.object(mv, "http_get", side_effect=AssertionError("must not fetch local collector file over HTTP")):
                got_local = mv.fetch_raw_nodes()
            assert len(got_local) == 1 and "198.51.100.9" in got_local[0]
        assert mv.CONCORD_VERSION == "v0.1.1+3" and len(mv.CONCORD_SHA256["linux"]) == 64
        assert mv.BATCH_PROBES_SIZE == 256 and mv.RES_SPEED_PROBE_TIMEOUT == 6.0

        # _wait_ready_ports tolerates partial readiness (Concord skips bad node without failing batch)
        class _FakeProc:
            def poll(self): return None
        with _patch.object(mv.socket, "create_connection", side_effect=lambda addr, timeout=None: _FakeCM() if addr[1] == 51001 else (_ for _ in ()).throw(ConnectionRefusedError())):
            class _FakeCM:
                def __enter__(self): return self
                def __exit__(self, *a): return False
            rp = mv._wait_ready_ports(_FakeProc(), [51001, 51002], timeout=1.0, settle_sec=0.05)
        assert rp == [51001], f"expected partial ready [51001], got {rp}"

        # apply_ippure_info: unknown + isResidential=False -> datacenter
        n_unk = {"net_type": "unknown", "confidence": 30, "fraud_score": -1}
        mv.apply_ippure_info([n_unk], {"isResidential": False, "isBroadcast": True, "fraudScore": 22})
        assert n_unk["net_type"] == "datacenter" and n_unk["fraud_score"] == 22, n_unk

        # _is_residential_asn_ip: CDN/datacenter excluded, residential ASN matched + OpenASN + residential-asn-dataset
        class _FakeAsnReader:
            def __init__(self, m): self.m = m
            def get(self, ip): return {"autonomous_system_number": self.m[ip]} if ip in self.m else None
        class _FakeOpenAsnReader:
            def __init__(self, m): self.m = m
            def get(self, ip): return {"core_verdict": self.m[ip]} if ip in self.m else None
        fake_r = _FakeAsnReader({"211.72.35.1": 3462, "203.0.113.1": 16509, "198.51.100.5": 4230})
        fake_oa = _FakeOpenAsnReader({"198.51.100.10": "residential_isp", "198.51.100.11": "mobile", "211.72.35.1": "hosting", "198.51.100.12": "vpn", "198.51.100.13": "enterprise_gateway"})
        assert mv._is_residential_asn_ip("211.72.35.1", fake_r) is True
        assert mv._is_residential_asn_ip("203.0.113.1", fake_r) is False
        assert mv._is_residential_asn_ip("1.1.1.1", fake_r) is False
        assert mv._is_residential_asn_ip("198.51.100.10", None, fake_oa) is True
        assert mv._is_residential_asn_ip("198.51.100.11", None, fake_oa) is True
        assert mv._is_residential_asn_ip("211.72.35.1", fake_r, fake_oa) is False
        assert mv._is_residential_asn_ip("198.51.100.12", None, fake_oa) is False
        assert mv._is_residential_asn_ip("198.51.100.13", None, fake_oa) is False
        assert mv.openasn_lookup_verdict("::ffff:198.51.100.10", fake_oa) == "residential_isp"
        assert mv.openasn_lookup_verdict("::198.51.100.10", fake_oa) == ""
        assert mv.classify_network_type("198.51.100.10", "US", None, "", None, openasn_reader=fake_oa) == ("residential", 82)
        assert mv.classify_network_type("198.51.100.11", "US", None, "", None, openasn_reader=fake_oa) == ("mobile", 78)
        assert mv.classify_network_type("198.51.100.12", "US", None, "", None, openasn_reader=fake_oa) == ("datacenter", 82)
        with _tempfile.TemporaryDirectory() as td_asn:
            jp = os.path.join(td_asn, "residential-asns.json")
            with open(jp, "w", encoding="utf-8") as jf:
                json.dump({"countries": [{"asns": [{"asn": 4230}, {"asn": 174}, {"asn": 3356}]}]}, jf)
            loaded_extra = mv._load_extra_residential_asns(jp, force_reload=True)
            assert 4230 in loaded_extra and 174 not in loaded_extra and 3356 not in loaded_extra
            with _patch.object(mv, "_EXTRA_RES_ASNS_CACHE", loaded_extra):
                assert mv._is_residential_asn_ip("198.51.100.5", fake_r) is True

        # residential_state.json roundtrip + 6-miss eviction
        with _tempfile.TemporaryDirectory() as td:
            sp = os.path.join(td, "residential_state.json")
            res_sample = [{"server": "1.2.3.4", "port": 443, "proto": "vless", "outbound": {"type": "vless", "uuid": "u1"}, "exit_ip": "1.2.3.4", "country": "US", "is_native": True}]
            assert mv.update_residential_state(sp, res_sample) == 1
            st = mv.load_residential_state(sp)
            assert len(st) == 1 and next(iter(st.values()))["alive_count"] == 1
            for _ in range(5):
                assert mv.update_residential_state(sp, []) == 1
            assert mv.update_residential_state(sp, []) == 0  # 6th consecutive miss evicts

        # test_batch_nodes bisection fallback when batch size > BISECT_SPLIT_THRESHOLD (4) fails
        called_sizes = []
        items_10 = [(f"vless://u{i}@1.1.1.{i}:443", {"type": "vless"}, f"1.1.1.{i}", 443, "vless") for i in range(10)]
        def _fake_start(*args, **kwargs):
            called_sizes.append("start")
            raise RuntimeError("boom")
        with _patch.object(mv, "_mihomo_exe", return_value=__file__), \
             _patch.object(mv, "build_batch_test_config", side_effect=lambda obs, **kw: {"listeners": [{"port": 51000 + i, "proxy": f"node-{i}"} for i in range(len(obs))]}), \
             _patch.object(mv, "_start_mihomo", side_effect=_fake_start), \
             _patch.object(mv, "_stop_mihomo", return_value=None), \
             _patch.object(mv, "test_single_node", return_value=None):
            assert mv.test_batch_nodes(items_10) == []
        assert len(called_sizes) == 7, f"expected 1 root + 2 halves + 4 quarter batches (bisect down to <=4), got {len(called_sizes)}"

        # airport HTML OTP extraction (stub airport-only utils/logger so test_parsers stays dependency-free)
        import types as _types
        _sub_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "airport", "subscribe")
        _fake_utils = _types.ModuleType("utils")
        _fake_utils.USER_AGENT = "test"
        _fake_utils.CTX = None
        _fake_utils.random_chars = lambda length=8, punctuation=False: "a" * length
        _fake_logger = _types.ModuleType("logger")
        _fake_logger.logger = _types.SimpleNamespace(error=lambda *a, **kw: None, warning=lambda *a, **kw: None, info=lambda *a, **kw: None, debug=lambda *a, **kw: None)
        with _patch.dict(sys.modules, {"utils": _fake_utils, "logger": _fake_logger}):
            if _sub_dir not in sys.path:
                sys.path.insert(0, _sub_dir)
            import mailtm as _mailtm
        html_mail = "<html><style>body{color:#18181b;}</style><body><p>请使用以下验证码完成验证：<b>482913</b>，有效期 5 分钟。</p></body></html>"
        tm = _mailtm.TemporaryMail()
        got_otp = (
            tm.extract_mask(html_mail)
            or tm.extract_mask(html_mail, r"(?:验证码|code|OTP|verify)[^\d]{0,24}([0-9]{6})(?!\d)")
            or tm.extract_mask(html_mail, r"(?<![#\d])([0-9]{6})(?!\d)")
        )
        assert got_otp == "482913", f"HTML OTP extraction failed: {got_otp!r}"

        print("  ✅ 阶段7 全部断言通过 (多源 / unknown修正 / 离线ASN预标 / 家宽记忆池 / 64批二分 / HTML验证码)")
    except AssertionError as e:
        FAIL.append(f"[PHASE7] {e}")

    # 阶段8: 10 分片并发流水线 (prepare -> probe -> merge) 端到端数据往返模拟
    print()
    print("=" * 70)
    print("阶段8: 分片流水线往返模拟")
    print("=" * 70)
    try:
        assert mv.SPEED_PROBE_WORKERS == 16
        with _tempfile.TemporaryDirectory() as td:
            sh_dir = os.path.join(td, "shards")
            rs_dir = os.path.join(td, "results")
            fake_uris = [
                "vless://11111111-1111-1111-1111-111111111111@1.1.1.1:443?security=tls&sni=a.example.com#n1",
                "vless://22222222-2222-2222-2222-222222222222@2.2.2.2:443?security=tls&sni=b.example.com#n2",
                "vless://11111111-1111-1111-1111-111111111111@1.1.1.1:443?security=tls&sni=a.example.com#dup-n1",
            ]
            with _patch.object(mv, "fetch_raw_nodes", return_value=fake_uris), \
                 _patch.object(mv, "OUTPUT_DIR", os.path.join(td, "out")), \
                 _patch.object(mv, "RESIDENTIAL_STATE_PATH", os.path.join(td, "out", "residential_state.json")), \
                 _patch.object(mv, "load_residential_state", return_value={}):
                mv.RAW_SOURCE_MAP = {u: "https://example.com/sub.txt" for u in fake_uris}
                mv.run_stage_prepare(shard_count=2, shard_dir=sh_dir)
            meta = mv._read_json_gz(os.path.join(sh_dir, "meta.json.gz"))
            assert meta["deduped_count"] == 2 and len(meta["dedup_extra"]) == 1, meta

            def _fake_live(cands, **kw):
                return [{
                    "raw": it[0], "outbound": it[1], "server": it[2], "port": it[3], "proto": it[4],
                    "alive": True, "is_stalled": False, "mitm_risk": False, "udp_ok": True, "dns_ok": True,
                    "latency_ms": 50, "exit_ip": it[2], "speed_bps": 5_000_000,
                } for it in cands]

            for si in range(2):
                out_p = os.path.join(rs_dir, f"probe-result-{si}", f"result-{si}.json.gz")
                with _patch.object(mv, "setup_environment", return_value=None), \
                     _patch.object(mv, "prefilter_candidates", side_effect=lambda c, **kw: c), \
                     _patch.object(mv, "run_liveness_test", side_effect=_fake_live), \
                     _patch.object(mv, "_enrich_shard_alive", return_value={"shard_ippure_targets": 0, "shard_speed_targets": 0, "shard_speed_ok": 0}):
                    mv.run_stage_probe(si, sh_dir, out_p)
                assert os.path.isfile(out_p) and os.path.isfile(out_p + ".meta.json")

            seen_merged = {"n": 0}
            def _fake_cls(results, deadline_ts=None):
                seen_merged["n"] = len(results)
                return [], [], []
            with _patch.object(mv, "setup_environment", return_value=None), \
                 _patch.object(mv, "OUTPUT_DIR", os.path.join(td, "out")), \
                 _patch.object(mv, "RESIDENTIAL_STATE_PATH", os.path.join(td, "out", "residential_state.json")), \
                 _patch.object(mv, "chain_retest", side_effect=lambda r: r), \
                 _patch.object(mv, "classify_and_export", side_effect=_fake_cls):
                aborted = False
                try:
                    mv.run_stage_merge(sh_dir, rs_dir)
                except RuntimeError as _re_msg:
                    aborted = "无存活节点" in str(_re_msg)
                assert aborted is True, "empty classify must abort loudly"
            st_p = os.path.join(td, "out", "last_run_status.json")
            assert os.path.isfile(st_p) and _json.load(open(st_p, encoding="utf-8"))["status"] == "aborted_no_alive"
            assert seen_merged["n"] == 3, f"expected 2 alive + 1 backfilled dup = 3, got {seen_merged['n']}"

        # classify_and_export reuses shard-computed IPPure & speed results without re-probing
        pre_res = [{
            "raw": "vless://33333333-3333-3333-3333-333333333333@198.51.100.1:443?security=tls&sni=r.example.com#res",
            "outbound": {"type": "vless", "uuid": "33333333-3333-3333-3333-333333333333", "server": "198.51.100.1", "server_port": 443, "tls": {"enabled": True, "server_name": "r.example.com"}},
            "server": "198.51.100.1", "port": 443, "proto": "vless",
            "alive": True, "is_stalled": False, "mitm_risk": False, "udp_ok": True, "dns_ok": True,
            "latency_ms": 120, "exit_ip": "198.51.100.1", "speed_bps": 1_000_000,
            "country": "TW", "asn": 3462, "org": "HiNet", "net_type": "residential", "confidence": 90,
            "ippure_checked": True, "ippure_is_residential": True, "ippure_is_broadcast": False, "is_native": True,
            "fraud_score": 15, "speed_mbps": 55.5, "speed_probed": True, "speed_probe_failed": False,
        }]
        with _patch.object(mv, "probe_nodes_ippure", side_effect=AssertionError("must not re-run IPPure")), \
             _patch.object(mv, "probe_top_nodes_speed", side_effect=AssertionError("must not re-run speed probe")), \
             _patch.object(mv, "probe_residential_ai_unlock", return_value=None):
            u_out, r_out, _ = mv.classify_and_export(pre_res)
        assert len(u_out) == 1 and len(r_out) == 1 and r_out[0]["speed_mbps"] == 55.5 and r_out[0]["fraud_score"] == 15
        print("  ✅ 阶段8 全部断言通过 (prepare 均分 / probe 压缩输出 / merge 汇总+精确回填+复用分片结果)")
    except AssertionError as e:
        FAIL.append(f"[PHASE8] {e}")

    print()
    print("=" * 70)
    print("阶段9: 双内核输出 (Mihomo url-test + Concord smart 零告警) 与 Top 100 链式家宽回归")
    print("=" * 70)
    try:
        # 1) Concord 全量配置: 无告警键 + smart 组
        c_cfg = mv.build_clash_config([
            {"name": "🇭🇰 中国香港 01", "type": "ss", "server": "1.1.1.1", "port": 443},
            {"name": "🇺🇸 美国 01", "type": "vless", "server": "2.2.2.2", "port": 443},
        ], concord=True)
        for bad_k in ("external-controller", "external-ui", "external-ui-url"):
            assert bad_k not in c_cfg, f"Concord 不应包含 {bad_k}"
        assert "auto-redirect" not in c_cfg["tun"] and "stack" not in c_cfg["tun"]
        assert all("path-in-bundle" not in v for v in c_cfg["rule-providers"].values())
        c_groups = {g["name"]: g for g in c_cfg["proxy-groups"]}
        assert c_groups["智能选择"]["type"] == "smart" and c_groups["香港-智能选择"]["type"] == "smart"

        # 2) 纯净家宽导出: Mihomo & Concord 均不含 dialer-proxy、前置组或普通前置节点
        res_sample = [{"name": "🇺🇸 美国 01 (家宽·GPT)", "type": "vless", "server": "3.3.3.3", "port": 443}]
        rm_cfg = mv.build_clash_config(res_sample, concord=False)
        rc_cfg = mv.build_clash_config(res_sample, concord=True)
        for cfg_chk in (rm_cfg, rc_cfg):
            g_names = {g["name"] for g in cfg_chk["proxy-groups"]}
            assert "前置" not in g_names and "家宽落地" not in g_names and "家宽节点" in g_names
            assert all("dialer-proxy" not in p for p in cfg_chk["proxies"])
        assert "external-controller" not in rc_cfg and "auto-redirect" not in rc_cfg["tun"]
        print("  ✅ 阶段9 全部断言通过 (Concord 零告警 smart / 纯净家宽无链式前置)")
    except AssertionError as e:
        FAIL.append(f"[PHASE9] {e}")

    print()
    print("=" * 70)
    print("阶段10: AIsouler/MyClash Lite 模板快照加载、参数继承与规则目标门禁")
    print("=" * 70)
    try:
        meta_path = os.path.join(mv.MYCLASH_TEMPLATE_DIR, "sync_meta.json")
        with open(meta_path, "r", encoding="utf-8") as mf:
            meta = _json.load(mf)
        assert meta.get("repo") == "AIsouler/MyClash" and len(meta.get("commit_sha", "")) >= 7

        m_tpl = mv._load_myclash_template(concord=False)
        c_tpl = mv._load_myclash_template(concord=True)
        assert len(m_tpl["direct_proxies"]) == 5 and len(c_tpl["direct_proxies"]) == 5
        assert m_tpl["group_base"]["url"] == "https://captive.apple.com"
        assert m_tpl["auto_params"]["tolerance"] == 30 and c_tpl["auto_params"]["tolerance"] == 30

        m_cfg = mv.build_clash_config([{"name": "🇭🇰 中国香港 01", "type": "ss", "server": "1.1.1.1", "port": 443}], concord=False)
        m_groups = {g["name"]: g for g in m_cfg["proxy-groups"]}
        assert m_cfg["tun"]["stack"] == "mips" and m_cfg["tun"]["congestion-controller"] == "bbr3"
        assert m_groups["自动选择"]["url"] == "https://captive.apple.com" and m_groups["自动选择"]["tolerance"] == 30
        assert "rule-set:douyin" not in (m_cfg["dns"].get("nameserver-policy") or {})
        assert "+.mcdn.bilivideo.com" not in (m_cfg.get("hosts") or {})
        assert "proxy-providers" not in m_cfg and "group_common_auto" not in m_cfg

        c_cfg10 = mv.build_clash_config([{"name": "🇺🇸 美国 01", "type": "vless", "server": "2.2.2.2", "port": 443}], concord=True)
        c_groups10 = {g["name"]: g for g in c_cfg10["proxy-groups"]}
        assert c_groups10["智能选择"]["type"] == "smart" and c_groups10["智能选择"]["tolerance"] == 30
        assert "stack" not in c_cfg10["tun"] and "auto-redirect" not in c_cfg10["tun"]
        assert "external-controller" not in c_cfg10 and "proxy-providers" not in c_cfg10

        dns_rewritten = mv._rewrite_dns_exit_group({"nameserver": ["1.1.1.1#默认代理", "https://dns.google/dns-query#默认代理"]}, "家宽落地")
        assert all("#家宽落地" in ns for ns in dns_rewritten["nameserver"])

        # 规则目标门禁: 非法目标必须被拦截
        import base64 as _b64_10, yaml as _yaml_10
        bad_cfg = mv.build_clash_config([{"name": "🇭🇰 中国香港 01", "type": "ss", "server": "1.1.1.1", "port": 443}], concord=False)
        bad_cfg["rules"] = ["RULE-SET,ai,NonExistentUpstreamGroup", "MATCH,漏网之鱼"]
        with _tempfile.TemporaryDirectory() as td10:
            with open(os.path.join(td10, "v2ray.txt"), "w", encoding="utf-8") as vf:
                vf.write(_b64_10.b64encode(b"ss://YWVzLTI1Ni1nY206cHc=@1.1.1.1:443#HK").decode())
            with open(os.path.join(td10, "clash.yaml"), "w", encoding="utf-8") as cf:
                _yaml_10.safe_dump(bad_cfg, cf, allow_unicode=True)
            r_errs = mv.verify_output_artifacts(td10)
        assert any("NonExistentUpstreamGroup" in e for e in r_errs), f"expected dangling rule target error, got: {r_errs}"

        print("  ✅ 阶段10 全部断言通过 (MyClash Lite 快照加载 / mips+bbr3 / tolerance=30 / 规则目标门禁)")
    except (AssertionError, FileNotFoundError, ValueError) as e:
        FAIL.append(f"[PHASE10] {e}")

    print()
    print("=" * 70)
    print("阶段11: TG 新鲜节点优先队列 (tg-fresh.txt.gz) 与回滚开关回归")
    print("=" * 70)
    try:
        import gzip as _gz11
        u_hot = "vless://aaaa1111-1111-1111-1111-111111111111@198.51.100.10:443?security=tls&sni=h.example.com#hot"
        u_tg1 = "vless://bbbb1111-1111-1111-1111-111111111111@198.51.100.11:443?security=tls&sni=t1.example.com#tg1"
        u_tg2 = "trojan://pw123@198.51.100.12:443?sni=t2.example.com#tg2"
        u_rest = "vless://cccc1111-1111-1111-1111-111111111111@198.51.100.13:443?security=tls&sni=r.example.com#rest"
        with _tempfile.TemporaryDirectory() as td11:
            with _gz11.open(os.path.join(td11, "tg-fresh.txt.gz"), "wt", encoding="utf-8") as gf:
                gf.write(u_tg1 + "\n" + u_tg2 + "\n")
            with _gz11.open(os.path.join(td11, "clean-high-signal.txt.gz"), "wt", encoding="utf-8") as gf:
                gf.write(u_tg1 + "\n" + u_hot + "\n" + u_rest + "\n")
            with _patch.dict(os.environ, {"FREESUB_COLLECTOR_DIR": td11, "FREESUB_ENABLE_VPNGATE": "0", "FREESUB_AIRPORT_POOL_RELEASE": "0"}), \
                 _patch.object(mv, "BASEDIR", td11), \
                 _patch.object(mv, "OUTPUT_DIR", td11), \
                 _patch.object(mv, "SOURCE_URLS", [
                     "https://github.com/krisxu23/FreeProxy-sub/releases/download/collector-state/tg-fresh.txt.gz",
                     "https://github.com/krisxu23/FreeProxy-sub/releases/download/collector-state/clean-high-signal.txt.gz",
                 ]), \
                 _patch.object(mv, "SOURCE_DIRECTORY_URLS", []), \
                 _patch.object(mv, "_get_airport_source_urls", return_value=[]), \
                 _patch.object(mv, "FREESUB_ENABLE_VPNGATE", False), \
                 _patch.object(mv, "http_get", side_effect=AssertionError("must read local tg-fresh")):
                got11 = mv.fetch_raw_nodes()
            assert mv.RAW_SOURCE_MAP[u_tg1] == "collector://tg-fresh.txt.gz", f"tg provenance lost: {mv.RAW_SOURCE_MAP[u_tg1]}"
            assert u_tg1 in mv.TG_FRESH_RAW_URIS and u_tg2 in mv.TG_FRESH_RAW_URIS
            assert len(got11) == 4

        cands11, key_map11, seen11 = [], {}, {}
        for u in (u_rest, u_tg1, u_tg2, u_hot):
            ob, srv, pt, pr = mv.parse_node_uri(u)
            k = ((srv or "").lower(), pt, pr, mv.cred_fingerprint(ob, pr))
            cands11.append((u, ob, srv, pt, pr))
            key_map11[u] = k
            seen11[k] = {"a", "b"} if u == u_hot else {"a"}

        with _patch.dict(os.environ, {"FREESUB_TG_EXPAND": "1"}):
            ord_on, prio_on = mv._queue_summary_tiers(cands11, key_map11, set(), set(), seen11)
        assert [x[0] for x in ord_on[:3]] == [u_hot, u_tg1, u_tg2] or [x[0] for x in ord_on[:3]] == [u_hot, u_tg2, u_tg1], [x[0] for x in ord_on]
        assert ord_on[-1][0] == u_rest and u_tg1 in prio_on and u_tg2 in prio_on and u_rest not in prio_on

        with _patch.dict(os.environ, {"FREESUB_TG_EXPAND": "0"}):
            _, prio_off = mv._queue_summary_tiers(cands11, key_map11, set(), set(), seen11)
        assert u_tg1 not in prio_off and u_hot in prio_off
        assert mv._is_tg_fresh_source("collector://tg-fresh.txt.gz") is True
        assert mv._is_tg_fresh_source("collector://hot.txt.gz") is False

        print("  ✅ 阶段11 全部断言通过 (tg-fresh 溯源 / 协议交错优先队列 / FREESUB_TG_EXPAND=0 回滚)")
    except AssertionError as e:
        FAIL.append(f"[PHASE11] {e}")

    print()
    print("=" * 70)
    print("阶段12: 审计修复回归 (SSRF / TLS / FullLoader / CRLF 注入 / VLESS 明文 / 脱敏 / CI 路径)")
    print("=" * 70)
    try:
        # 1) main_v2 SSRF 防护 + VLESS 明文拦截
        for bad_u in ("file:///etc/passwd", "http://127.0.0.1/sub", "http://169.254.169.254/latest/meta-data/", "https://localhost/sub", "https://user:pw@example.com/sub"):
            assert mv._is_safe_public_url(bad_u) is False, f"SSRF must block {bad_u}"
        ok_vless, _, rsn_vless = mv.assess_node_security({"type": "vless", "tls": {"enabled": False}}, "vless")
        assert ok_vless is False and "plaintext" in rsn_vless, (ok_vless, rsn_vless)
        ok_vless_tls, _, _ = mv.assess_node_security({"type": "vless", "tls": {"enabled": True}}, "vless")
        assert ok_vless_tls is True

        # 1b) _enrich_shard_alive 缺内核必须硬失败 (P0-4)
        raised_missing_kernel = False
        with _patch.object(mv, "_mihomo_exe", return_value=os.path.join(os.path.dirname(__file__), "__missing_kernel__")):
            try:
                mv._enrich_shard_alive([{"raw": "vless://x"}], 0)
            except RuntimeError:
                raised_missing_kernel = True
        assert raised_missing_kernel is True, "missing kernel must raise RuntimeError"

        # 2) airport 静态安全检查 (无 CERT_NONE / 无 FullLoader)
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        for rel in ("airport/subscribe/utils.py", "airport/subscribe/clash.py"):
            txt = open(os.path.join(repo_root, rel), encoding="utf-8").read()
            assert "CERT_NONE" not in txt, f"CERT_NONE left in {rel}"
        ap_txt = open(os.path.join(repo_root, "airport/subscribe/airport.py"), encoding="utf-8").read()
        assert "Loader=yaml.FullLoader" not in ap_txt and "yaml.SafeLoader.add_constructor" not in ap_txt and "yaml.FullLoader.add_constructor" not in ap_txt

        # 3) subconverter CRLF 注入拦截 + utils.hide 脱敏 (轻量加载，无第三方依赖)
        import types as _types12
        _sub12 = os.path.join(repo_root, "airport", "subscribe")
        _fu = _types12.ModuleType("utils")
        _fu.is_number = lambda s: s.isdigit()
        _fu.chmod = lambda p: None
        _fu.cmd = lambda args: (True, "")
        _fl = _types12.ModuleType("logger")
        _fl.logger = _types12.SimpleNamespace(error=lambda *a, **kw: None, info=lambda *a, **kw: None)
        with _patch.dict(sys.modules, {"utils": _fu, "logger": _fl}):
            if _sub12 not in sys.path:
                sys.path.insert(0, _sub12)
            import subconverter as _sc12
            with _tempfile.TemporaryDirectory() as td12:
                ini = os.path.join(td12, "generate.ini")
                assert _sc12.generate_conf(ini, "art", "https://example.com/sub\r\npath=/etc/passwd", "out.yaml", "clash") is False
                assert _sc12.generate_conf(ini, "bad[name]", "https://example.com/sub", "out.yaml", "clash") is False
                assert _sc12.generate_conf(ini, "art", "file:///etc/passwd", "out.yaml", "clash") is False
                assert _sc12.generate_conf(ini, "art", "https://example.com/sub", "../evil.yaml", "clash") is False
                assert _sc12.generate_conf(ini, "art", "https://example.com/sub", "out.yaml", "clash") is True

        # 4) utils.hide 正则语义核对 + airport urlvalidator DNS SSRF
        utils_txt = open(os.path.join(repo_root, "airport/subscribe/utils.py"), encoding="utf-8").read()
        assert 'url[:-7] + "*" * 7' not in utils_txt and "_SafeRedirectHandler" in utils_txt and "len(seg) >= 6" in utils_txt
        uv_dir = os.path.join(repo_root, "airport", "subscribe")
        if uv_dir not in sys.path:
            sys.path.insert(0, uv_dir)
        import urlvalidator as _uv12
        for bad_au in ("http://127.0.0.1/sub", "http://169.254.169.254/sub", "https://[::ffff:127.0.0.1]/sub", "https://localhost/sub", "https://user:pw@example.com/sub"):
            assert _uv12.is_safe_public_url(bad_au) is False, f"urlvalidator must block {bad_au}"

        # 5) sync-myclash.yml & update.yml 健壮性 (scripts/requirements.txt + rebase --abort + push 重试)
        sm_txt = open(os.path.join(repo_root, ".github/workflows/sync-myclash.yml"), encoding="utf-8").read()
        assert "scripts/requirements.txt" in sm_txt and "-r requirements.txt" not in sm_txt and "rebase --abort" in sm_txt
        up_txt = open(os.path.join(repo_root, ".github/workflows/update.yml"), encoding="utf-8").read()
        assert "rebase --abort" in up_txt and "git merge --no-edit" not in up_txt and "PUSHED=1" in up_txt
        gi_txt = open(os.path.join(repo_root, ".gitignore"), encoding="utf-8").read()
        assert "output/last_run_status.json" in gi_txt.splitlines()
        assert "':!output/last_run_status.json'" not in up_txt and "output/last_run_status.json" in up_txt
        for dirpath, _, fnames in os.walk(os.path.join(repo_root, "airport", "subscribe")):
            for fn in fnames:
                if not fn.endswith(".py"):
                    continue
                for line in open(os.path.join(dirpath, fn), encoding="utf-8"):
                    stripped = line.lstrip()
                    if stripped.startswith("#"):
                        continue
                    assert "urllib.request.urlopen(" not in line, f"raw urlopen left in {fn}: {stripped[:80]}"

        # 6) airport.yml + GitHubService.cs 镜像收敛 + main_v2 重定向与真取消预算
        ay_txt = open(os.path.join(repo_root, ".github/workflows/airport.yml"), encoding="utf-8").read()
        assert "github.event.schedule" not in ay_txt and "git add output/airport-pool/" not in ay_txt
        assert "gh release upload airport-pool" in ay_txt
        gh_cs = open(os.path.join(repo_root, "collector/core/GitHubService.cs"), encoding="utf-8").read()
        assert "ghfast.top" not in gh_cs and "gh-proxy.com" not in gh_cs and "cdn.jsdelivr.net" in gh_cs
        mv_txt = open(os.path.join(repo_root, "scripts/main_v2.py"), encoding="utf-8").read()
        assert "cancel_futures=True" in mv_txt and "corrupt_shards" in mv_txt and "last_run_status.json" in mv_txt

        print("  ✅ 阶段12 全部断言通过 (SSRF / VLESS明文 / 无CERT_NONE / 无FullLoader / CRLF拦截 / 脱敏 / CI门禁)")
    except AssertionError as e:
        FAIL.append(f"[PHASE12] {e}")

    print()
    print("=" * 70)
    print("阶段13: 第二轮复审修复回归 (R2-01 链式失败退出家宽 / R2-02 状态回读 / R2-03 预算传递 / R2-04 缺片容错)")
    print("=" * 70)
    try:
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

        # R2-01: _chain_failed 家宽节点必须降级普通区, 不得进入 residential 及家宽产物
        cf_raw = "vless://33333333-3333-3333-3333-333333333333@198.51.100.1:443?security=tls&sni=r.example.com#chainfail"
        cf_node = {
            "raw": cf_raw,
            "outbound": {"type": "vless", "uuid": "33333333-3333-3333-3333-333333333333", "server": "198.51.100.1", "server_port": 443, "tls": {"enabled": True, "server_name": "r.example.com"}},
            "server": "198.51.100.1", "port": 443, "proto": "vless",
            "alive": True, "is_stalled": False, "mitm_risk": False, "udp_ok": True, "dns_ok": True,
            "latency_ms": 120, "exit_ip": "198.51.100.1", "speed_bps": 1_000_000,
            "country": "TW", "asn": 3462, "org": "HiNet", "net_type": "residential", "confidence": 90,
            "ippure_checked": True, "ippure_is_residential": True, "ippure_is_broadcast": False, "is_native": True,
            "fraud_score": 15, "speed_mbps": 55.5, "speed_probed": True, "speed_probe_failed": False,
            "_chain_failed": True,
        }
        with _patch.object(mv, "probe_nodes_ippure", side_effect=AssertionError("must not re-run IPPure")), \
             _patch.object(mv, "probe_top_nodes_speed", side_effect=AssertionError("must not re-run speed probe")), \
             _patch.object(mv, "probe_residential_ai_unlock", return_value=None):
            cf_unique, cf_res, cf_non = mv.classify_and_export([cf_node], deadline_ts=None)
        assert len(cf_unique) == 1 and len(cf_res) == 0 and len(cf_non) == 1, (len(cf_unique), len(cf_res), len(cf_non))
        assert cf_unique[0]["net_type"] == "datacenter" and cf_unique[0].get("chain_failed") is True
        # IPPure 二段即使返回 isResidential=True 也不得把 chain_failed 节点晋升回家宽
        mv.apply_ippure_info([cf_unique[0]], {"isResidential": True, "isBroadcast": False, "fraudScore": 5, "countryCode": "TW", "ip": "198.51.100.1"})
        assert cf_unique[0]["net_type"] == "datacenter", "IPPure must not promote chain_failed node back to residential"
        with _tempfile.TemporaryDirectory() as td13:
            out13 = os.path.join(td13, "out")
            with _patch.object(mv, "OUTPUT_DIR", out13), \
                 _patch.object(mv, "COUNTRY_DIR", os.path.join(out13, "by-country")), \
                 _patch.object(mv, "RESIDENTIAL_COUNTRY_DIR", os.path.join(out13, "residential-by-country")), \
                 _patch.object(mv, "AIRPORT_COUNTRY_DIR", os.path.join(out13, "airport-by-country")), \
                 _patch.object(mv, "VPNGATE_STATE_PATH", os.path.join(out13, "vpngate_state.json")):
                mv.export_all(cf_unique, cf_res, cf_non)
            for res_fn in ("residential-clash.yaml", "residential-mihomo.yaml", "residential-concord.yaml"):
                assert not os.path.exists(os.path.join(out13, res_fn)), f"chain_failed node leaked into {res_fn}"
            res_txt_p = os.path.join(out13, "residential.txt")
            if os.path.exists(res_txt_p):
                assert mv.base64.b64decode(open(res_txt_p, encoding="utf-8").read()).decode().strip() == ""
            assert os.path.exists(os.path.join(out13, "v2ray.txt")) and os.path.exists(os.path.join(out13, "clash.yaml"))

        # R2-02: airport.yml merge 前回读全部 5 个跨轮状态文件
        ay_txt = open(os.path.join(repo_root, ".github/workflows/airport.yml"), encoding="utf-8").read()
        for state_f in ("transient-failures.json", "subscribes.txt", "valid-domains.txt", "domains.txt", "blocked-domains.txt"):
            assert state_f in ay_txt, f"airport.yml missing Release restore for {state_f}"
        assert 'gh release download airport-pool -p "$f"' in ay_txt

        # R2-03: 单机 main() 必须把 deadline_ts 传给 classify_and_export
        mv_txt = open(os.path.join(repo_root, "scripts/main_v2.py"), encoding="utf-8").read()
        assert "classify_and_export(test_results, deadline_ts=deadline_ts)" in mv_txt
        assert "classify_and_export(test_results)" not in mv_txt

        # R2-04: merge 条件容忍分片 failure + merge_shards 缺片/损坏计数并继续
        assert "needs.collect-shard.result == 'success' || needs.collect-shard.result == 'failure'" in ay_txt
        assert "merge-notes.txt" in ay_txt and "--shard-count 4" in ay_txt
        ms_txt = open(os.path.join(repo_root, "airport/subscribe/merge_shards.py"), encoding="utf-8").read()
        assert "--shard-count" in ms_txt and "merge-report.json" in ms_txt and "merge-notes.txt" in ms_txt

        _sub13 = os.path.join(repo_root, "airport", "subscribe")
        if _sub13 not in sys.path:
            sys.path.insert(0, _sub13)
        import merge_shards as _ms13
        with _tempfile.TemporaryDirectory() as td13m:
            repo13 = os.path.join(td13m, "repo")
            data13 = os.path.join(td13m, "data")
            out13m = os.path.join(repo13, "output", "airport-pool")
            os.makedirs(out13m, exist_ok=True)
            os.makedirs(data13, exist_ok=True)
            open(os.path.join(out13m, "subscribes.txt"), "w", encoding="utf-8").write("https://old.example.com/sub\n")
            shards13 = os.path.join(td13m, "shards")
            d0 = os.path.join(shards13, "shard-0"); os.makedirs(d0)
            open(os.path.join(d0, "subscribes.txt"), "w", encoding="utf-8").write("https://new0.example.com/sub\n")
            open(os.path.join(d0, "valid-domains.txt"), "w", encoding="utf-8").write("new0.example.com\n")
            # shard-1 缺失
            d2 = os.path.join(shards13, "shard-2"); os.makedirs(d2)
            open(os.path.join(d2, "subscribes.txt"), "wb").write(b"\xff\xfe\x00bad")
            d3 = os.path.join(shards13, "shard-3"); os.makedirs(d3)
            open(os.path.join(d3, "subscribes.txt"), "w", encoding="utf-8").write("https://new3.example.com/sub\n")
            # discovered-domains artifact 目录 (非 shard-N) 的增量文件也必须被合并
            dd = os.path.join(shards13, "discovered"); os.makedirs(dd)
            open(os.path.join(dd, "domains.txt"), "w", encoding="utf-8").write("discovered.example.com\n")
            open(os.path.join(dd, "subscribes-extra.txt"), "w", encoding="utf-8").write("https://extra.example.com/sub\n")
            with _patch.object(_ms13, "REPO_ROOT", repo13), \
                 _patch.object(_ms13, "DATA_BASE", data13), \
                 _patch.object(sys, "argv", ["merge_shards.py", "--shards-dir", shards13, "--shard-count", "4", "--skip-health-check", "--no-push"]):
                _ms13.main()
            report13 = _json.load(open(os.path.join(out13m, "merge-report.json"), encoding="utf-8"))
            assert report13["missing_shards"] == [1] and report13["corrupt_shards"] == [2] and report13["partial_shards"] is True, report13
            notes13 = open(os.path.join(out13m, "merge-notes.txt"), encoding="utf-8").read()
            assert "缺失 shard 1" in notes13 and "损坏 shard 2" in notes13
            subs13 = open(os.path.join(out13m, "subscribes.txt"), encoding="utf-8").read().split()
            assert "https://old.example.com/sub" in subs13 and "https://new0.example.com/sub" in subs13 and "https://new3.example.com/sub" in subs13
            assert "https://extra.example.com/sub" in subs13
            doms13 = open(os.path.join(out13m, "domains.txt"), encoding="utf-8").read()
            assert "discovered.example.com" in doms13

        print("  ✅ 阶段13 全部断言通过 (R2-01 家宽退出 / R2-02 状态回读 / R2-03 deadline 传递 / R2-04 缺片容错)")
    except AssertionError as e:
        FAIL.append(f"[PHASE13] {e}")

    print()
    print("=" * 70)
    if FAIL:
        print(f"共 {len(FAIL)} 项失败:")
        for f in FAIL:
            print(f"  - {f}")
        sys.exit(1)
    else:
        print("全部测试通过 ✅")


if __name__ == "__main__":
    run_test()
