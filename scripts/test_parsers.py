#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""单元自测: 全协议解析器 + Mihomo -t 配置合法性 + VPN Gate 安全消毒 + 链式家宽分类"""
import os, sys, json

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import main_v2 as mv
import vpngate_source as vgs

BASEDIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MH = mv._mihomo_exe()  # 与 main_v2 运行时同一内核 (Concord)


def _kernel_check_config(exe, home_dir, cfg_path):
    """用生产内核 Concord 校验配置: 优先 -t, 不支持时回退 run 短时启动探测。"""
    import subprocess
    try:
        r = subprocess.run([exe, "-d", home_dir, "-t", "-f", cfg_path], capture_output=True, text=True, timeout=15)
    except subprocess.TimeoutExpired:
        return False, "concord -t timeout"
    if r.returncode == 0:
        return True, ""
    out = (r.stderr or r.stdout or "").strip()
    low = out.lower()
    if any(k in low for k in ("unexpected argument", "unknown argument", "unrecognized", "usage:")):
        proc = subprocess.Popen([exe, "run", "-d", home_dir, "-f", cfg_path], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            proc.wait(timeout=3)
            err = (proc.stderr.read() if proc.stderr else "") or (proc.stdout.read() if proc.stdout else "")
            if proc.returncode == 0:
                return True, ""
            return False, (err or f"rc={proc.returncode}").strip()[-200:]
        except subprocess.TimeoutExpired:
            proc.kill()
            try:
                proc.wait(timeout=3)
            except Exception:
                pass
            return True, ""
    return False, out[-200:]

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

def _phase18():
    print()
    print("=" * 70)
    print("阶段18: 2026-12-29 复审 scripts/ 修复回归 (FREE-35/36/37/41)")
    print("=" * 70)
    try:
        from unittest.mock import patch as _patch18
        import tempfile as _tempfile18
        import time as _time18
        import gzip as _gz18
        import base64 as _b64_18
        import threading as _th18
        import http.server as _hs18
        import types as _types18
        import struct as _struct18
        import contextlib as _ctx18
        import shutil as _sh18
        import yaml as _yaml18
        import requests as _req18

        # ---------- FREE-35-N01/N04/N05/N07/N08 + FREE-41-N04/N05 ----------
        _cs18 = "https://github.com/krisxu23/FreeProxy-sub/releases/download/collector-state/clean-high-signal.txt.gz"
        assert mv._is_collector_state_url(_cs18) is True
        for _u18 in (
            "https://raw.githubusercontent.com/evil/repo/main/releases/download/collector-state/x.gz",
            "https://cdn.jsdelivr.net/gh/evil/repo@main/releases/download/collector-state/x.gz",
            "https://github.com/other/repo/releases/download/collector-state/x.gz",
            "https://github.com/krisxu23/FreeProxy-sub/releases/download/collector-state/evil.txt.gz",
            "http://github.com/krisxu23/FreeProxy-sub/releases/download/collector-state/clean-high-signal.txt.gz",
            "https://evil.example.com/releases/download/collector-state/x.gz",
        ):
            assert mv._is_collector_state_url(_u18) is False, _u18
        try:
            mv._gunzip_limited(b"hello")
            raise AssertionError("non-gzip must raise")
        except ValueError:
            pass
        try:
            mv._gunzip_limited(b"")
            raise AssertionError("empty gzip must raise")
        except ValueError:
            pass
        _tr18 = _gz18.compress(b"hello world" * 100)
        try:
            mv._gunzip_limited(_tr18[:len(_tr18) // 2])
            raise AssertionError("truncated gzip must raise")
        except ValueError:
            pass
        assert mv._gunzip_limited(_gz18.compress(b"AAA") + _gz18.compress(b"BBB")) == b"AAABBB"
        class _R18Plain:
            content = b"vless://u@a.com:443?security=tls#n"
            text = "vless://u@a.com:443?security=tls#n"
        assert mv._response_body_text(_R18Plain(), "https://example.com/a.txt.gz") == _R18Plain.text
        class _R18Gz:
            content = _gz18.compress(b"hello")
            text = "hello"
        assert mv._response_body_text(_R18Gz(), "https://example.com/a.txt.gz") == "hello"
        class _R18NoSock:
            raw = None
            closed = False
            def close(self):
                self.closed = True
        _r18_ns = _R18NoSock()
        try:
            mv._assert_public_peer(_r18_ns, "https://x")
            raise AssertionError("missing peer must fail closed")
        except ValueError:
            pass
        assert _r18_ns.closed is True

        # P0: 302 空体响应 raw._connection=None 时使用连接阶段记录的对端 IP
        _p0_host = "p0-redirect.example"
        _p0_url = f"https://{_p0_host}/release.zip"
        _p0_redir = f"https://{_p0_host}/redirect"
        class _P0Sock:
            def getpeername(self):
                return ("93.184.216.34", 443)
        class _P0Conn:
            host = _p0_host
            port = 443
            proxy = None
        class _P0Raw:
            _connection = None
            def __init__(self, body=b""):
                self._body = body
            def read1(self, n, decode_content=True):
                b, self._body = self._body, b""
                return b
        class _P0Resp:
            def __init__(self, status, headers=None, body=b""):
                self.status_code = status
                self.headers = headers or {}
                self.raw = _P0Raw(body)
                self.content = b""
                self.closed = False
            def close(self):
                self.closed = True
        class _P0Sess:
            def __init__(self):
                self.calls = 0
            def get(self, url, **kwargs):
                self.calls += 1
                if self.calls == 1:
                    return _P0Resp(302, {"Location": _p0_url})
                return _P0Resp(200, {}, b"payload")
        with _patch18.object(mv, "_PEER_RECORD", _types18.SimpleNamespace()),              _patch18.object(mv, "_is_safe_public_url", return_value=True),              _patch18.object(mv, "get_direct_session", return_value=_P0Sess()):
            mv._set_peer_request(_p0_url)
            mv._record_connection_peer(_P0Conn(), _P0Sock())
            _p0_rec = mv._get_peer_record(_p0_url)
            assert _p0_rec and _p0_rec["ip"] == "93.184.216.34" and _p0_rec["proxy"] is False
            _p0_sess = mv.get_direct_session()
            _p0_r = mv.http_get(_p0_redir, timeout=5)
            assert _p0_r.status_code == 200 and _p0_r._content == b"payload"
            assert _p0_sess.calls == 2

        # P0: 代理连接对端为代理 IP 时不按代理 IP 拦截，回退 URL 级校验
        class _P0ProxySock:
            def getpeername(self):
                return ("127.0.0.1", 7890)
        class _P0ProxyConn:
            host = "127.0.0.1"
            port = 7890
            proxy = object()
        class _P0ProxyResp:
            raw = None
            closed = False
            def close(self):
                self.closed = True
        with _patch18.object(mv, "_PEER_RECORD", _types18.SimpleNamespace()):
            mv._set_peer_request(_p0_url)
            mv._record_connection_peer(_P0ProxyConn(), _P0ProxySock())
            _p0_prec = mv._get_peer_record(_p0_url)
            assert _p0_prec and _p0_prec["proxy"] is True
            _p0_pr = _P0ProxyResp()
            with _patch18.object(mv, "_is_safe_public_url", return_value=True):
                mv._assert_public_peer(_p0_pr, _p0_url, _p0_prec)
            assert _p0_pr.closed is False
            _p0_pr2 = _P0ProxyResp()
            with _patch18.object(mv, "_is_safe_public_url", return_value=False):
                try:
                    mv._assert_public_peer(_p0_pr2, _p0_url, _p0_prec)
                    raise AssertionError("proxy private peer with unsafe URL must fail closed")
                except ValueError:
                    pass
            assert _p0_pr2.closed is True

        # P0: 直连私有对端仍拦截
        class _P0PrivSock:
            def getpeername(self):
                return ("127.0.0.1", 443)
        class _P0PrivConn:
            host = _p0_host
            port = 443
            proxy = None
        with _patch18.object(mv, "_PEER_RECORD", _types18.SimpleNamespace()):
            mv._set_peer_request(_p0_url)
            mv._record_connection_peer(_P0PrivConn(), _P0PrivSock())
            _p0_priv = _P0ProxyResp()
            try:
                mv._assert_public_peer(_p0_priv, _p0_url, mv._get_peer_record(_p0_url))
                raise AssertionError("private direct peer must fail closed")
            except ValueError:
                pass
            assert _p0_priv.closed is True

        for _p18 in (2052, 2082, 2086, 2095, 8443):
            assert mv._is_safe_public_url(f"https://8.8.8.8:{_p18}/sub") is True, _p18
        assert mv._is_safe_public_url("https://8.8.8.8:12345/sub") is False

        # FREE-35-N02: 读取阶段超时取 min(timeout, deadline)
        class _Slow18(_hs18.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                try:
                    _time18.sleep(1.5 if self.path.startswith("/slow") else 0.1)
                    self.wfile.write(b"ok")
                    self.wfile.flush()
                except Exception:
                    pass
            def log_message(self, *a):
                pass
        _srv18 = _hs18.ThreadingHTTPServer(("127.0.0.1", 0), _Slow18)
        _sport18 = _srv18.server_address[1]
        _th18.Thread(target=_srv18.serve_forever, daemon=True).start()
        _sess18 = _req18.Session()
        _sess18.trust_env = False
        try:
            with _patch18.object(mv, "_is_safe_public_url", return_value=True), \
                 _patch18.object(mv, "_assert_public_peer", return_value=None), \
                 _patch18.object(mv, "get_direct_session", return_value=_sess18):
                _t18 = _time18.time()
                try:
                    mv.http_get(f"http://127.0.0.1:{_sport18}/slow", timeout=0.4, deadline=_time18.time() + 10)
                    raise AssertionError("slow body should timeout at caller timeout")
                except AssertionError:
                    raise
                except Exception:
                    pass
                assert _time18.time() - _t18 < 1.2
                _fast18 = mv.http_get(f"http://127.0.0.1:{_sport18}/fast", timeout=1.0, deadline=_time18.time() + 10)
                assert _fast18.content == b"ok"
        finally:
            _srv18.shutdown()
            _srv18.server_close()

        # ---------- FREE-35-N03 / FREE-36-N01: 端口/socket 不泄漏 ----------
        _ssh_item18 = ("ssh://u:p@a.com:22", {"type": "ssh", "server": "a.com", "server_port": 22, "user": "u", "password": "p"}, "a.com", 22, "ssh")
        _vless_item18 = ("vless://u@1.2.3.4:443?security=tls#n", {"type": "vless", "server": "1.2.3.4", "server_port": 443, "uuid": "u", "tls": {"enabled": True}}, "1.2.3.4", 443, "vless")
        with _patch18.object(mv, "_RESERVED_PORT_SOCKS", {}), _patch18.object(mv, "_ALLOCATED_PORTS", {}):
            assert mv.test_single_node(_ssh_item18) is None
            assert mv._RESERVED_PORT_SOCKS == {}
            assert mv.test_batch_nodes([_ssh_item18, _ssh_item18]) == []
            assert mv._RESERVED_PORT_SOCKS == {}
        with _tempfile18.TemporaryDirectory() as _td18, \
             _patch18.object(mv, "_RESERVED_PORT_SOCKS", {}), \
             _patch18.object(mv, "_ALLOCATED_PORTS", {}), \
             _patch18.object(mv, "RUNTIME_DIR", _td18), \
             _patch18.object(mv, "_mihomo_exe", return_value=__file__), \
             _patch18.object(mv, "_start_mihomo", side_effect=RuntimeError("start boom")), \
             _patch18.object(mv, "_stop_mihomo", return_value=None), \
             _patch18.object(mv.tempfile, "mkdtemp", return_value=_td18):
            assert mv.test_batch_nodes([_vless_item18, _ssh_item18]) == []
            assert mv._RESERVED_PORT_SOCKS == {}
        with _patch18.object(mv, "_RESERVED_PORT_SOCKS", {}), \
             _patch18.object(mv, "_ALLOCATED_PORTS", {}), \
             _patch18.object(mv, "_mihomo_exe", return_value=__file__), \
             _patch18.object(mv, "build_batch_test_config", return_value={"listeners": []}):
            _sp18 = {"outbound": {"type": "vless"}, "exit_ip": "1.1.1.1"}
            mv.probe_top_nodes_speed([_sp18], [])
            assert _sp18.get("speed_probe_failed") is True
            assert mv._RESERVED_PORT_SOCKS == {}
            _ip18 = {"outbound": {"type": "vless"}, "exit_ip": "1.1.1.1", "net_type": "unknown", "confidence": 30, "fraud_score": -1}
            mv.probe_nodes_ippure([_ip18], label="p18-empty")
            assert mv._RESERVED_PORT_SOCKS == {}
            _ai18 = {"outbound": {"type": "vless"}}
            mv.probe_residential_ai_unlock([_ai18])
            assert mv._RESERVED_PORT_SOCKS == {}

        # ---------- FREE-35-N06 / FREE-41-N13: Concord 版本 ----------
        assert mv._concord_version_core("0.1.1-rc1") == ""
        assert mv._concord_version_core("v0.1.1+3") == "0.1.1"
        def _run18(stdout, stderr=""):
            return lambda *a, **k: _types18.SimpleNamespace(returncode=0, stdout=stdout, stderr=stderr)
        with _patch18.object(mv.subprocess, "run", side_effect=_run18(" \n", "0.1.1")):
            assert mv._verify_concord_exe("concord") == "0.1.1"
        with _patch18.object(mv.subprocess, "run", side_effect=_run18("warning\n0.1.1\n", "")):
            assert mv._verify_concord_exe("concord") == "0.1.1"
        with _patch18.object(mv.subprocess, "run", side_effect=_run18("0.1.1-rc1", "")):
            try:
                mv._verify_concord_exe("concord")
                raise AssertionError("prerelease must be rejected")
            except RuntimeError:
                pass

        # ---------- FREE-35-N09: bool ASN ----------
        with _tempfile18.TemporaryDirectory() as _td18:
            _p18 = os.path.join(_td18, "residential-asns.json")
            with open(_p18, "w", encoding="utf-8") as _f18:
                json.dump({"countries": [{"asns": [{"asn": True}, {"asn": 12345}]}]}, _f18)
            with _patch18.object(mv, "RUNTIME_DIR", _td18), _patch18.object(mv, "_EXTRA_RES_ASNS_CACHE", None):
                _asns18 = mv._load_extra_residential_asns(None, force_reload=True)
            assert _asns18 == frozenset({12345}) and True not in _asns18

        # ---------- FREE-35-N10: Clash vmess network http + h2-opts ----------
        _y18_vm = ("proxies:\n  - name: vm\n    type: vmess\n    server: a.com\n    port: 443\n    uuid: u\n"
                   "    tls: true\n    network: http\n    h2-opts:\n      host: [h.example.com]\n      path: /h2\n")
        _u18_vm = next(iter(mv._clash_yaml_to_uris(_y18_vm)))
        _d18_vm = json.loads(mv.b64_decode(_u18_vm[8:]))
        assert _d18_vm["net"] == "h2" and _d18_vm["host"] == "h.example.com" and _d18_vm["path"] == "/h2"

        # ---------- FREE-36-N02: SIP002 obfs-local -> Clash obfs ----------
        _ss18 = "ss://" + _b64_18.urlsafe_b64encode(b"aes-256-gcm:pw").decode() + \
                "@a.com:443?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dbing.com#n"
        _ob18_ss = mv.parse_node_uri(_ss18)[0]
        _cl18_ss = mv.outbound_to_clash(_ob18_ss, "s")
        assert _cl18_ss["plugin"] == "obfs" and _cl18_ss["plugin-opts"] == {"mode": "http", "host": "bing.com"}
        _ss18_v2 = "ss://" + _b64_18.urlsafe_b64encode(b"aes-256-gcm:pw").decode() + \
                   "@a.com:443?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Bhost%3Dx.com#n"
        _cl18_v2 = mv.outbound_to_clash(mv.parse_node_uri(_ss18_v2)[0], "s")
        assert _cl18_v2["plugin"] == "v2ray-plugin" and _cl18_v2["plugin-opts"]["mode"] == "websocket"

        # ---------- FREE-36-N03: 商宽/固定 IP 降级 ----------
        for _org18 in ("Comcast Business", "AT&T Business", "Static IP Broadband"):
            assert mv.classify_network_type("1.2.3.4", "US", 999999, _org18, None, allow_rdns=False) == ("datacenter", 70), _org18

        # ---------- FREE-36-N04: 畸形 outbound 隔离 ----------
        _bad18 = [
            {"type": "vless", "server": "a.com", "server_port": 443},
            {"type": "vless", "server": "a.com", "server_port": 443, "uuid": "u", "tls": {"reality": {"enabled": True}}},
            {"type": "shadowsocks", "server": "a.com", "server_port": 443, "method": "aes-256-gcm"},
            {"type": "vmess", "server": "a.com", "server_port": 443, "uuid": "u", "tls": True},
        ]
        for _b18 in _bad18:
            assert mv.outbound_to_clash(_b18, "n") is None
        _good18 = {"type": "vless", "server": "a.com", "server_port": 443, "uuid": "u", "tls": {"enabled": True}}
        with _patch18.object(mv, "_RESERVED_PORT_SOCKS", {}), _patch18.object(mv, "_ALLOCATED_PORTS", {}):
            _cfg18 = mv.build_batch_test_config([(_bad18[0], 51234), (_good18, 51235)])
            assert [ls["port"] for ls in _cfg18["listeners"]] == [51235]
            assert 51234 not in mv._RESERVED_PORT_SOCKS
            assert mv.test_single_node(("raw", _bad18[0], "a.com", 443, "vless")) is None
            assert mv._RESERVED_PORT_SOCKS == {}
            assert mv.test_batch_nodes([("raw", _bad18[0], "a.com", 443, "vless")] * 2) == []
            assert mv._RESERVED_PORT_SOCKS == {}
        _calls18 = {"n": 0}
        _lock18 = _th18.Lock()
        def _fake_batch18(batch, chain_relay=None, fast_liveness=False):
            with _lock18:
                _calls18["n"] += 1
                _n = _calls18["n"]
            if _n == 1:
                raise RuntimeError("batch boom")
            return []
        _fs18 = {}
        with _tempfile18.TemporaryDirectory() as _td18:
            with _patch18.object(mv, "BATCH_PROBES_SIZE", 1), \
                 _patch18.object(mv, "MAX_WORKERS_TEST", 2), \
                 _patch18.object(mv, "OUTPUT_DIR", _td18), \
                 _patch18.object(mv, "test_batch_nodes", side_effect=_fake_batch18), \
                 _patch18.object(mv, "test_single_node", return_value={"alive": True, "is_stalled": False, "mitm_risk": False, "raw": "x"}), \
                 _patch18.object(mv, "FUNNEL_STATS", _fs18):
                _lr18 = mv.run_liveness_test([("a", {}, "a", 1, "vless"), ("b", {}, "b", 1, "vless")])
        assert len(_lr18) == 1 and _fs18.get("liveness_batch_errors") == 1

        # ---------- FREE-36-N05: 非有限 fraudScore ----------
        _n18_fs = {"net_type": "datacenter", "confidence": 70, "fraud_score": -1}
        assert mv.apply_ippure_info([_n18_fs], {"isResidential": True, "fraudScore": float("nan")}) is True
        assert _n18_fs["fraud_score"] == -1 and _n18_fs["net_type"] == "residential"
        _n18_fs2 = {"net_type": "datacenter", "confidence": 70, "fraud_score": -1}
        mv.apply_ippure_info([_n18_fs2], {"isResidential": False, "fraudScore": float("inf")})
        assert _n18_fs2["fraud_score"] == -1
        _n18_fs3 = {"net_type": "datacenter", "confidence": 70, "fraud_score": -1}
        mv.apply_ippure_info([_n18_fs3], {"isResidential": False, "fraudScore": 50.9})
        assert _n18_fs3["fraud_score"] == 50

        # ---------- FREE-36-N06: chain_retest latency_ms=None ----------
        _res18 = {"raw": "vless://u@1.1.1.1:443?security=tls#r", "alive": True, "is_stalled": False, "mitm_risk": False,
                  "exit_ip": "1.1.1.1", "ippure_checked": True, "net_type": "residential", "confidence": 90,
                  "server": "1.1.1.1", "port": 443, "proto": "vless",
                  "outbound": {"type": "vless", "server": "1.1.1.1", "server_port": 443, "uuid": "u"}}
        _relay18 = {"raw": "vless://r@9.9.9.9:443?security=tls#relay", "alive": True, "is_stalled": False, "mitm_risk": False,
                    "exit_ip": "9.9.9.9", "exit_asn_online": "AS999", "latency_ms": None, "udp_ok": False,
                    "server": "9.9.9.9", "port": 443, "proto": "vless",
                    "outbound": {"type": "vless", "server": "9.9.9.9", "server_port": 443, "uuid": "relay"}}
        def _fake_batch18(b, chain_relay=None, fast_liveness=False, tested_out=None):
            if tested_out is not None:
                tested_out.update(it[0] for it in b)
            return []
        with _patch18.object(mv, "classify_network_type", return_value=("datacenter", 80)), \
             _patch18.object(mv, "test_batch_nodes", side_effect=_fake_batch18), \
             _patch18.object(mv, "_open_openasn_db", return_value=None):
            mv.chain_retest([_res18, _relay18])
        assert _res18.get("_chain_failed") is True, _res18.get("_chain_failed")

        # ---------- FREE-36-N07: ai_tags 非列表 ----------
        assert mv.compute_node_score({"latency_ms": 10, "ai_tags": 5}) == mv.compute_node_score({"latency_ms": 10, "ai_tags": []})
        assert mv.compute_node_score({"latency_ms": 10, "ai_tags": ("GPT",)}) > mv.compute_node_score({"latency_ms": 10, "ai_tags": []})

        # ---------- FREE-36-N08: trojan fp / hy2/anytls alpn ----------
        _tj18 = mv.parse_node_uri("trojan://pw@a.com:443?sni=a.com&fp=chrome#n")[0]
        assert mv.outbound_to_clash(_tj18, "t")["client-fingerprint"] == "chrome"
        _hy18 = mv.parse_node_uri("hysteria2://pw@a.com:443?sni=a.com&alpn=h3#n")[0]
        assert mv.outbound_to_clash(_hy18, "h")["alpn"] == ["h3"]
        assert "alpn=h3" in mv.outbound_to_v2ray_link(_hy18, "h")
        _an18 = mv.parse_node_uri("anytls://pw@a.com:443?sni=a.com&alpn=h2#n")[0]
        assert mv.outbound_to_clash(_an18, "a")["alpn"] == ["h2"]
        assert "alpn=h2" in mv.outbound_to_v2ray_link(_an18, "a")

        # ---------- FREE-36-N09/N10: vmess ws ed / vless uuid quote ----------
        _vm18 = mv.outbound_to_v2ray_link({"type": "vmess", "server": "a.com", "server_port": 443, "uuid": "u",
                                           "transport": {"type": "ws", "path": "/ws?foo=bar", "max_early_data": 2560}}, "n")
        assert json.loads(mv.b64_decode(_vm18[8:]))["path"] == "/ws?foo=bar&ed=2560"
        _vl18 = mv.outbound_to_v2ray_link({"type": "vless", "server": "a.com", "server_port": 443, "uuid": "u/1",
                                           "tls": {"enabled": True}}, "n")
        assert _vl18.startswith("vless://u%2F1@a.com:443?")

        # ---------- FREE-36-N11: chacha20-ietf ----------
        assert mv.assess_node_security({"type": "shadowsocks", "method": "chacha20-ietf"}, "ss")[0] is False
        assert mv.assess_node_security({"type": "shadowsocks", "method": "chacha20-ietf-poly1305"}, "ss")[0] is True

        # ---------- FREE-36-N12: IPPure mismatch 同组剩余节点单节点复核 ----------
        _m18_1 = {"outbound": {"type": "vless"}, "exit_ip": "1.1.1.1", "net_type": "residential", "confidence": 90, "fraud_score": -1}
        _m18_2 = {"outbound": {"type": "vless"}, "exit_ip": "1.1.1.1", "net_type": "residential", "confidence": 90, "fraud_score": -1}
        _m18_calls = {"n": 0}
        _m18_lock = _th18.Lock()
        class _M18Sess:
            def get(self, url, **kw):
                with _m18_lock:
                    _m18_calls["n"] += 1
                    _n = _m18_calls["n"]
                class _R:
                    status_code = 200
                    def json(self):
                        return {"ip": "9.9.9.9" if _n == 1 else "1.1.1.1", "countryCode": "JP",
                                "isResidential": True, "isBroadcast": False, "fraudScore": 5}
                return _R()
        class _Live18:
            returncode = None
            def poll(self):
                return None
        _ports18 = iter([51234, 51235, 51236, 51237])
        with _tempfile18.TemporaryDirectory() as _td18, \
             _patch18.object(mv, "_mihomo_exe", return_value=__file__), \
             _patch18.object(mv, "IPPURE_WORKERS", 1), \
             _patch18.object(mv, "_alloc_socks_port", side_effect=lambda: next(_ports18)), \
             _patch18.object(mv, "build_batch_test_config", side_effect=lambda pairs, **kw: {"listeners": [{"port": p, "proxy": f"node-{i}"} for i, (_, p) in enumerate(pairs)]}), \
             _patch18.object(mv, "_start_mihomo", return_value=_Live18()), \
             _patch18.object(mv, "_wait_ready_ports", side_effect=lambda proc, ports, **kw: list(ports)), \
             _patch18.object(mv, "_stop_mihomo", return_value=None), \
             _patch18.object(mv, "get_probe_session", return_value=_M18Sess()), \
             _patch18.object(mv.tempfile, "mkdtemp", return_value=_td18):
            mv.probe_nodes_ippure([_m18_1, _m18_2], label="p18-mismatch")
        assert _m18_calls["n"] == 2
        assert _m18_1.get("ippure_checked") and _m18_1.get("ippure_attempted")
        assert _m18_2.get("ippure_checked") and _m18_2.get("ippure_attempted")
        assert _m18_1.get("country") == "JP" and _m18_2.get("country") == "JP"

        # ---------- FREE-36-N14: check_udp_dns ATYP=3 域名解析 ----------
        _dom18 = "relay.example.test"
        class _Ctrl18:
            def __init__(self):
                self.chunks = [b"\x05\x00", b"\x05\x00\x00\x03" + bytes([len(_dom18)]) + _dom18.encode() + _struct18.pack("!H", 5353)]
                self.buf = b""
                self.timeout = None
            def settimeout(self, t):
                self.timeout = t
            def sendall(self, data):
                pass
            def recv(self, n):
                while len(self.buf) < n and self.chunks:
                    self.buf += self.chunks.pop(0)
                out, self.buf = self.buf[:n], self.buf[n:]
                return out
            def close(self):
                pass
        class _Udp18:
            def __init__(self, af, typ):
                self.af = af
                self.sent = []
                self.timeout = None
            def settimeout(self, t):
                self.timeout = t
            def sendto(self, data, addr):
                self.sent.append((data, addr))
            def recvfrom(self, n):
                dns = _struct18.pack("!HHHHHH", 0x4242, 0x8180, 1, 1, 0, 0) + b"\x00" * 4
                pkt = b"\x00\x00\x00\x01" + mv.socket.inet_aton("1.1.1.1") + _struct18.pack("!H", 53) + dns
                return pkt, ("2606:4700:4700::1111", 5353)
            def close(self):
                pass
        _udp18 = {}
        def _mk_udp18(af, typ):
            _udp18["sock"] = _Udp18(af, typ)
            return _udp18["sock"]
        with _patch18.object(mv.socket, "create_connection", return_value=_Ctrl18()), \
             _patch18.object(mv.socket, "socket", side_effect=_mk_udp18), \
             _patch18.object(mv.socket, "gethostbyname", side_effect=AssertionError("gethostbyname must not be used")), \
             _patch18.object(mv, "resolve_hosts", return_value=["2606:4700:4700::1111"]) as _rh18:
            assert mv.check_udp_dns(1080, timeout=0.5) == (True, True)
        assert _rh18.call_args[0][0] == _dom18
        assert _udp18["sock"].af == mv.socket.AF_INET6
        assert _udp18["sock"].sent and _udp18["sock"].sent[0][1] == ("2606:4700:4700::1111", 5353)
        with _patch18.object(mv.socket, "create_connection", return_value=_Ctrl18()), \
             _patch18.object(mv, "resolve_hosts", return_value=[]):
            assert mv.check_udp_dns(1080, timeout=0.5) == (False, False)

        # ---------- FREE-36-N15: AI 无端口日志独立 key ----------
        _keys18 = []
        class _Live18b:
            returncode = None
            def poll(self):
                return None
        with _tempfile18.TemporaryDirectory() as _td18, \
             _patch18.object(mv, "_mihomo_exe", return_value=__file__), \
             _patch18.object(mv, "_alloc_socks_port", return_value=51234), \
             _patch18.object(mv, "build_batch_test_config", return_value={"listeners": [{"port": 51234, "proxy": "node-0"}]}), \
             _patch18.object(mv, "_start_mihomo", return_value=_Live18b()), \
             _patch18.object(mv, "_wait_ready_ports", return_value=[]), \
             _patch18.object(mv, "_stop_mihomo", return_value=None), \
             _patch18.object(mv, "print_once", side_effect=lambda k, m: _keys18.append(k)), \
             _patch18.object(mv.tempfile, "mkdtemp", return_value=_td18):
            mv.probe_residential_ai_unlock([{"outbound": {"type": "vless"}}])
            mv.probe_nodes_ippure([{"outbound": {"type": "vless"}, "exit_ip": "1.1.1.1", "net_type": "unknown", "confidence": 30, "fraud_score": -1}], label="p18-key")
        assert "ai_no_port" in _keys18 and "probe_no_port" in _keys18

        # ---------- FREE-36-N16: classify_and_export 缺字段容错 ----------
        with _patch18.object(mv.maxminddb, "open_database", side_effect=RuntimeError("no mmdb")), \
             _patch18.object(mv, "_open_openasn_db", return_value=None), \
             _patch18.object(mv, "probe_nodes_ippure", return_value=0), \
             _patch18.object(mv, "probe_top_nodes_speed", return_value=None), \
             _patch18.object(mv, "probe_residential_ai_unlock", return_value=None), \
             _patch18.object(mv, "_save_ip_cache", return_value=None), \
             _patch18.object(mv, "scamalytics_fraud_score", return_value=-1), \
             _patch18.object(mv, "get_rdns", return_value=""):
            _ce18 = mv.classify_and_export([{"raw": "x", "server": "a.com", "port": 443, "proto": "vless"}])
            assert isinstance(_ce18, tuple) and len(_ce18) == 3
            _ce18b = mv.classify_and_export([{"raw": "x", "server": "a.com", "port": 443, "proto": "vless",
                                              "exit_ip": "1.2.3.4", "latency_ms": None, "mitm_risk": None,
                                              "is_stalled": None, "speed_bps": None}])
            assert isinstance(_ce18b, tuple) and len(_ce18b) == 3

        # ---------- FREE-37-N01/N02/N07: 阶段状态与报告失败 ----------
        with _tempfile18.TemporaryDirectory() as _td18:
            _out18 = os.path.join(_td18, "out")
            _sd18 = os.path.join(_td18, "shards")
            _rd18 = os.path.join(_td18, "results")
            os.makedirs(_sd18); os.makedirs(_rd18)
            with _patch18.object(mv, "OUTPUT_DIR", _out18), \
                 _patch18.object(mv, "ensure_directories", return_value=None), \
                 _patch18.object(mv, "setup_environment", side_effect=RuntimeError("setup boom")):
                try:
                    mv.run_stage_merge(_sd18, _rd18)
                    raise AssertionError("merge setup failure should raise")
                except RuntimeError:
                    pass
            with open(os.path.join(_out18, "last_run_status.json"), encoding="utf-8") as _f18:
                assert json.load(_f18)["status"] == "failed"
        with _tempfile18.TemporaryDirectory() as _td18:
            _out18 = os.path.join(_td18, "out")
            with _patch18.object(mv, "OUTPUT_DIR", _out18), \
                 _patch18.object(mv, "ensure_directories", side_effect=RuntimeError("dir boom")):
                try:
                    mv.run_stage_prepare(1, os.path.join(_td18, "shards"))
                    raise AssertionError("prepare dir failure should raise")
                except RuntimeError:
                    pass
            with open(os.path.join(_out18, "last_run_status.json"), encoding="utf-8") as _f18:
                assert json.load(_f18)["status"] == "failed"
        with _tempfile18.TemporaryDirectory() as _td18:
            _out18 = os.path.join(_td18, "out")
            with _patch18.object(mv, "OUTPUT_DIR", _out18), \
                 _patch18.object(mv, "ensure_directories", side_effect=RuntimeError("dir boom")):
                try:
                    mv.run_stage_probe(0, os.path.join(_td18, "shards"), os.path.join(_td18, "r.json.gz"))
                    raise AssertionError("probe dir failure should raise")
                except RuntimeError:
                    pass
            with open(os.path.join(_out18, "last_run_status.json"), encoding="utf-8") as _f18:
                assert json.load(_f18)["status"] == "failed"
        with _tempfile18.TemporaryDirectory() as _td18:
            _out18 = os.path.join(_td18, "out")
            def _fake_main18():
                mv._write_run_status_file("aborted_verify_failed", "gate", 123, 45, phase="main")
                raise RuntimeError("gate boom")
            with _patch18.object(mv, "OUTPUT_DIR", _out18), _patch18.object(mv, "_main_impl", side_effect=_fake_main18):
                try:
                    mv.main()
                    raise AssertionError("main should raise")
                except RuntimeError:
                    pass
            with open(os.path.join(_out18, "last_run_status.json"), encoding="utf-8") as _f18:
                _st18 = json.load(_f18)
            assert _st18["status"] == "aborted_verify_failed" and _st18["exported"] == 123 and _st18["residential"] == 45

        with _tempfile18.TemporaryDirectory() as _td18:
            _out18 = os.path.join(_td18, "out")
            os.makedirs(_out18)
            _r18 = {"raw": "vless://u@1.2.3.4:443?security=tls#n", "alive": True, "is_stalled": False, "mitm_risk": False,
                    "udp_ok": False, "dns_ok": False, "exit_ip": "1.2.3.4",
                    "outbound": {"type": "vless", "server": "1.2.3.4", "server_port": 443, "uuid": "u"},
                    "server": "1.2.3.4", "port": 443, "proto": "vless"}
            _node18 = {"raw": _r18["raw"], "net_type": "datacenter", "proto": "vless", "country": "US",
                       "outbound": _r18["outbound"], "server": "1.2.3.4", "port": 443, "latency_ms": 50, "speed_mbps": 30}
            with _ctx18.ExitStack() as _st18:
                for _cm18 in (
                    _patch18.object(mv, "OUTPUT_DIR", _out18),
                    _patch18.object(mv, "RESIDENTIAL_STATE_PATH", os.path.join(_td18, "res_state.json")),
                    _patch18.object(mv, "AIRPORT_RAW_URIS", set()),
                    _patch18.object(mv, "ensure_directories", return_value=None),
                    _patch18.object(mv, "setup_environment", return_value=None),
                    _patch18.object(mv, "fetch_raw_nodes", return_value=[_r18["raw"]]),
                    _patch18.object(mv, "load_residential_state", return_value={}),
                    _patch18.object(mv, "_queue_summary_tiers", side_effect=lambda c, *a, **k: (c, set())),
                    _patch18.object(mv, "prefilter_candidates", side_effect=lambda c, **k: c),
                    _patch18.object(mv, "run_liveness_test", return_value=[_r18]),
                    _patch18.object(mv, "chain_retest", return_value=[_r18]),
                    _patch18.object(mv, "load_previous_export_count", return_value=0),
                    _patch18.object(mv, "load_filter_policy", return_value={}),
                    _patch18.object(mv, "classify_and_export", return_value=([_node18], [], [_node18])),
                    _patch18.object(mv, "check_shrink_guard", return_value=(False, "")),
                    _patch18.object(mv, "export_all", return_value=(1, 0, 0)),
                    _patch18.object(mv, "save_filter_policy", return_value=None),
                    _patch18.object(mv, "update_residential_state", return_value=0),
                    _patch18.object(mv, "_compute_source_yield", return_value=[]),
                    _patch18.object(mv, "verify_output_artifacts", return_value=[]),
                    _patch18.object(mv, "update_readme", side_effect=RuntimeError("readme boom")),
                    _patch18.object(mv, "TOTAL_TIME_BUDGET_SEC", 0),
                ):
                    _st18.enter_context(_cm18)
                try:
                    mv._main_impl()
                    raise AssertionError("update_readme failure should raise")
                except RuntimeError:
                    pass
            with open(os.path.join(_out18, "last_run_status.json"), encoding="utf-8") as _f18:
                _st18 = json.load(_f18)
            assert _st18["status"] == "failed" and _st18["exported"] == 1 and _st18["residential"] == 0

        with _tempfile18.TemporaryDirectory() as _td18:
            _sd18 = os.path.join(_td18, "shards")
            _rd18 = os.path.join(_td18, "results")
            _od18 = os.path.join(_td18, "out")
            os.makedirs(_sd18); os.makedirs(_rd18); os.makedirs(_od18)
            _meta18 = {"shard_count": 1, "raw_count": 1, "parse_fail": 0, "deduped_count": 1,
                       "sources": [], "raw_source_counts": {}, "dedup_extra": {}}
            with _gz18.open(os.path.join(_sd18, "meta.json.gz"), "wb") as _gf18:
                _gf18.write(json.dumps(_meta18).encode())
            _alive18 = {"raw": "vless://u@1.2.3.4:443?security=tls#n", "alive": True, "is_stalled": False, "mitm_risk": False,
                        "server": "1.2.3.4", "port": 443, "proto": "vless",
                        "outbound": {"type": "vless", "server": "1.2.3.4", "server_port": 443, "uuid": "u"}, "exit_ip": "1.2.3.4"}
            with _gz18.open(os.path.join(_rd18, "result-0.json.gz"), "wb") as _gf18:
                _gf18.write(json.dumps([_alive18]).encode())
            _node18 = {"raw": _alive18["raw"], "net_type": "datacenter", "proto": "vless", "country": "US",
                       "outbound": _alive18["outbound"], "server": "1.2.3.4", "port": 443, "latency_ms": 50, "speed_mbps": 30}
            with _ctx18.ExitStack() as _stack18:
                for _cm18 in (
                    _patch18.object(mv, "OUTPUT_DIR", _od18),
                    _patch18.object(mv, "RESIDENTIAL_STATE_PATH", os.path.join(_td18, "res_state.json")),
                    _patch18.object(mv, "AIRPORT_RAW_URIS", set()),
                    _patch18.object(mv, "ensure_directories", return_value=None),
                    _patch18.object(mv, "setup_environment", return_value=None),
                    _patch18.object(mv, "chain_retest", return_value=[_alive18]),
                    _patch18.object(mv, "load_previous_export_count", return_value=0),
                    _patch18.object(mv, "load_filter_policy", return_value={}),
                    _patch18.object(mv, "classify_and_export", return_value=([_node18], [], [_node18])),
                    _patch18.object(mv, "check_shrink_guard", return_value=(False, "")),
                    _patch18.object(mv, "export_all", return_value=(1, 0, 0)),
                    _patch18.object(mv, "save_filter_policy", return_value=None),
                    _patch18.object(mv, "update_residential_state", return_value=0),
                    _patch18.object(mv, "verify_output_artifacts", return_value=[]),
                    _patch18.object(mv, "update_readme", return_value=None),
                    _patch18.object(mv, "MERGE_JOB_BUDGET_SEC", 0),
                    _patch18.object(mv, "TOTAL_TIME_BUDGET_SEC", 0),
                    _patch18.object(mv, "_write_atomic_json", side_effect=RuntimeError("report disk full")),
                ):
                    _stack18.enter_context(_cm18)
                try:
                    mv.run_stage_merge(_sd18, _rd18)
                    raise AssertionError("merge report failure should raise")
                except RuntimeError:
                    pass
            with open(os.path.join(_od18, "last_run_status.json"), encoding="utf-8") as _f18:
                _st18 = json.load(_f18)
            assert _st18["status"] == "failed"

        # ---------- FREE-37-N03/N04: 国家桶过滤与归一化 ----------
        assert mv._normalize_country_code("us") == "US"
        assert mv._normalize_country_code("../EVIL") == "OTHER"
        assert mv._normalize_country_code("USA") == "OTHER"
        assert mv._normalize_country_code("") == "OTHER"
        with _tempfile18.TemporaryDirectory() as _td18:
            _out18 = os.path.join(_td18, "out")
            _vless18 = {"raw": "vless://u@1.2.3.4:443?security=tls#n", "server": "1.2.3.4", "port": 443, "proto": "vless",
                        "outbound": {"type": "vless", "server": "1.2.3.4", "server_port": 443, "uuid": "u", "tls": {"enabled": True}},
                        "country": "US", "net_type": "datacenter", "confidence": 90, "fraud_score": 10,
                        "latency_ms": 50, "speed_mbps": 30.0}
            _ovpn18 = {"raw": "vpngate://1.2.3.4:1194", "server": "1.2.3.4", "port": 1194, "proto": "openvpn",
                       "outbound": {"type": "openvpn", "server": "1.2.3.4", "server_port": 1194, "proto": "udp",
                                    "cipher": "AES-128-CBC", "auth": "SHA1", "ca": "x"},
                       "country": "DE", "net_type": "datacenter", "confidence": 90, "fraud_score": 10,
                       "latency_ms": 50, "speed_mbps": 30.0}
            with _patch18.object(mv, "OUTPUT_DIR", _out18), \
                 _patch18.object(mv, "COUNTRY_DIR", os.path.join(_out18, "by-country")), \
                 _patch18.object(mv, "RESIDENTIAL_COUNTRY_DIR", os.path.join(_out18, "residential-by-country")), \
                 _patch18.object(mv, "AIRPORT_COUNTRY_DIR", os.path.join(_out18, "airport-by-country")), \
                 _patch18.object(mv, "VPNGATE_STATE_PATH", os.path.join(_out18, "vpngate_state.json")), \
                 _patch18.object(mv, "RUNTIME_DIR", os.path.join(_td18, "runtime")):
                mv.export_all([_vless18, _ovpn18], [], [_vless18, _ovpn18])
            assert os.path.isfile(os.path.join(_out18, "by-country", "US.txt"))
            assert not os.path.exists(os.path.join(_out18, "by-country", "DE.txt"))
            assert mv.verify_output_artifacts(_out18) == []
        with _tempfile18.TemporaryDirectory() as _td18:
            _out18 = os.path.join(_td18, "out")
            _evil18 = {"raw": "vless://u@1.2.3.4:443?security=tls#n", "server": "1.2.3.4", "port": 443, "proto": "vless",
                       "outbound": {"type": "vless", "server": "1.2.3.4", "server_port": 443, "uuid": "u", "tls": {"enabled": True}},
                       "country": "../EVIL", "net_type": "datacenter", "confidence": 90, "fraud_score": 10,
                       "latency_ms": 50, "speed_mbps": 30.0}
            with _patch18.object(mv, "OUTPUT_DIR", _out18), \
                 _patch18.object(mv, "COUNTRY_DIR", os.path.join(_out18, "by-country")), \
                 _patch18.object(mv, "RESIDENTIAL_COUNTRY_DIR", os.path.join(_out18, "residential-by-country")), \
                 _patch18.object(mv, "AIRPORT_COUNTRY_DIR", os.path.join(_out18, "airport-by-country")), \
                 _patch18.object(mv, "VPNGATE_STATE_PATH", os.path.join(_out18, "vpngate_state.json")), \
                 _patch18.object(mv, "RUNTIME_DIR", os.path.join(_td18, "runtime")):
                mv.export_all([_evil18], [], [_evil18])
            assert os.path.isfile(os.path.join(_out18, "by-country", "OTHER.txt"))
            assert not os.path.exists(os.path.join(_out18, "EVIL.txt"))
            assert not os.path.exists(os.path.join(_td18, "EVIL.txt"))
            assert mv.verify_output_artifacts(_out18) == []

        # ---------- FREE-37-N05: cred_fingerprint plugin ----------
        _fp18a = {"type": "shadowsocks", "method": "aes-256-gcm", "password": "p", "plugin": "obfs", "plugin_opts": "mode=http"}
        _fp18b = {"type": "shadowsocks", "method": "aes-256-gcm", "password": "p", "plugin": "obfs", "plugin_opts": "mode=tls"}
        _fp18c = {"type": "shadowsocks", "method": "aes-256-gcm", "password": "p"}
        assert mv.cred_fingerprint(_fp18a, "ss") != mv.cred_fingerprint(_fp18b, "ss")
        assert mv.cred_fingerprint(_fp18a, "ss") != mv.cred_fingerprint(_fp18c, "ss")

        # ---------- FREE-37-N06: update_readme 动态版本/分片数 ----------
        with _tempfile18.TemporaryDirectory() as _td18:
            os.makedirs(os.path.join(_td18, "assets"))
            _out18 = os.path.join(_td18, "output")
            with _patch18.object(mv, "BASEDIR", _td18), \
                 _patch18.object(mv, "OUTPUT_DIR", _out18), \
                 _patch18.object(mv, "COUNTRY_DIR", os.path.join(_out18, "by-country")), \
                 _patch18.object(mv, "RESIDENTIAL_COUNTRY_DIR", os.path.join(_out18, "residential-by-country")), \
                 _patch18.object(mv, "AIRPORT_COUNTRY_DIR", os.path.join(_out18, "airport-by-country")), \
                 _patch18.object(mv, "CONCORD_VERSION", "v9.9.9+1"), \
                 _patch18.object(mv, "DEFAULT_SHARD_COUNT", 7), \
                 _patch18.object(mv, "FREESUB_ENABLE_VPNGATE", False):
                mv.update_readme(1234, 56, 0)
            with open(os.path.join(_td18, "README.md"), encoding="utf-8") as _f18:
                _readme18 = _f18.read()
            # v6: 徽章墙已删, Concord 版本仅存在于维护者附录的链路表内
            assert "7 分片并发" in _readme18 and "probe-shard[0..6]" in _readme18
            assert "Concord 7分片真隧道测活" in _readme18 and "→ 7 分片 Concord" in _readme18
            # 新文案: 多目标探测池 / 失败原因分类 / 抖动评分 / 批内入池闸门 / 扩池配额 / CI 预算
            assert "多目标探测池真测活" in _readme18
            assert f"{len(mv.DEFAULT_LIVENESS_URLS)} 个 HTTPS 目标" in _readme18 and "2 次不同目标成功" in _readme18
            assert f"单节点总时长上限 **{mv.LIVENESS_MAX_TOTAL_SEC:g}s**" in _readme18
            assert f"本轮 **{len(mv.FAIL_REASON_KEYS)} 类**" in _readme18
            assert "sources_health.json" in _readme18 and "e2e_test_report.json" in _readme18 and "不跨轮累计" in _readme18
            assert "jitter_ms" in _readme18 and f"≤ {mv.JITTER_FREE_MS:g}ms 免罚" in _readme18
            assert f"封顶 {mv.JITTER_MAX_PENALTY:g} 分" in _readme18 and "FREESUB_JITTER_*" in _readme18
            assert "批内入池闸门" in _readme18 and "server:port" in _readme18
            assert f"每轮最多 {mv.PROBE_ENDPOINT_MAX_PER_ROUND} 个候选" in _readme18
            assert f"各 ≤ {mv.PROBE_LOW_YIELD_PROTO_QUOTA}" in _readme18 and "高优先层豁免" in _readme18
            assert f"HTTPS 候选配额 {mv.MAX_HTTPS_CANDIDATES}" in _readme18
            assert f"专项列表源 {len(mv.HTTPS_PROXY_LIST_URLS)} 个" in _readme18
            assert f"SOCKS5 候选配额 {mv.MAX_SOCKS5_CANDIDATES}" in _readme18
            assert f"{mv.SOCKS_HTTPS_SPEED_MAX_NODES} 节点 / {mv.SOCKS_HTTPS_SPEED_BUDGET_SEC}s" in _readme18
            assert "FREESUB_SHARD_BUDGET_SEC=2100" in _readme18 and "FREESUB_SHARD_JOB_BUDGET_SEC=2400" in _readme18
            assert "FREESUB_MERGE_JOB_BUDGET_SEC=1620" in _readme18
            assert "prepare timeout 20m" in _readme18 and "timeout 45m" in _readme18 and "timeout 35m" in _readme18
            assert "以当轮预算为准" in _readme18
            assert "整轮约15分钟" not in _readme18 and "整轮约 15 分钟" not in _readme18
            # README v7: hero 单图 + 状态徽章 + 紧凑表格/折叠 + 复制抽屉 + Mermaid + footer
            import re as _re18b
            assert "./assets/hero.svg" in _readme18 and "./assets/footer.svg" in _readme18
            assert "### 每 2 小时" not in _readme18 and f"### 每 2 小时，{1234:,}" not in _readme18
            assert "复制订阅地址" not in _readme18
            assert "ALIVE-1234%20nodes" in _readme18 and "RESIDENTIAL-56%20IP" in _readme18
            assert "assets/stats.svg" not in _readme18 and "assets/subscribe.svg" not in _readme18 and "assets/banner.svg" not in _readme18
            for _anchor18 in (
                "## 📌 全部节点总订阅", "## 🏠 住宅 IP 家宽订阅", "## 🔌 HTTPS / SOCKS5 代理订阅",
                "## 🛫 机场独立线路订阅", "## 🗺️ 国家与地区订阅",
                "## 🏗️ 工作原理", "## 🗺️ 路线图", "## 🙏 致谢", "## 📄 许可协议（MITNC-1.1）",
            ):
                assert _anchor18 in _readme18, _anchor18
            _anchors18 = [
                "## 📌 全部节点总订阅", "## 🏠 住宅 IP 家宽订阅", "## 🔌 HTTPS / SOCKS5 代理订阅",
                "## 🛫 机场独立线路订阅", "## 🗺️ 国家与地区订阅", "## 🏗️ 工作原理", "## 🗺️ 路线图",
                "## 🙏 致谢", "## 📄 许可协议（MITNC-1.1）",
                "## 🏗️ 自动化链路", "## 🗂️ 仓库结构与调度", "## ☁️ Cloudflare Pages 控制台部署",
            ]
            _apos18 = [_readme18.index(_a18) for _a18 in _anchors18]
            assert _apos18 == sorted(_apos18), _apos18
            assert "<a id=\"maintainer\"></a>" in _readme18
            assert "<summary><b>维护者文档</b> · 自动化链路 / 仓库结构 / Secret 配置 / Cloudflare 部署</summary>" in _readme18
            assert _readme18.index("<a id=\"maintainer\"></a>") < _readme18.index("<summary><b>维护者文档</b>") < _readme18.index("## 🏗️ 自动化链路")
            # 表格版: 主表 5 池 x 3 格式 + 地区表头 + 无胶囊/进度条
            assert "| 订阅池 | 节点数 | Mihomo / Clash YAML | Concord YAML | Base64 TXT |" in _readme18
            for _pool18 in ("🌍 全量总池", "🏠 家宽专区", "🔌 HTTPS/SOCKS5", "🛫 机场专线", "🇨🇳 大陆复测"):
                assert f"| {_pool18} |" in _readme18, _pool18
            assert "| 🌍 全量总池 | **1,234** | — | — | — |" in _readme18
            assert _readme18.count("| 地区 | 节点数 | TXT | YAML | 地区 | 节点数 | TXT | YAML |") == 3
            assert "▰" not in _readme18 and "<details open>" not in _readme18
            assert "<sub>" not in _readme18
            assert "style=for-the-badge" not in _readme18
            assert _readme18.count("· [Raw]") <= 2

            assert "多源聚合 →" in _readme18
            assert "多源 个源聚合" not in _readme18
            assert "每 2 小时自动跑一轮；机场池另有自动发现与注册，14 天冷却轮换。" in _readme18
            assert "家宽使用提醒" in _readme18 and "上游配置同步" in _readme18 and "sync-myclash.yml" in _readme18
            for _bjf18 in ("badge-nodes.json", "badge-residential.json", "badge-updated.json"):
                assert os.path.isfile(os.path.join(_out18, _bjf18)), _bjf18
                assert _bjf18 not in _readme18, _bjf18
            with open(os.path.join(_out18, "badge-nodes.json"), encoding="utf-8") as _bf18:
                _bj18 = json.load(_bf18)
            assert _bj18["schemaVersion"] == 1 and _bj18["label"] == "NODES" and _bj18["message"] == "1,234", _bj18
            with open(os.path.join(_out18, "badge-residential.json"), encoding="utf-8") as _bf18:
                _bj18 = json.load(_bf18)
            assert _bj18["schemaVersion"] == 1 and _bj18["label"] == "RESIDENTIAL" and _bj18["message"] == "56", _bj18
            with open(os.path.join(_out18, "badge-updated.json"), encoding="utf-8") as _bf18:
                _bj18 = json.load(_bf18)
            assert _bj18["schemaVersion"] == 1 and _bj18["label"] == "UPDATED", _bj18
            assert _re18b.fullmatch(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC", _bj18["message"]), _bj18
            assert "前" not in _bj18["message"], _bj18
            with open(os.path.join(_td18, "assets", "stats.svg"), encoding="utf-8") as _sf18:
                _svg18 = _sf18.read()
            for _ct18 in ("真测活", "实测速", "家宽复核"):
                assert _ct18 in _svg18, _ct18
            assert "暂无协议分布" in _svg18
            assert os.path.isfile(os.path.join(_td18, "assets", "subscribe.svg"))
            with open(os.path.join(_td18, "assets", "hero.svg"), encoding="utf-8") as _hf18:
                _hero18 = _hf18.read()
            for _kw18 in ("真测活", "实测速", "家宽复核", "百万海选"):
                assert _kw18 in _hero18, _kw18
            assert f"{1234:,}" in _hero18 and f"≥{mv.MIN_SPEED_MBPS:g} Mbps" in _hero18
            assert "家宽 56" in _hero18 and "机场池 0" in _hero18 and "大陆优选 0" in _hero18 and "每 2 小时更新" in _hero18
            assert "0万" not in _hero18

        # ---------- README v5 活数据: 五池链接 / 地区胶囊 / manifest+health 读取 / hero 协议分桶 ----------
        with _tempfile18.TemporaryDirectory() as _td18v5:
            _assets18v5 = os.path.join(_td18v5, "assets")
            os.makedirs(_assets18v5)
            _out18v5 = os.path.join(_td18v5, "output")
            for _sub18v5 in ("by-country", "residential-by-country", "airport-by-country"):
                os.makedirs(os.path.join(_out18v5, _sub18v5))

            def _wlines18v5(path, n):
                os.makedirs(os.path.dirname(path), exist_ok=True)
                payload = "\n".join(f"vless://u{i}@1.2.3.4:443#n{i}" for i in range(n))
                with open(path, "w", encoding="utf-8") as _f18v5:
                    _f18v5.write(_b64_18.b64encode(payload.encode()).decode())

            for _fn18v5 in (
                "clash.yaml", "concord.yaml", "v2ray.txt",
                "residential-clash.yaml", "residential-concord.yaml", "residential.txt",
                "socks-https-clash.yaml", "socks-https-concord.yaml", "socks-https.txt",
                "airport-clash.yaml", "airport-concord.yaml", "airport.txt",
                "cn-clash.yaml", "cn-concord.yaml", "cn-v2ray.txt", "residential-mihomo.yaml",
            ):
                with open(os.path.join(_out18v5, _fn18v5), "w", encoding="utf-8") as _f18v5:
                    _f18v5.write("x")
            _wlines18v5(os.path.join(_out18v5, "socks-https.txt"), 3)
            _country18v5 = {"HK": 11, "JP": 10, "US": 9, "SG": 8, "DE": 7, "GB": 6, "FR": 5, "NL": 4, "AU": 3, "XX": 2, "OTHER": 1}
            for _cc18v5, _n18v5 in _country18v5.items():
                _wlines18v5(os.path.join(_out18v5, "by-country", f"{_cc18v5}.txt"), _n18v5)
                if _cc18v5 != "NL":
                    with open(os.path.join(_out18v5, "by-country", f"clash-{_cc18v5}.yaml"), "w", encoding="utf-8") as _f18v5:
                        _f18v5.write("x")
            _wlines18v5(os.path.join(_out18v5, "residential-by-country", "TW.txt"), 4)
            with open(os.path.join(_out18v5, "residential-by-country", "clash-TW.yaml"), "w", encoding="utf-8") as _f18v5:
                _f18v5.write("x")
            _wlines18v5(os.path.join(_out18v5, "residential-by-country", "HK.txt"), 2)
            _wlines18v5(os.path.join(_out18v5, "airport-by-country", "SG.txt"), 3)
            with open(os.path.join(_out18v5, "airport-by-country", "clash-SG.yaml"), "w", encoding="utf-8") as _f18v5:
                _f18v5.write("x")
            _wlines18v5(os.path.join(_out18v5, "airport-by-country", "US.txt"), 1)
            with open(os.path.join(_out18v5, "manifest.json"), "w", encoding="utf-8") as _f18v5:
                json.dump({
                    "schema_version": 1,
                    "counts": {"total": 1234, "residential": 56, "residential_total": 56, "residential_uri": 56, "socks_https": 3, "airport": 2, "cn": 5},
                    "protocols": {"vless": 100, "vmess": 50, "shadowsocks": 30, "ss": 5, "hysteria2": 20, "hy2": 4, "trojan": 10, "http": 8, "tuic": 2},
                }, _f18v5, ensure_ascii=False)
            with open(os.path.join(_out18v5, "sources_health.json"), "w", encoding="utf-8") as _f18v5:
                json.dump({"timestamp_utc": "2027-01-02T00:00:00+00:00", "total_sources": 86, "ok_sources": 84, "failed_sources": 2, "total_raw_unique": 1336798, "sources": []}, _f18v5)
            with _patch18.object(mv, "BASEDIR", _td18v5), \
                 _patch18.object(mv, "OUTPUT_DIR", _out18v5), \
                 _patch18.object(mv, "COUNTRY_DIR", os.path.join(_out18v5, "by-country")), \
                 _patch18.object(mv, "RESIDENTIAL_COUNTRY_DIR", os.path.join(_out18v5, "residential-by-country")), \
                 _patch18.object(mv, "AIRPORT_COUNTRY_DIR", os.path.join(_out18v5, "airport-by-country")), \
                 _patch18.object(mv, "FREESUB_ENABLE_VPNGATE", True):
                mv.update_readme(1234, 56, 2)
            with open(os.path.join(_td18v5, "README.md"), encoding="utf-8") as _f18v5:
                _rm18v5 = _f18v5.read()
            assert '<img src="./assets/hero.svg" alt="FreeProxy-sub — 134万候选逐个测活测速，只留 1,234 个能用的" width="100%" />' in _rm18v5
            _cdn18v5 = "https://cdn.jsdelivr.net/gh/krisxu23/FreeProxy-sub@main/output"
            _raw18v5 = "https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output"
            # 主表: 5 池 x 3 格式，仅 CDN 单链 + 折叠复制抽屉
            assert "| 订阅池 | 节点数 | Mihomo / Clash YAML | Concord YAML | Base64 TXT |" in _rm18v5
            for _fn18v5 in ("clash.yaml", "concord.yaml", "v2ray.txt", "residential-clash.yaml", "residential-concord.yaml", "residential.txt", "socks-https-clash.yaml", "socks-https-concord.yaml", "socks-https.txt", "airport-clash.yaml", "airport-concord.yaml", "airport.txt", "cn-clash.yaml", "cn-concord.yaml", "cn-v2ray.txt"):
                assert f"[CDN]({_cdn18v5}/{_fn18v5})" in _rm18v5, _fn18v5
                assert f"[CDN]({_cdn18v5}/{_fn18v5}) · [Raw]" not in _rm18v5, _fn18v5
            assert f"| 🌍 全量总池 | **1,234** | [CDN]({_cdn18v5}/clash.yaml) | [CDN]({_cdn18v5}/concord.yaml) | [CDN]({_cdn18v5}/v2ray.txt) |" in _rm18v5
            assert f"| 🏠 家宽专区 | **56** | [CDN]({_cdn18v5}/residential-clash.yaml) | [CDN]({_cdn18v5}/residential-concord.yaml) | [CDN]({_cdn18v5}/residential.txt) |" in _rm18v5
            assert f"| 🔌 HTTPS/SOCKS5 | **3** | [CDN]({_cdn18v5}/socks-https-clash.yaml) | [CDN]({_cdn18v5}/socks-https-concord.yaml) | [CDN]({_cdn18v5}/socks-https.txt) |" in _rm18v5
            assert f"| 🛫 机场专线 | **2** | [CDN]({_cdn18v5}/airport-clash.yaml) | [CDN]({_cdn18v5}/airport-concord.yaml) | [CDN]({_cdn18v5}/airport.txt) |" in _rm18v5
            assert f"| 🇨🇳 大陆复测 | **5** | [CDN]({_cdn18v5}/cn-clash.yaml) | [CDN]({_cdn18v5}/cn-concord.yaml) | [CDN]({_cdn18v5}/cn-v2ray.txt) |" in _rm18v5
            assert "📋 一键复制订阅直链" in _rm18v5
            assert "<sub>" not in _rm18v5
            assert f"```text\n{_cdn18v5}/clash.yaml\n```" in _rm18v5
            assert f"> 机读索引：[manifest.json]({_cdn18v5}/manifest.json) · [Raw]({_raw18v5}/manifest.json)" in _rm18v5
            # 四个章节标题 + 三个地区表格（每地区一行，仅 CDN，无进度条）
            for _h18v5 in ("## 📌 全部节点总订阅", "## 🏠 住宅 IP 家宽订阅", "## 🔌 HTTPS / SOCKS5 代理订阅", "## 🛫 机场独立线路订阅", "## 🗺️ 国家与地区订阅"):
                assert _h18v5 in _rm18v5, _h18v5
            assert _rm18v5.count("| 地区 | 节点数 | TXT | YAML | 地区 | 节点数 | TXT | YAML |") >= 3  # 家宽/机场/全量(热门+折叠其余)
            _res_tbl = _rm18v5[_rm18v5.index("## 🏠 住宅 IP 家宽订阅"):_rm18v5.index("## 🔌 HTTPS / SOCKS5 代理订阅")]
            _air_tbl = _rm18v5[_rm18v5.index("## 🛫 机场独立线路订阅"):_rm18v5.index("## 🗺️ 国家与地区订阅")]
            _cty_tbl = _rm18v5[_rm18v5.index("## 🗺️ 国家与地区订阅"):_rm18v5.index("## 🏗️ 工作原理")]
            assert f"🇹🇼 台湾 | **4** | [CDN]({_cdn18v5}/residential-by-country/TW.txt) | [CDN]({_cdn18v5}/residential-by-country/clash-TW.yaml)" in _res_tbl
            assert f"🇭🇰 香港 | **2** | [CDN]({_cdn18v5}/residential-by-country/HK.txt) | —" in _res_tbl
            assert _res_tbl.index("香港") < _res_tbl.index("台湾")
            assert f"🇸🇬 新加坡 | **3** | [CDN]({_cdn18v5}/airport-by-country/SG.txt) | [CDN]({_cdn18v5}/airport-by-country/clash-SG.yaml)" in _air_tbl
            assert f"🇺🇸 美国 | **1** | [CDN]({_cdn18v5}/airport-by-country/US.txt) | —" in _air_tbl
            assert f"🇭🇰 香港 | **11** | [CDN]({_cdn18v5}/by-country/HK.txt) | [CDN]({_cdn18v5}/by-country/clash-HK.yaml)" in _cty_tbl
            assert f"🇳🇱 荷兰 | **4** | [CDN]({_cdn18v5}/by-country/NL.txt) | —" in _cty_tbl
            assert _cty_tbl.index("香港") < _cty_tbl.index("日本") < _cty_tbl.index("新加坡") < _cty_tbl.index("美国") < _cty_tbl.index("德国")
            assert "<summary><b>展开其余 3 个地区</b></summary>" in _cty_tbl
            assert f"🇦🇺 澳大利亚 | **3** | [CDN]({_cdn18v5}/by-country/AU.txt) | [CDN]({_cdn18v5}/by-country/clash-AU.yaml)" in _cty_tbl
            assert f"🌐 XX | **2** | [CDN]({_cdn18v5}/by-country/XX.txt) | [CDN]({_cdn18v5}/by-country/clash-XX.yaml)" in _cty_tbl
            assert f"🌍 其他 | **1** | [CDN]({_cdn18v5}/by-country/OTHER.txt) | [CDN]({_cdn18v5}/by-country/clash-OTHER.yaml)" in _cty_tbl
            assert "▰" not in _rm18v5 and "▱" not in _rm18v5
            assert "## 🔌 HTTPS / SOCKS5 代理订阅" in _rm18v5
            _https_sec = _rm18v5[_rm18v5.index("## 🔌 HTTPS / SOCKS5 代理订阅"):_rm18v5.index("## 🛫 机场独立线路订阅")]
            assert f"| 🔌 **HTTPS / SOCKS5 合计** | **3** | [CDN]({_cdn18v5}/socks-https-clash.yaml)" in _https_sec
            assert "当前存活 **3** 个" in _https_sec
            _how18v5 = _rm18v5[_rm18v5.index("## 🏗️ 工作原理"):_rm18v5.index("## 🗺️ 路线图")]
            assert f"`86 个源聚合 → 134万候选去重 → 真实内核测活 → 实测速 ≥{mv.MIN_SPEED_MBPS:g} Mbps → 家宽复核 → 1,234 入池`" in _how18v5
            assert "Concord" not in _how18v5 and "IPPure" not in _how18v5
            assert "```mermaid" in _how18v5 and "flowchart LR" in _how18v5
            for _pb18v5 in ("![VLESS]", "![VMess]", "![Trojan]", "![Shadowsocks]", "![Hysteria2]", "![TUIC]", "![AnyTLS]", "![HTTPS/SOCKS5]"):
                assert _pb18v5 in _how18v5, _pb18v5
            _maint18v5 = _rm18v5[_rm18v5.index("<summary><b>维护者文档</b>"):]
            for _mk18v5 in ("多目标探测池真测活", "家宽使用提醒", "上游配置同步", "sync-myclash.yml", "residential-mihomo.yaml", "## ☁️ Cloudflare Pages 控制台部署"):
                assert _mk18v5 in _maint18v5, _mk18v5
            with open(os.path.join(_assets18v5, "hero.svg"), encoding="utf-8") as _hf18v5:
                _hero18v5 = _hf18v5.read()
            for _hk18v5 in ("VLESS 100", "VMess 50", "SS 35", "Hysteria2 24", "Trojan 10", "其他 10", "家宽 56", "机场池 2", "大陆优选 5"):
                assert _hk18v5 in _hero18v5, _hk18v5
            assert _hero18v5.index("VLESS 100") < _hero18v5.index("SS 35") < _hero18v5.index("Hysteria2 24")
            _z18v5 = os.path.join(_assets18v5, "hero-zero.svg")
            mv.generate_hero_svg(0, 0, 0, 0, 0, {}, mv.MIN_SPEED_MBPS, _z18v5)
            with open(_z18v5, encoding="utf-8") as _zf18v5:
                _zs18v5 = _zf18v5.read()
            assert "0候选逐个测活测速" in _zs18v5 and "0万" not in _zs18v5 and "留存 0.0%" in _zs18v5
            _s18v5 = os.path.join(_assets18v5, "hero-small.svg")
            mv.generate_hero_svg(12, 3, 2, 1, 1234, {"vless": 1}, mv.MIN_SPEED_MBPS, _s18v5)
            with open(_s18v5, encoding="utf-8") as _sf18v5:
                _ss18v5 = _sf18v5.read()
            assert "1,234候选逐个测活测速" in _ss18v5 and "留存 1.0%" in _ss18v5 and "0万" not in _ss18v5 and "1,234万" not in _ss18v5

        # ---------- FREE-37-N08: 临时文件清理 ----------
        with _tempfile18.TemporaryDirectory() as _td18:
            _p18 = os.path.join(_td18, "x.json.gz")
            try:
                mv._write_json_gz(_p18, {"bad": object()})
                raise AssertionError("unserializable payload should raise")
            except TypeError:
                pass
            assert not [f for f in os.listdir(_td18) if ".tmp." in f]
            _out18 = os.path.join(_td18, "out")
            with _patch18.object(mv, "OUTPUT_DIR", _out18):
                try:
                    mv._write_run_status_file("ok", extra={"bad": object()})
                    raise AssertionError("unserializable status should raise")
                except TypeError:
                    pass
            assert not [f for f in os.listdir(_out18) if ".tmp." in f]

        # ---------- FREE-37-N09: _swap_directory 恢复 ----------
        with _tempfile18.TemporaryDirectory() as _td18:
            _final18 = os.path.join(_td18, "final")
            _new18 = os.path.join(_td18, "new")
            _old18 = _final18 + ".old"
            os.makedirs(_old18); os.makedirs(_new18)
            with open(os.path.join(_old18, "old.txt"), "w") as _f18:
                _f18.write("old")
            with open(os.path.join(_new18, "new.txt"), "w") as _f18:
                _f18.write("new")
            mv._swap_directory(_new18, _final18)
            assert os.path.isfile(os.path.join(_final18, "new.txt")) and not os.path.exists(_old18)
            os.makedirs(_old18)
            with open(os.path.join(_old18, "old.txt"), "w") as _f18:
                _f18.write("old")
            _sh18.rmtree(_final18)
            try:
                mv._swap_directory(os.path.join(_td18, "missing_new"), _final18)
                raise AssertionError("missing new dir should raise")
            except OSError:
                pass
            assert os.path.isfile(os.path.join(_final18, "old.txt"))

        # ---------- FREE-37-N10: 缺失 residential/airport 报错 ----------
        with _tempfile18.TemporaryDirectory() as _td18:
            with open(os.path.join(_td18, "v2ray.txt"), "w", encoding="utf-8") as _f18:
                _f18.write(_b64_18.b64encode(b"vless://u@a.com:443?security=tls#n").decode())
            _cfg18 = mv.build_clash_config([{"name": "n", "type": "vless", "server": "a.com", "port": 443, "uuid": "u"}], concord=False)
            with open(os.path.join(_td18, "clash.yaml"), "w", encoding="utf-8") as _f18:
                _yaml18.safe_dump(_cfg18, _f18, allow_unicode=True)
            _errs18 = mv.verify_output_artifacts(_td18)
            assert any("missing output/residential.txt" in e for e in _errs18), _errs18
            assert any("missing output/airport.txt" in e for e in _errs18), _errs18

        # ---------- FREE-41-N06/N12/N16/N18: vpngate_source ----------
        assert vgs._to_int(float("inf"), 0) == 0
        assert vgs._safe_int(float("inf")) == 0
        _rows18 = vgs._parse_mirror_json([{"IP": "1.2.3.4", "config_b64": "YWJj", "Ping": 1e309}])
        assert len(_rows18) == 1 and _rows18[0]["ping"] == 9999
        with _tempfile18.TemporaryDirectory() as _td18:
            _sp18 = os.path.join(_td18, "vpngate_state.json")
            with open(_sp18, "w", encoding="utf-8") as _f18:
                json.dump({"1.2.3.4:1194:udp": {"alive_count": 1e309, "last_seen": 1}}, _f18)
            _st18 = vgs.load_vpngate_state(_sp18)
            assert _st18["1.2.3.4:1194:udp"]["alive_count"] == 0
            vgs.update_vpngate_state(_sp18, ["1.2.3.4:1194:udp"])
            _st18b = vgs.load_vpngate_state(_sp18)
            assert _st18b["1.2.3.4:1194:udp"]["alive_count"] == 1
        _ovpn18 = {"server": "2606:4700:4700::1111", "port": 1194, "proto": "udp", "cipher": "AES-128-CBC", "auth": "SHA1", "ca": "x"}
        _uri18 = vgs.make_vpngate_uri(_ovpn18)
        assert _uri18.startswith("vpngate://[2606:4700:4700::1111]:1194?")
        _ovpn18_v4 = dict(_ovpn18, server="1.2.3.4")
        assert vgs.make_vpngate_uri(_ovpn18_v4).startswith("vpngate://1.2.3.4:1194?")
        def _ovpn18_text(remote):
            return ("proto udp\nremote " + remote + " 1194\ncipher AES-128-CBC\nauth SHA1\n"
                    "<ca>\n-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n</ca>\n")
        for _bad18 in ("127.0.0.1", "10.0.0.1", "192.168.1.1", "169.254.1.1", "0.0.0.0", "224.0.0.1",
                       "[::1]", "[fe80::1]", "[2001:db8::1]", "localhost", "foo.local", "foo.internal"):
            assert vgs.parse_ovpn_safe(_b64_18.b64encode(_ovpn18_text(_bad18).encode()).decode()) is None, _bad18
        for _good18, _srv18 in (("1.2.3.4", "1.2.3.4"), ("[2606:4700:4700::1111]", "2606:4700:4700::1111")):
            _p18 = vgs.parse_ovpn_safe(_b64_18.b64encode(_ovpn18_text(_good18).encode()).decode())
            assert _p18 and _p18["server"] == _srv18, _good18
        assert vgs.parse_ovpn_safe(_b64_18.b64encode(_ovpn18_text("vpn.example.com").encode()).decode()) is None
        assert vgs._pick_str({"a": 0, "b": "x"}, "a", "b") == "x"
        assert vgs._pick({"a": "", "b": 0}, "a", "b") == 0
        _rows18b = vgs._parse_mirror_json([{"OpenVPN_ConfigData_Base64": 0, "config_b64": "YWJj", "IP": "1.2.3.4",
                                            "HostName": 5, "host": "h.example.com", "CountryShort": False, "country_short": "jp"}])
        assert len(_rows18b) == 1 and _rows18b[0]["config_b64"] == "YWJj" and _rows18b[0]["host"] == "h.example.com"
        assert _rows18b[0]["country_short"] == "JP"
        _rows18c = [
            {"host": "h1", "ip": "2606:4700:4700::1111", "score": 1, "ping": 10, "speed": 1, "country_short": "JP",
             "config_b64": _b64_18.b64encode(_ovpn18_text("[2606:4700:4700::1111]").encode()).decode()},
            {"host": "h2", "ip": "2606:4700:4700::1001", "score": 1, "ping": 20, "speed": 1, "country_short": "JP",
             "config_b64": _b64_18.b64encode(_ovpn18_text("[2606:4700:4700::1001]").encode()).decode()},
        ]
        with _patch18.object(vgs, "fetch_vpngate_rows", return_value=(_rows18c, "https://x")), \
             _patch18.object(vgs, "load_vpngate_state", return_value={
                 "2606:4700:4700::1001:1194:udp": {"alive_count": 5, "last_seen": 1},
                 "2606:4700:4700::1111:1194:udp": "bad",
             }):
            _uris18, _ = vgs.fetch_vpngate_uris(state_path="unused")
        assert len(_uris18) == 2 and _uris18[0].startswith("vpngate://[2606:4700:4700::1001]:1194?")

        print("  ✅ 阶段18 全部断言通过 (FREE-35/36/37/41 scripts 修复回归)")
    except Exception as e:
        import traceback as _tbdbg; _tbdbg.print_exc()
        FAIL.append(f"[PHASE18] {type(e).__name__}: {e}")



def _phase19():
    print()
    print("=" * 70)
    print("阶段19: 2026-12-29 第二轮复审 scripts/ 修复回归 (FREE-45/46/47/51)")
    print("=" * 70)
    try:
        from unittest.mock import patch as _patch19
        import tempfile as _tempfile19
        import gzip as _gz19
        import base64 as _b64mod19
        import types as _types19
        import contextlib as _ctx19
        import io as _io19
        import tracemalloc as _tm19
        import threading as _th19

        # ---------- FREE-45-N01: _gunzip_limited flush 不再按上限分配 ----------
        _gz19_small = _gz19.compress(b"hello world")
        _tm19.start()
        try:
            _out19 = mv._gunzip_limited(_gz19_small, max_bytes=64 * 1024 * 1024)
            _cur19, _peak19 = _tm19.get_traced_memory()
        finally:
            _tm19.stop()
        assert _out19 == b"hello world"
        assert _peak19 < 8 * 1024 * 1024, f"flush peak too high: {_peak19}"

        # ---------- FREE-45-N02: 尾部非 gzip 垃圾拒绝, 零填充允许 ----------
        assert mv._gunzip_limited(_gz19.compress(b"AAA") + b"\x00\x00") == b"AAA"
        for _tail19 in (b"garbage", b"\x1f", b"\x1f\x8b\x00"):
            try:
                mv._gunzip_limited(_gz19.compress(b"AAA") + _tail19)
                raise AssertionError(f"trailing garbage must raise: {_tail19!r}")
            except ValueError:
                pass

        # ---------- FREE-45-N03: _is_safe_public_url 使用带超时 DNS ----------
        _pub_info19 = [(mv.socket.AF_INET, mv.socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]
        _priv_info19 = [(mv.socket.AF_INET, mv.socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))]
        with _patch19.object(mv, "_getaddrinfo_timeout", return_value=_pub_info19):
            assert mv._is_safe_public_url("https://example.com/sub") is True
        with _patch19.object(mv, "_getaddrinfo_timeout", return_value=_priv_info19):
            assert mv._is_safe_public_url("https://example.com/sub") is False
        with _patch19.object(mv, "_getaddrinfo_timeout", return_value=[]):
            assert mv._is_safe_public_url("https://example.com/sub") is False
        with _patch19.object(mv, "_getaddrinfo_timeout", side_effect=RuntimeError("dns boom")):
            assert mv._is_safe_public_url("https://example.com/sub") is False

        # ---------- FREE-45-N04: Concord 版本行优先精确匹配/concord 行 ----------
        def _run19(stdout, stderr=""):
            return lambda *a, **k: _types19.SimpleNamespace(returncode=0, stdout=stdout, stderr=stderr)
        with _patch19.object(mv.subprocess, "run", side_effect=_run19("warning: libfoo 1.2.3\nconcord 0.1.1\n")):
            assert mv._verify_concord_exe("concord") == "concord 0.1.1"
        with _patch19.object(mv.subprocess, "run", side_effect=_run19("warning: libfoo 1.2.3\n0.1.1\n")):
            assert mv._verify_concord_exe("concord") == "0.1.1"

        # ---------- FREE-45-N05: UTF-8 BOM + base64 ----------
        _b64_19 = _b64mod19.b64encode(b"vless://u@a.com:443?security=tls#n").decode()
        assert mv.b64_decode("\ufeff" + _b64_19).startswith("vless://")
        assert len(mv.extract_nodes_from_text("\ufeff" + _b64_19)) == 1

        # ---------- FREE-46-N01: classify_and_export 非 dict 项不崩 ----------
        with _ctx19.ExitStack() as _st19:
            for _cm19 in (
                _patch19.object(mv.maxminddb, "open_database", side_effect=RuntimeError("no mmdb")),
                _patch19.object(mv, "_open_openasn_db", return_value=None),
                _patch19.object(mv, "probe_nodes_ippure", return_value=0),
                _patch19.object(mv, "probe_top_nodes_speed", return_value=None),
                _patch19.object(mv, "probe_residential_ai_unlock", return_value=None),
                _patch19.object(mv, "_save_ip_cache", return_value=None),
                _patch19.object(mv, "scamalytics_fraud_score", return_value=-1),
                _patch19.object(mv, "get_rdns", return_value=""),
                _patch19.object(mv, "resolve_host", return_value=""),
            ):
                _st19.enter_context(_cm19)
            _ce19 = mv.classify_and_export(["bad"])
        assert isinstance(_ce19, tuple) and len(_ce19) == 3

        # ---------- FREE-46-N02: 超大整数 fraudScore ----------
        _n19_fs = {"net_type": "datacenter", "confidence": 70, "fraud_score": -1}
        assert mv.apply_ippure_info([_n19_fs], {"isResidential": True, "fraudScore": 10 ** 400}) is True
        assert _n19_fs["fraud_score"] == -1

        # ---------- FREE-46-N03: chain_retest 批次异常不标 _chain_failed ----------
        _res19 = {"raw": "vless://u@1.1.1.1:443?security=tls#r", "alive": True, "is_stalled": False, "mitm_risk": False,
                  "exit_ip": "1.1.1.1", "ippure_checked": True, "net_type": "residential", "confidence": 90,
                  "server": "1.1.1.1", "port": 443, "proto": "vless",
                  "outbound": {"type": "vless", "server": "1.1.1.1", "server_port": 443, "uuid": "u"}}
        _relay19 = {"raw": "vless://r@9.9.9.9:443?security=tls#relay", "alive": True, "is_stalled": False, "mitm_risk": False,
                    "exit_ip": "9.9.9.9", "exit_asn_online": "AS999", "latency_ms": 10, "udp_ok": False,
                    "server": "9.9.9.9", "port": 443, "proto": "vless",
                    "outbound": {"type": "vless", "server": "9.9.9.9", "server_port": 443, "uuid": "relay"}}
        with _patch19.object(mv, "classify_network_type", return_value=("datacenter", 80)), \
             _patch19.object(mv, "test_batch_nodes", side_effect=RuntimeError("batch boom")), \
             _patch19.object(mv, "_open_openasn_db", return_value=None):
            mv.chain_retest([_res19, _relay19])
        assert not _res19.get("_chain_failed")

        # ---------- FREE-46-N04: assess_node_security 畸形 outbound ----------
        assert mv.assess_node_security({"type": 123}, "vmess")[0] is True
        assert mv.assess_node_security({"type": "vmess", "alter_id": "abc"}, "vmess")[0] is True
        assert mv.assess_node_security({"type": "vmess", "alter_id": 1}, "vmess")[0] is False

        # ---------- FREE-46-N05: IPPure 重试不重复计数 ----------
        _m19_1 = {"outbound": {"type": "vless"}, "exit_ip": "1.1.1.1", "net_type": "residential", "confidence": 90, "fraud_score": -1}
        _m19_2 = {"outbound": {"type": "vless"}, "exit_ip": "1.1.1.1", "net_type": "residential", "confidence": 90, "fraud_score": -1}
        _m19_calls = {"n": 0}
        _m19_lock = _th19.Lock()
        class _M19Sess:
            def get(self, url, **kw):
                with _m19_lock:
                    _m19_calls["n"] += 1
                    _n = _m19_calls["n"]
                class _R:
                    status_code = 200
                    def json(self):
                        return {"ip": "9.9.9.9" if _n == 1 else "1.1.1.1", "countryCode": "JP",
                                "isResidential": True, "isBroadcast": False, "fraudScore": 5}
                return _R()
        class _Live19:
            returncode = None
            def poll(self):
                return None
        _ports19 = iter([51234, 51235, 51236, 51237])
        _buf19 = _io19.StringIO()
        with _tempfile19.TemporaryDirectory() as _td19, \
             _patch19.object(mv, "_mihomo_exe", return_value=__file__), \
             _patch19.object(mv, "IPPURE_WORKERS", 1), \
             _patch19.object(mv, "_alloc_socks_port", side_effect=lambda: next(_ports19)), \
             _patch19.object(mv, "build_batch_test_config", side_effect=lambda pairs, **kw: {"listeners": [{"port": p, "proxy": f"node-{i}"} for i, (_, p) in enumerate(pairs)]}), \
             _patch19.object(mv, "_start_mihomo", return_value=_Live19()), \
             _patch19.object(mv, "_wait_ready_ports", side_effect=lambda proc, ports, **kw: list(ports)), \
             _patch19.object(mv, "_stop_mihomo", return_value=None), \
             _patch19.object(mv, "get_probe_session", return_value=_M19Sess()), \
             _patch19.object(mv.tempfile, "mkdtemp", return_value=_td19):
            with _ctx19.redirect_stdout(_buf19):
                mv.probe_nodes_ippure([_m19_1, _m19_2], label="p19-mismatch")
        _log19 = _buf19.getvalue()
        assert _m19_calls["n"] == 2
        assert "命中 1/1" in _log19 and "命中 2/1" not in _log19, _log19
        assert _m19_1.get("ippure_checked") and _m19_2.get("ippure_checked")

        # ---------- FREE-46-N06: 端口分配中途失败释放前缀 ----------
        _real_alloc19 = mv._alloc_socks_port
        _alloc_calls19 = {"n": 0}
        def _alloc19():
            _alloc_calls19["n"] += 1
            if _alloc_calls19["n"] == 1:
                return _real_alloc19()
            raise RuntimeError("port boom")
        with _patch19.object(mv, "_RESERVED_PORT_SOCKS", {}), \
             _patch19.object(mv, "_ALLOCATED_PORTS", {}), \
             _patch19.object(mv, "_alloc_socks_port", side_effect=_alloc19):
            try:
                mv._alloc_socks_ports(2)
                raise AssertionError("port allocation failure should raise")
            except RuntimeError:
                pass
            assert mv._RESERVED_PORT_SOCKS == {}

        # ---------- FREE-46-N07: classify_and_export 字段类型损坏 ----------
        _corrupt19 = [
            {"raw": 123, "server": 123, "port": [443], "proto": 123, "confidence": "abc",
             "speed_bps": "abc", "speed_mbps": "abc", "exit_ip": 123, "latency_ms": "abc"},
            {"raw": "vless://u@1.2.3.4:443?security=tls#n", "server": "1.2.3.4", "port": 443, "proto": "vless",
             "outbound": {"type": "vless", "server": "1.2.3.4", "server_port": 443, "uuid": "u", "tls": {"enabled": True}},
             "exit_ip": "1.2.3.4", "latency_ms": 50, "speed_bps": "abc", "speed_mbps": 30.0,
             "confidence": "abc", "ippure_checked": True, "net_type": "datacenter", "fraud_score": 10},
        ]
        with _ctx19.ExitStack() as _st19:
            for _cm19 in (
                _patch19.object(mv.maxminddb, "open_database", side_effect=RuntimeError("no mmdb")),
                _patch19.object(mv, "_open_openasn_db", return_value=None),
                _patch19.object(mv, "probe_nodes_ippure", return_value=0),
                _patch19.object(mv, "probe_top_nodes_speed", return_value=None),
                _patch19.object(mv, "probe_residential_ai_unlock", return_value=None),
                _patch19.object(mv, "_save_ip_cache", return_value=None),
                _patch19.object(mv, "scamalytics_fraud_score", return_value=-1),
                _patch19.object(mv, "get_rdns", return_value=""),
                _patch19.object(mv, "resolve_host", return_value=""),
            ):
                _st19.enter_context(_cm19)
            _ce19b = mv.classify_and_export(_corrupt19)
        assert isinstance(_ce19b, tuple) and len(_ce19b) == 3
        with _patch19.object(mv, "_open_openasn_db", return_value=None), \
             _patch19.object(mv, "classify_network_type", return_value=("datacenter", 80)), \
             _patch19.object(mv, "test_batch_nodes", return_value=[]):
            _cr19 = {"raw": 123, "server": 123, "port": [443], "proto": 123, "alive": True, "is_stalled": False,
                     "mitm_risk": False, "exit_ip": 123, "latency_ms": "abc", "outbound": "notadict"}
            mv.chain_retest(["bad", _cr19])

        # ---------- FREE-46-N08: test_batch_nodes 配置异常走二分回退 ----------
        _reserved19 = {}
        with _patch19.object(mv, "_RESERVED_PORT_SOCKS", _reserved19), \
             _patch19.object(mv, "_ALLOCATED_PORTS", {}), \
             _patch19.object(mv, "build_batch_test_config", side_effect=RuntimeError("cfg boom")), \
             _patch19.object(mv, "test_single_node", return_value={"alive": True, "raw": "x"}) as _ts19:
            _tb19 = mv.test_batch_nodes([("a", {}, "a", 1, "vless"), ("b", {}, "b", 1, "vless")])
        assert len(_tb19) == 2 and _ts19.call_count == 2
        assert _reserved19 == {}

        # ---------- FREE-47-N01: export_all 非 dict outbound ----------
        with _tempfile19.TemporaryDirectory() as _td19:
            _out19 = os.path.join(_td19, "out")
            _good19 = {"raw": "vless://u@1.2.3.4:443?security=tls#n", "server": "1.2.3.4", "port": 443, "proto": "vless",
                       "outbound": {"type": "vless", "server": "1.2.3.4", "server_port": 443, "uuid": "u", "tls": {"enabled": True}},
                       "country": "US", "net_type": "datacenter", "confidence": 90, "fraud_score": 10,
                       "latency_ms": 50, "speed_mbps": 30.0}
            _bad19 = dict(_good19, outbound="notadict")
            with _patch19.object(mv, "OUTPUT_DIR", _out19), \
                 _patch19.object(mv, "COUNTRY_DIR", os.path.join(_out19, "by-country")), \
                 _patch19.object(mv, "RESIDENTIAL_COUNTRY_DIR", os.path.join(_out19, "residential-by-country")), \
                 _patch19.object(mv, "AIRPORT_COUNTRY_DIR", os.path.join(_out19, "airport-by-country")), \
                 _patch19.object(mv, "VPNGATE_STATE_PATH", os.path.join(_out19, "vpngate_state.json")), \
                 _patch19.object(mv, "RUNTIME_DIR", os.path.join(_td19, "runtime")):
                _exp19 = mv.export_all([_good19, _bad19], [_bad19], [_good19, _bad19])
        assert _exp19 == (1, 0, 0), _exp19

        # ---------- FREE-47-N03: main() 初始 running 写入失败仍写 failed ----------
        with _tempfile19.TemporaryDirectory() as _td19:
            _out19 = os.path.join(_td19, "out")
            os.makedirs(_out19)
            with open(os.path.join(_out19, "last_run_status.json"), "w", encoding="utf-8") as _f19:
                json.dump({"status": "ok", "exported": 999}, _f19)
            _real_write19 = mv._write_run_status_file
            def _write19(status, *a, **k):
                if status == "running":
                    raise OSError("disk full")
                return _real_write19(status, *a, **k)
            def _fake_main19():
                try:
                    _write19("running", "main started", phase="main")
                except OSError:
                    pass
                raise RuntimeError("boom after running write failed")
            with _patch19.object(mv, "OUTPUT_DIR", _out19), \
                 _patch19.object(mv, "_main_impl", side_effect=_fake_main19), \
                 _patch19.object(mv, "_write_run_status_file", side_effect=_write19):
                try:
                    mv.main()
                    raise AssertionError("main should raise")
                except RuntimeError:
                    pass
            with open(os.path.join(_out19, "last_run_status.json"), encoding="utf-8") as _f19:
                _st19 = json.load(_f19)
            assert _st19["status"] == "failed", _st19

        # ---------- FREE-47-N04: prepare 清理旧分片 ----------
        with _tempfile19.TemporaryDirectory() as _td19:
            _sd19 = os.path.join(_td19, "shards")
            os.makedirs(_sd19)
            for _fn19 in ("shard-0.json.gz", "shard-1.json.gz", "meta.json.gz", "keep.txt"):
                with open(os.path.join(_sd19, _fn19), "w", encoding="utf-8") as _f19:
                    _f19.write("old")
            _uri19 = "vless://11111111-1111-1111-1111-111111111111@1.1.1.1:443?security=tls#n1"
            with _patch19.object(mv, "fetch_raw_nodes", return_value=[_uri19]), \
                 _patch19.object(mv, "OUTPUT_DIR", os.path.join(_td19, "out")), \
                 _patch19.object(mv, "RESIDENTIAL_STATE_PATH", os.path.join(_td19, "out", "residential_state.json")), \
                 _patch19.object(mv, "RAW_SOURCE_MAP", {_uri19: "https://example.com/sub.txt"}), \
                 _patch19.object(mv, "load_residential_state", return_value={}):
                mv.run_stage_prepare(1, _sd19)
            assert os.path.isfile(os.path.join(_sd19, "shard-0.json.gz"))
            assert os.path.isfile(os.path.join(_sd19, "meta.json.gz"))
            assert not os.path.exists(os.path.join(_sd19, "shard-1.json.gz"))
            assert os.path.isfile(os.path.join(_sd19, "keep.txt"))

        # ---------- FREE-47-N05: enrich 预过滤阈值取 max ----------
        _en19 = {"exit_ip": "1.2.3.4", "exit_country_online": "US", "exit_asn_online": 123,
                 "exit_asn_org_online": "X", "latency_ms": 700, "net_type": "datacenter",
                 "confidence": 80, "fraud_score": -1, "proto": "vless",
                 "outbound": {"type": "vless", "server": "1.2.3.4", "server_port": 443, "uuid": "u", "tls": {"enabled": True}}}
        _en19_bad = {"raw": 123, "server": 123, "port": [443], "proto": 123, "exit_ip": 123,
                     "latency_ms": "abc", "confidence": "abc", "outbound": "notadict"}
        _cap19 = {"ippure": [], "speed": []}
        with _patch19.object(mv, "_mihomo_exe", return_value=__file__), \
             _patch19.object(mv, "_open_openasn_db", return_value=None), \
             _patch19.object(mv.maxminddb, "open_database", side_effect=RuntimeError("no mmdb")), \
             _patch19.object(mv, "_get_all_residential_asns", return_value=set()), \
             _patch19.object(mv, "RES_MAX_LATENCY_MS", 500), \
             _patch19.object(mv, "MAX_LATENCY_MS", 800), \
             _patch19.object(mv, "probe_nodes_ippure", side_effect=lambda nodes, **kw: _cap19["ippure"].extend(nodes) or 0), \
             _patch19.object(mv, "probe_top_nodes_speed", side_effect=lambda res, non, **kw: _cap19["speed"].extend(res + non)):
            mv._enrich_shard_alive([_en19, _en19_bad], 0)
        assert len(_cap19["ippure"]) == 1 and len(_cap19["speed"]) == 1, _cap19

        # ---------- FREE-47-N06: _meta_int 拒绝字符串/浮点 ----------
        for _bad_meta19 in ("1", 1.5):
            with _tempfile19.TemporaryDirectory() as _td19:
                _sd19 = os.path.join(_td19, "shards")
                _rd19 = os.path.join(_td19, "results")
                _od19 = os.path.join(_td19, "out")
                os.makedirs(_sd19); os.makedirs(_rd19); os.makedirs(_od19)
                _meta19 = {"shard_count": _bad_meta19, "raw_count": 1, "parse_fail": 0, "deduped_count": 1,
                           "sources": [], "raw_source_counts": {}, "dedup_extra": {}}
                with _gz19.open(os.path.join(_sd19, "meta.json.gz"), "wb") as _gf19:
                    _gf19.write(json.dumps(_meta19).encode())
                with _patch19.object(mv, "OUTPUT_DIR", _od19), \
                     _patch19.object(mv, "ensure_directories", return_value=None), \
                     _patch19.object(mv, "setup_environment", return_value=None):
                    try:
                        mv.run_stage_merge(_sd19, _rd19)
                        raise AssertionError(f"meta shard_count {_bad_meta19!r} should be rejected")
                    except RuntimeError:
                        pass
                with open(os.path.join(_od19, "last_run_status.json"), encoding="utf-8") as _f19:
                    _st19 = json.load(_f19)
                assert _st19["status"] == "aborted_corrupt_meta", _st19

        # ---------- FREE-51-N08: VPNGate 超长端口/单行异常隔离 ----------
        _long_port19 = "proto udp\nremote 1.2.3.4 " + "9" * 5000 + "\ncipher AES-128-CBC\nauth SHA1\n<ca>\n-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n</ca>\n"
        assert vgs.parse_ovpn_safe(_b64mod19.b64encode(_long_port19.encode()).decode()) is None
        _good_ovpn19 = "proto udp\nremote 1.2.3.4 1194\ncipher AES-128-CBC\nauth SHA1\n<ca>\n-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n</ca>\n"
        _rows19 = [
            {"host": "bad.example", "country_short": "JP", "config_b64": _b64mod19.b64encode(_long_port19.encode()).decode(), "ping": 1, "score": 1},
            {"host": "good.example", "country_short": "JP", "config_b64": _b64mod19.b64encode(_good_ovpn19.encode()).decode(), "ping": 1, "score": 1},
        ]
        with _patch19.object(vgs, "fetch_vpngate_rows", return_value=(_rows19, "https://example.com")):
            _uris19, _src19 = vgs.fetch_vpngate_uris(session=None, state_path=None, target_countries=(), max_candidates=10)
        assert len(_uris19) == 1 and _uris19[0].startswith("vpngate://1.2.3.4:1194"), _uris19

        print("  ✅ 阶段19 全部断言通过 (FREE-45/46/47/51 第二轮复审修复回归)")
    except Exception as e:
        FAIL.append(f"[PHASE19] {type(e).__name__}: {e}")



def _phase20():
    print()
    print("=" * 70)
    print("阶段20: 2026-12-29 第三轮复审 scripts/ 修复回归 (FREE-55/56/57/61)")
    print("=" * 70)
    try:
        from unittest.mock import patch as _patch20
        import tempfile as _tempfile20
        import gzip as _gz20
        import base64 as _b64_20
        import types as _types20
        import contextlib as _ctx20
        import time as _time20
        import os as _os20
        import sys as _sys20
        import json as _json20
        import threading as _th20

        def _ovpn20(remote="1.2.3.4 1194", proto="proto udp"):
            lines = []
            if proto is not None:
                lines.append(proto)
            lines.extend([
                f"remote {remote}",
                "cipher AES-128-CBC",
                "auth SHA1",
                "<ca>",
                "-----BEGIN CERTIFICATE-----",
                "AAA",
                "-----END CERTIFICATE-----",
                "</ca>",
            ])
            return _b64_20.b64encode("\n".join(lines).encode()).decode()

        class _Sock20:
            def __init__(self, ip=None, fail=False):
                self.ip = ip
                self.fail = fail
            def getpeername(self):
                if self.fail:
                    raise OSError("no peer")
                return (self.ip, 12345)

        class _Conn20:
            host = "example.com"
            port = 443

        class _SocksConn20:
            _socks_options = {"proxy_host": "127.0.0.1", "proxy_port": 1080}

        class _Raw20:
            _connection = _SocksConn20()

        class _Resp20:
            raw = _Raw20()
            def close(self):
                pass

        # FREE-55-N01: peer 记录 via_proxy / SOCKS 兜底 / by_host 上限 / 请求清理
        mv._PEER_RECORD.request = None
        mv._PEER_RECORD.by_host = {}
        mv._PEER_RECORD.last = None
        mv._record_connection_peer(_Conn20(), _Sock20("93.184.216.34"))
        assert mv._PEER_RECORD.last["ip"] == "93.184.216.34"
        mv._set_peer_request("https://example.com/x")
        mv._record_connection_peer(_Conn20(), _Sock20("93.184.216.34"))
        assert mv._get_peer_record("https://example.com/x")["ip"] == "93.184.216.34"
        mv._record_connection_peer(_SocksConn20(), _Sock20(fail=True), via_proxy=True)
        assert mv._PEER_RECORD.last["ip"] == "127.0.0.1" and mv._PEER_RECORD.last["proxy"] is True
        for _i20 in range(300):
            _c20 = _Conn20()
            _c20.host = f"h{_i20}.example.com"
            mv._record_connection_peer(_c20, _Sock20("93.184.216.34"))
        assert len(mv._PEER_RECORD.by_host) <= 256
        mv._clear_peer_request()
        assert mv._PEER_RECORD.request is None

        class _BadSess20:
            def get(self, *a, **k):
                raise RuntimeError("boom")

        with _patch20.object(mv, "_is_safe_public_url", return_value=True), \
             _patch20.object(mv, "get_direct_session", return_value=_BadSess20()):
            try:
                mv.http_get("https://example.com/x")
                raise AssertionError("http_get should raise")
            except RuntimeError:
                pass
        assert getattr(mv._PEER_RECORD, "request", None) is None
        with _tempfile20.TemporaryDirectory() as _td20:
            with _patch20.object(mv, "_is_safe_public_url", return_value=True), \
                 _patch20.object(mv, "get_direct_session", return_value=_BadSess20()), \
                 _patch20.object(mv.time, "sleep", return_value=None):
                try:
                    mv.download_file("https://example.com/x", _os20.path.join(_td20, "x.bin"), retries=1)
                    raise AssertionError("download_file should raise")
                except RuntimeError:
                    pass
        assert getattr(mv._PEER_RECORD, "request", None) is None

        # FREE-55-N02: SOCKS 代理识别与放行
        assert mv._response_via_proxy(_Resp20()) is True
        mv._assert_public_peer(_Resp20(), "https://example.com/x", {"ip": "127.0.0.1", "proxy": True}, url_validated=True)
        with _patch20.object(mv, "_is_safe_public_url", return_value=True):
            mv._assert_public_peer(_Resp20(), "https://example.com/x", {"ip": "127.0.0.1", "proxy": True})
        class _RemoteSocksConn20:
            host = "example.com"
            port = 443
            _socks_options = {"proxy_host": "10.0.0.1", "proxy_port": 1080}
        class _RawRemote20:
            _connection = _RemoteSocksConn20()
        class _RespRemote20:
            raw = _RawRemote20()
            def close(self):
                pass
        try:
            mv._assert_public_peer(_RespRemote20(), "https://example.com/x", {"ip": "10.0.0.1", "proxy": True}, url_validated=True)
            raise AssertionError("remote proxy must be blocked")
        except ValueError:
            pass
        with _patch20.dict(_os20.environ, {"FREESUB_ALLOW_REMOTE_PROXY": "1"}):
            mv._assert_public_peer(_RespRemote20(), "https://example.com/x", {"ip": "10.0.0.1", "proxy": True}, url_validated=True)
        _adapter20 = mv._PeerRecordingHTTPAdapter()
        _mgr20 = _adapter20.proxy_manager_for("socks5://127.0.0.1:1080")
        assert _mgr20.pool_classes_by_scheme["http"].__name__ == "_PeerSOCKSHTTPConnectionPool"
        assert _mgr20.pool_classes_by_scheme["https"].__name__ == "_PeerSOCKSHTTPSConnectionPool"

        # FREE-55-N03: URL 校验独立 DNS 信号量 + 代理路径不重复 DNS
        _sem20 = _th20.Semaphore(1)
        _sem20.acquire()
        try:
            _t0_20 = _time20.monotonic()
            assert mv._getaddrinfo_timeout("example.com", timeout=0.01, sem=_sem20) == []
            assert _time20.monotonic() - _t0_20 < 0.5
        finally:
            _sem20.release()
        _cap20 = {}
        def _fake_dns20(host, timeout=3.0, sem=None):
            _cap20["sem"] = sem
            return [(mv.socket.AF_INET, mv.socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]
        with _patch20.object(mv, "_getaddrinfo_timeout", side_effect=_fake_dns20):
            assert mv._is_safe_public_url("https://example.com/x") is True
        assert _cap20.get("sem") is mv._URL_VALIDATE_DNS_SEM
        with _patch20.object(mv, "_is_safe_public_url", side_effect=AssertionError("should not call")):
            mv._assert_public_peer(_Resp20(), "https://example.com/x", {"ip": "127.0.0.1", "proxy": True}, url_validated=True)

        # FREE-55-N04: Concord 仅精确匹配 concord 行
        def _run20(stdout, stderr=""):
            return lambda *a, **k: _types20.SimpleNamespace(returncode=0, stdout=stdout, stderr=stderr)
        with _patch20.object(mv.subprocess, "run", side_effect=_run20("concord 0.1.1-rc1\n0.1.1\n")):
            try:
                mv._verify_concord_exe("concord")
                raise AssertionError("prerelease concord line must fail")
            except RuntimeError:
                pass
        with _patch20.object(mv.subprocess, "run", side_effect=_run20("warning: libfoo 1.2.3\nconcord 0.1.1\n")):
            assert mv._verify_concord_exe("concord") == "concord 0.1.1"

        # FREE-55-N05: 延迟安全解析
        assert mv._safe_latency_ms({"latency_ms": "120"}) == 120
        for _bad20 in (10 ** 400, float("inf"), float("nan"), -5, 10 ** 8, True, "abc"):
            assert mv._safe_latency_ms({"latency_ms": _bad20}) == 99999
        assert mv.compute_node_score({"latency_ms": 10 ** 400}) == 0.0

        # FREE-55-N06: prefilter outbound 非 dict 不崩
        with _patch20.object(mv, "_open_openasn_db", return_value=None), \
             _patch20.object(mv, "_load_extra_residential_asns", return_value=set()), \
             _patch20.object(mv, "resolve_hosts", return_value=[]):
            _res20 = mv.prefilter_candidates([("raw20", "bad-outbound", "1.2.3.4", 443, "openvpn")])
        assert len(_res20) == 1

        # FREE-56-N01: org/net_type 归一化
        _n20 = mv._normalize_node_fields({"org": 123, "exit_asn_org_online": None, "net_type": "Weird"})
        assert _n20["org"] == "123" and _n20["exit_asn_org_online"] == "" and _n20["net_type"] == "unknown"
        _t20, _c20 = mv.classify_network_type("1.2.3.4", "US", None, 123, allow_rdns=False)
        assert isinstance(_t20, str) and isinstance(_c20, int)

        # FREE-56-N02: chain_retest 入口先归一化
        _r20 = {"raw": "vless://u@1.2.3.4:443?security=tls#n", "alive": True, "is_stalled": False, "mitm_risk": False,
                "exit_ip": "1.2.3.4", "ippure_checked": True, "net_type": "residential", "confidence": 90,
                "server": "1.2.3.4", "port": 443, "proto": "vless", "org": 123,
                "outbound": {"type": "vless", "server": "1.2.3.4", "server_port": 443, "uuid": "u", "tls": {"enabled": True}}}
        with _patch20.object(mv.maxminddb, "open_database", side_effect=RuntimeError("no mmdb")), \
             _patch20.object(mv, "_open_openasn_db", return_value=None):
            mv.chain_retest([_r20], deadline_ts=_time20.time() - 1)
        assert _r20["org"] == "123"

        # FREE-56-N03: tested_out 只标记实际测试节点
        _seen20 = set()
        with _patch20.object(mv, "test_single_node", return_value=None):
            mv.test_batch_nodes([("raw-single", {}, "1.2.3.4", 443, "vless")], tested_out=_seen20)
        assert _seen20 == {"raw-single"}
        _seen20b = set()
        with _patch20.object(mv, "_alloc_socks_ports", return_value=[50000, 50001]), \
             _patch20.object(mv, "_release_reserved_ports", return_value=None), \
             _patch20.object(mv, "build_batch_test_config", return_value={"listeners": []}), \
             _patch20.object(mv, "test_single_node", return_value=None):
            mv.test_batch_nodes([("r1", {}, "1.2.3.4", 443, "vless"), ("r2", {}, "1.2.3.5", 443, "vless")], tested_out=_seen20b)
        assert _seen20b == {"r1", "r2"}

        _relay20 = {"raw": "vless://relay@9.9.9.9:443?security=tls#relay", "alive": True, "is_stalled": False, "mitm_risk": False,
                    "exit_ip": "9.9.9.9", "exit_asn_online": 999, "latency_ms": 10, "udp_ok": False,
                    "server": "9.9.9.9", "port": 443, "proto": "vless",
                    "outbound": {"type": "vless", "server": "9.9.9.9", "server_port": 443, "uuid": "relay", "tls": {"enabled": True}}}
        _r1_20 = dict(_r20); _r1_20["raw"] = "vless://u1@1.1.1.1:443?security=tls#r1"; _r1_20["server"] = "1.1.1.1"; _r1_20["exit_ip"] = "1.1.1.1"
        _r2_20 = dict(_r20); _r2_20["raw"] = "vless://u2@1.1.1.2:443?security=tls#r2"; _r2_20["server"] = "1.1.1.2"; _r2_20["exit_ip"] = "1.1.1.2"
        def _fake_batch20(batch, chain_relay=None, fast_liveness=False, tested_out=None):
            if tested_out is not None:
                tested_out.add(batch[0][0])
            return []
        with _patch20.object(mv.maxminddb, "open_database", side_effect=RuntimeError("no mmdb")), \
             _patch20.object(mv, "_open_openasn_db", return_value=None), \
             _patch20.object(mv, "test_batch_nodes", _fake_batch20):
            mv.chain_retest([_r1_20, _r2_20, _relay20])
        assert _r1_20.get("_chain_failed") and not _r2_20.get("_chain_failed")

        # FREE-56-N04: 空 raw / 重复 raw 候选跳过
        _r1_20.pop("_chain_failed", None)
        _empty20 = dict(_r20); _empty20["raw"] = ""
        _dup20 = dict(_r1_20)
        _dup20.pop("_chain_failed", None)
        with _patch20.object(mv.maxminddb, "open_database", side_effect=RuntimeError("no mmdb")), \
             _patch20.object(mv, "_open_openasn_db", return_value=None), \
             _patch20.object(mv, "test_batch_nodes", _fake_batch20):
            mv.chain_retest([_empty20, _r1_20, _dup20, _relay20])
        assert not _empty20.get("_chain_failed") and not _dup20.get("_chain_failed")

        # FREE-56-N05: IPPure 二段晋升需满足家宽延迟/速度门槛
        _slow20 = {"raw": "vless://slow@1.2.3.4:443?security=tls#slow", "alive": True, "is_stalled": False, "mitm_risk": False,
                   "exit_ip": "1.2.3.4", "server": "1.2.3.4", "port": 443, "proto": "vless",
                   "net_type": "datacenter", "confidence": 70, "latency_ms": 50, "speed_mbps": 30.0, "speed_probed": True,
                   "exit_asn_org_online": "ColoCrossing",
                   "udp_ok": True, "dns_ok": True, "fraud_score": -1,
                   "outbound": {"type": "vless", "server": "1.2.3.4", "server_port": 443, "uuid": "slow", "tls": {"enabled": True}}}
        _fast20 = {"raw": "vless://fast@1.2.3.5:443?security=tls#fast", "alive": True, "is_stalled": False, "mitm_risk": False,
                   "exit_ip": "1.2.3.5", "server": "1.2.3.5", "port": 443, "proto": "vless",
                   "net_type": "datacenter", "confidence": 70, "latency_ms": 30, "speed_mbps": 60.0, "speed_probed": True,
                   "exit_asn_org_online": "ColoCrossing",
                   "udp_ok": True, "dns_ok": True, "fraud_score": -1,
                   "outbound": {"type": "vless", "server": "1.2.3.5", "server_port": 443, "uuid": "fast", "tls": {"enabled": True}}}
        def _fake_ippure20(nodes, label="", deadline_ts=None):
            for _n in nodes:
                _n["ippure_checked"] = True
                _n["net_type"] = "residential"
                _n["confidence"] = 90
            return len(nodes)
        with _patch20.object(mv, "RES_MAX_LATENCY_MS", 40), \
             _patch20.object(mv, "RES_MIN_SPEED_MBPS", 50.0), \
             _patch20.object(mv.maxminddb, "open_database", side_effect=RuntimeError("no mmdb")), \
             _patch20.object(mv, "_open_openasn_db", return_value=None), \
             _patch20.object(mv, "probe_nodes_ippure", side_effect=_fake_ippure20), \
             _patch20.object(mv, "probe_top_nodes_speed", return_value=None), \
             _patch20.object(mv, "probe_residential_ai_unlock", return_value=None), \
             _patch20.object(mv, "_save_ip_cache", return_value=None), \
             _patch20.object(mv, "get_rdns", return_value=""):
            _uniq20, _res20b, _non20 = mv.classify_and_export([_slow20, _fast20])
        assert _fast20["raw"] in {n.get("raw") for n in _res20b}
        assert _slow20["raw"] in {n.get("raw") for n in _non20}

        # FREE-56-N06: probe 配置写入失败清理临时目录
        with _tempfile20.TemporaryDirectory() as _td20:
            _exe20 = _os20.path.join(_td20, "concord.exe")
            with open(_exe20, "wb") as _f20:
                _f20.write(b"x" * 2048)
            _node20 = {"outbound": {"type": "vless"}, "exit_ip": "1.2.3.4"}
            with _patch20.object(mv, "RUNTIME_DIR", _td20), \
                 _patch20.object(mv, "_mihomo_exe", return_value=_exe20), \
                 _patch20.object(mv, "_alloc_socks_ports", return_value=[50000]), \
                 _patch20.object(mv, "_release_reserved_ports", return_value=None), \
                 _patch20.object(mv, "build_batch_test_config", return_value={"listeners": [{"port": 50000, "proxy": "node-0"}]}), \
                 _patch20.object(mv.yaml, "safe_dump", side_effect=RuntimeError("dump boom")), \
                 _patch20.object(mv, "FREESUB_ENABLE_IPPURE", True):
                mv.probe_nodes_ippure([_node20], label="p20")
                mv.probe_top_nodes_speed([_node20], [])
                mv.probe_residential_ai_unlock([_node20])
            assert not [d for d in _os20.listdir(_td20) if d.startswith(("mh_ipp_", "mh_spd_", "mh_ai_"))]

        # FREE-57-N01: _read_json_gz 解压上限
        with _tempfile20.TemporaryDirectory() as _td20:
            _jp20 = _os20.path.join(_td20, "a.json.gz")
            with _gz20.open(_jp20, "wt", encoding="utf-8") as _f20:
                _json20.dump({"x": "a" * 1000}, _f20)
            with _patch20.object(mv, "MAX_JSON_GZ_BYTES", 100):
                try:
                    mv._read_json_gz(_jp20)
                    raise AssertionError("gzip limit must raise")
                except ValueError:
                    pass
            assert mv._read_json_gz(_jp20) == {"x": "a" * 1000}

        # FREE-57-N02/N03: 产物门禁非字符串引用与必需文件/目录
        with _tempfile20.TemporaryDirectory() as _td20:
            _out20 = _os20.path.join(_td20, "out")
            _os20.makedirs(_out20)
            with open(_os20.path.join(_out20, "v2ray.txt"), "w", encoding="utf-8") as _f20:
                _f20.write(_b64_20.b64encode(b"vless://u@a.com:443?security=tls#n").decode())
            _cfg20 = {"proxies": [{"name": 123, "type": "vless", "server": "a.com", "port": 443, "uuid": "u"},
                                  {"name": "p2", "type": "vless", "server": "a.com", "port": 443, "uuid": "u", "dialer-proxy": 123}],
                      "proxy-groups": [{"name": "PROXY", "type": "select", "proxies": [123, "p2"]}],
                      "rules": ["MATCH,PROXY"]}
            import yaml as _yaml20
            with open(_os20.path.join(_out20, "clash.yaml"), "w", encoding="utf-8") as _f20:
                _yaml20.safe_dump(_cfg20, _f20, allow_unicode=True)
            with open(_os20.path.join(_out20, "concord.yaml"), "w", encoding="utf-8") as _f20:
                _yaml20.safe_dump(_cfg20, _f20, allow_unicode=True)
            open(_os20.path.join(_out20, "residential.txt"), "w").close()
            open(_os20.path.join(_out20, "airport.txt"), "w").close()
            _errs20 = mv.verify_output_artifacts(_out20)
            assert any("invalid Clash group ref" in e for e in _errs20)
            assert any("invalid dialer-proxy ref" in e for e in _errs20)
            assert any("missing output/concord.yaml" in e for e in _errs20) is False
            assert any("missing output/by-country/" in e for e in _errs20)
            assert any("missing output/residential-by-country/" in e for e in _errs20)
            assert any("missing output/airport-by-country/" in e for e in _errs20)
        with _tempfile20.TemporaryDirectory() as _td20:
            _out20 = _os20.path.join(_td20, "out")
            _os20.makedirs(_out20)
            with open(_os20.path.join(_out20, "v2ray.txt"), "w", encoding="utf-8") as _f20:
                _f20.write(_b64_20.b64encode(b"vless://u@a.com:443?security=tls#n").decode())
            with open(_os20.path.join(_out20, "clash.yaml"), "w", encoding="utf-8") as _f20:
                _yaml20.safe_dump({"proxies": [{"name": "n", "type": "vless", "server": "a.com", "port": 443, "uuid": "u"}],
                                   "proxy-groups": [{"name": "PROXY", "type": "select", "proxies": ["n"]}],
                                   "rules": ["MATCH,PROXY"]}, _f20, allow_unicode=True)
            open(_os20.path.join(_out20, "residential.txt"), "w").close()
            open(_os20.path.join(_out20, "airport.txt"), "w").close()
            _errs20b = mv.verify_output_artifacts(_out20)
            assert any("missing output/concord.yaml" in e for e in _errs20b)

        # FREE-57-N04: probe 坏行跳过 + merge 字段归一化/回填
        with _tempfile20.TemporaryDirectory() as _td20:
            _sd20 = _os20.path.join(_td20, "shards")
            _out20 = _os20.path.join(_td20, "out")
            _os20.makedirs(_sd20); _os20.makedirs(_out20)
            _rows20 = [
                "bad",
                ["short"],
                ["", {}, "1.2.3.4", 443, "vless", 0, 0, 0, -1],
                ["vless://u@1.2.3.4:443?security=tls#n", "notdict", "1.2.3.4", 443, "vless", 0, 0, 0, -1],
                ["vless://u@1.2.3.4:443?security=tls#n", {"type": "vless"}, "1.2.3.4", "badport", "vless", 0, 0, 0, -1],
                ["vless://u@1.2.3.4:443?security=tls#n", {"type": "vless"}, 123, "443", None, 0, 0, 0, "7"],
            ]
            with _gz20.open(_os20.path.join(_sd20, "shard-0.json.gz"), "wt", encoding="utf-8") as _f20:
                _json20.dump(_rows20, _f20)
            _cap20b = []
            with _patch20.object(mv, "OUTPUT_DIR", _out20), \
                 _patch20.object(mv, "ensure_directories", return_value=None), \
                 _patch20.object(mv, "setup_environment", return_value=None), \
                 _patch20.object(mv, "prefilter_candidates", side_effect=lambda c, **k: (_cap20b.extend(c) or [])), \
                 _patch20.object(mv, "run_liveness_test", return_value=[]), \
                 _patch20.object(mv, "_enrich_shard_alive", return_value={}):
                mv.run_stage_probe(0, _sd20, _os20.path.join(_td20, "result-0.json.gz"))
            assert len(_cap20b) == 1
            assert _cap20b[0][0] == "vless://u@1.2.3.4:443?security=tls#n" and _cap20b[0][2] == "123" and _cap20b[0][3] == 443 and _cap20b[0][4] == ""

        with _tempfile20.TemporaryDirectory() as _td20:
            _sd20 = _os20.path.join(_td20, "shards")
            _rd20 = _os20.path.join(_td20, "results")
            _out20 = _os20.path.join(_td20, "out")
            _os20.makedirs(_sd20); _os20.makedirs(_rd20); _os20.makedirs(_out20)
            _ob20 = {"type": "vless", "server": "1.2.3.4", "server_port": 443, "uuid": "u", "tls": {"enabled": True}}
            _raw20 = "vless://u@1.2.3.4:443?security=tls#n"
            _extra20 = "vless://u@1.2.3.4:443?security=tls#extra"
            _key20 = mv._key_to_str(("1.2.3.4", 443, "vless", mv.cred_fingerprint(_ob20, "vless")))
            _meta20 = {"shard_count": 1, "raw_count": 1, "parse_fail": 0, "deduped_count": 1,
                       "sources": ["srcA"], "raw_source_counts": {}, "dedup_extra": {_key20: [_extra20]}}
            with _gz20.open(_os20.path.join(_sd20, "meta.json.gz"), "wt", encoding="utf-8") as _f20:
                _json20.dump(_meta20, _f20)
            _node20b = {"raw": _raw20, "alive": True, "is_stalled": False, "mitm_risk": False,
                        "server": "1.2.3.4", "port": "443", "proto": "vless", "outbound": _ob20,
                        "src_id": "0", "is_airport": True, "confidence": "90", "org": 123, "net_type": "Residential"}
            with _gz20.open(_os20.path.join(_rd20, "result-0.json.gz"), "wt", encoding="utf-8") as _f20:
                _json20.dump([_node20b], _f20)
            _cap20c = []
            def _fake_classify20(results, deadline_ts=None, sh_extra_out=None):
                _cap20c.extend(results)
                raise RuntimeError("stop merge")
            with _patch20.object(mv, "OUTPUT_DIR", _out20), \
                 _patch20.object(mv, "ensure_directories", return_value=None), \
                 _patch20.object(mv, "setup_environment", return_value=None), \
                 _patch20.object(mv, "chain_retest", side_effect=lambda r, deadline_ts=None: r), \
                 _patch20.object(mv, "classify_and_export", side_effect=_fake_classify20):
                try:
                    mv.run_stage_merge(_sd20, _rd20)
                    raise AssertionError("merge should stop")
                except RuntimeError:
                    pass
            assert len(_cap20c) == 2
            assert _cap20c[0]["port"] == 443 and _cap20c[0]["confidence"] == 90 and _cap20c[0]["org"] == "123" and _cap20c[0]["net_type"] == "residential"
            assert _cap20c[1]["raw"] == _extra20 and _cap20c[1]["port"] == 443
            assert mv.RAW_SOURCE_MAP.get(_raw20) == "srcA"
            assert _raw20 in mv.AIRPORT_RAW_URIS

        # FREE-57-N05: 终态状态写入失败处理
        _calls20 = []
        def _status20(status, reason="", exported=0, residential=0, phase="", extra=None):
            _calls20.append(status)
            return status != "ok"
        with _patch20.object(mv, "_write_run_status_file", side_effect=_status20):
            assert mv._write_main_terminal("ok") is False
        assert "failed" in _calls20

        with _tempfile20.TemporaryDirectory() as _td20:
            _out20 = _os20.path.join(_td20, "out")
            _sd20 = _os20.path.join(_td20, "shards")
            _os20.makedirs(_out20); _os20.makedirs(_sd20)
            _calls20b = []
            def _status20b(status, reason="", exported=0, residential=0, phase="", extra=None):
                _calls20b.append(status)
                return status != "prepare_done"
            with _patch20.object(mv, "OUTPUT_DIR", _out20), \
                 _patch20.object(mv, "ensure_directories", return_value=None), \
                 _patch20.object(mv, "_write_run_status_file", side_effect=_status20b), \
                 _patch20.object(mv, "_prepare_candidates_pipeline", return_value=([], [("raw", {}, "1.2.3.4", 443, "vless")], {}, {"raw": ("1.2.3.4", 443, "vless", "fp")}, set(), 0)):
                try:
                    mv.run_stage_prepare(1, _sd20)
                    raise AssertionError("prepare terminal failure should raise")
                except RuntimeError:
                    pass
            assert "failed" in _calls20b

        with _tempfile20.TemporaryDirectory() as _td20:
            _out20 = _os20.path.join(_td20, "out")
            _sd20 = _os20.path.join(_td20, "shards")
            _os20.makedirs(_out20); _os20.makedirs(_sd20)
            with _gz20.open(_os20.path.join(_sd20, "shard-0.json.gz"), "wt", encoding="utf-8") as _f20:
                _json20.dump([], _f20)
            _calls20c = []
            def _status20c(status, reason="", exported=0, residential=0, phase="", extra=None):
                _calls20c.append(status)
                return status != "probe_done"
            with _patch20.object(mv, "OUTPUT_DIR", _out20), \
                 _patch20.object(mv, "ensure_directories", return_value=None), \
                 _patch20.object(mv, "setup_environment", return_value=None), \
                 _patch20.object(mv, "_write_run_status_file", side_effect=_status20c), \
                 _patch20.object(mv, "prefilter_candidates", side_effect=lambda c, **k: c), \
                 _patch20.object(mv, "run_liveness_test", return_value=[]), \
                 _patch20.object(mv, "_enrich_shard_alive", return_value={}):
                try:
                    mv.run_stage_probe(0, _sd20, _os20.path.join(_td20, "result-0.json.gz"))
                    raise AssertionError("probe terminal failure should raise")
                except RuntimeError:
                    pass
            assert "failed" in _calls20c

        with _tempfile20.TemporaryDirectory() as _td20:
            _sd20 = _os20.path.join(_td20, "shards")
            _rd20 = _os20.path.join(_td20, "results")
            _out20 = _os20.path.join(_td20, "out")
            _os20.makedirs(_sd20); _os20.makedirs(_rd20); _os20.makedirs(_out20)
            _meta20b = {"shard_count": 1, "raw_count": 1, "parse_fail": 0, "deduped_count": 1, "sources": [], "raw_source_counts": {}, "dedup_extra": {}}
            with _gz20.open(_os20.path.join(_sd20, "meta.json.gz"), "wt", encoding="utf-8") as _f20:
                _json20.dump(_meta20b, _f20)
            _alive20 = {"raw": "vless://u@1.2.3.4:443?security=tls#n", "alive": True, "is_stalled": False, "mitm_risk": False,
                        "server": "1.2.3.4", "port": 443, "proto": "vless", "outbound": _ob20, "exit_ip": "1.2.3.4"}
            with _gz20.open(_os20.path.join(_rd20, "result-0.json.gz"), "wt", encoding="utf-8") as _f20:
                _json20.dump([_alive20], _f20)
            _calls20d = []
            def _status20d(status, reason="", exported=0, residential=0, phase="", extra=None):
                _calls20d.append(status)
                return status != "ok"
            _node20c = {"raw": _alive20["raw"], "net_type": "datacenter", "proto": "vless", "country": "US", "outbound": _ob20,
                        "server": "1.2.3.4", "port": 443, "latency_ms": 50, "speed_mbps": 30}
            with _ctx20.ExitStack() as _es20:
                for _cm20 in (
                    _patch20.object(mv, "OUTPUT_DIR", _out20),
                    _patch20.object(mv, "RESIDENTIAL_STATE_PATH", _os20.path.join(_td20, "state.json")),
                    _patch20.object(mv, "ensure_directories", return_value=None),
                    _patch20.object(mv, "setup_environment", return_value=None),
                    _patch20.object(mv, "_write_run_status_file", side_effect=_status20d),
                    _patch20.object(mv, "chain_retest", side_effect=lambda r, deadline_ts=None: r),
                    _patch20.object(mv, "classify_and_export", return_value=([_node20c], [_node20c], [])),
                    _patch20.object(mv, "load_previous_export_count", return_value=0),
                    _patch20.object(mv, "load_filter_policy", return_value={"policy_version": mv.FILTER_POLICY_VERSION}),
                    _patch20.object(mv, "check_shrink_guard", return_value=(False, "")),
                    _patch20.object(mv, "export_all", return_value=(1, 0, 0)),
                    _patch20.object(mv, "save_filter_policy", return_value=None),
                    _patch20.object(mv, "update_residential_state", return_value=0),
                    _patch20.object(mv, "verify_output_artifacts", return_value=[]),
                    _patch20.object(mv, "update_readme", return_value=None),
                    _patch20.object(mv, "_write_atomic_json", return_value=None),
                ):
                    _es20.enter_context(_cm20)
                try:
                    mv.run_stage_merge(_sd20, _rd20)
                    raise AssertionError("merge ok status failure should raise")
                except RuntimeError:
                    pass
            assert "ok" in _calls20d and "failed" in _calls20d

        # FREE-57-N06: meta 边界校验
        for _bad_meta20 in (
            {"shard_count": 0, "raw_count": 0, "parse_fail": 0, "deduped_count": 0},
            {"shard_count": 1001, "raw_count": 0, "parse_fail": 0, "deduped_count": 0},
            {"shard_count": 1, "raw_count": 0, "parse_fail": 0, "deduped_count": 0, "raw_source_counts": {"x": True}},
            {"shard_count": 1, "raw_count": 0, "parse_fail": 0, "deduped_count": 0, "raw_source_counts": {"x": -1}},
            {"shard_count": 1, "raw_count": 0, "parse_fail": 0, "deduped_count": 0, "raw_source_counts": {"x": float("inf")}},
        ):
            with _tempfile20.TemporaryDirectory() as _td20:
                _sd20 = _os20.path.join(_td20, "shards")
                _rd20 = _os20.path.join(_td20, "results")
                _out20 = _os20.path.join(_td20, "out")
                _os20.makedirs(_sd20); _os20.makedirs(_rd20); _os20.makedirs(_out20)
                with _gz20.open(_os20.path.join(_sd20, "meta.json.gz"), "wt", encoding="utf-8") as _f20:
                    _json20.dump(_bad_meta20, _f20)
                with _patch20.object(mv, "OUTPUT_DIR", _out20), \
                     _patch20.object(mv, "ensure_directories", return_value=None), \
                     _patch20.object(mv, "setup_environment", return_value=None):
                    try:
                        mv.run_stage_merge(_sd20, _rd20)
                        raise AssertionError("bad meta should raise")
                    except RuntimeError:
                        pass
                with open(_os20.path.join(_out20, "last_run_status.json"), encoding="utf-8") as _f20:
                    assert _json20.load(_f20)["status"] == "aborted_corrupt_meta"

        # FREE-57-N07: 家宽状态坏字段隔离
        with _tempfile20.TemporaryDirectory() as _td20:
            _sp20 = _os20.path.join(_td20, "state.json")
            _now20 = int(_time20.time())
            with open(_sp20, "w", encoding="utf-8") as _f20:
                _json20.dump({"good|1|vless|fp": {"last_seen": _now20, "fail_streak": 0, "alive_count": 1},
                              "inf|1|vless|fp": {"last_seen": float("inf"), "fail_streak": 0, "alive_count": 1}}, _f20)
            _loaded20 = mv.load_residential_state(_sp20)
            assert "good|1|vless|fp" in _loaded20 and "inf|1|vless|fp" not in _loaded20
            _ob20b = {"type": "vless", "server": "1.2.3.4", "server_port": 443, "uuid": "u"}
            _key20b = f"1.2.3.4|443|vless|{mv.cred_fingerprint(_ob20b, 'vless')}"
            with open(_sp20, "w", encoding="utf-8") as _f20:
                _json20.dump({_key20b: {"last_seen": _now20, "fail_streak": float("inf"), "alive_count": float("inf")}}, _f20)
            _n20b = {"outbound": _ob20b, "server": "1.2.3.4", "port": 443, "proto": "vless", "exit_ip": "1.2.3.4", "country": "US"}
            assert mv.update_residential_state(_sp20, [_n20b]) == 1
            with open(_sp20, encoding="utf-8") as _f20:
                _st20 = _json20.load(_f20)
            assert _st20[_key20b]["alive_count"] == 1 and _st20[_key20b]["fail_streak"] == 0

        # FREE-57-N08/N09: enrich 非 dict 守卫 + 超大 ASN 字符串
        with _tempfile20.TemporaryDirectory() as _td20:
            _exe20b = _os20.path.join(_td20, "concord.exe")
            with open(_exe20b, "wb") as _f20:
                _f20.write(b"x" * 2048)
            _huge20 = "AS" + "9" * 5000
            _node20d = {"raw": "vless://u@1.2.3.4:443?security=tls#n", "server": "1.2.3.4", "port": 443, "proto": "vless",
                        "exit_ip": "1.2.3.4", "exit_asn_online": _huge20, "latency_ms": 50,
                        "outbound": {"type": "vless", "server": "1.2.3.4", "server_port": 443, "uuid": "u", "tls": {"enabled": True}}}
            with _patch20.object(mv, "RUNTIME_DIR", _td20), \
                 _patch20.object(mv, "_mihomo_exe", return_value=_exe20b), \
                 _patch20.object(mv.maxminddb, "open_database", side_effect=RuntimeError("no mmdb")), \
                 _patch20.object(mv, "_open_openasn_db", return_value=None), \
                 _patch20.object(mv, "probe_nodes_ippure", return_value=0), \
                 _patch20.object(mv, "probe_top_nodes_speed", return_value=None):
                _stats20 = mv._enrich_shard_alive([None, "bad", _node20d], 0)
            assert isinstance(_stats20, dict) and _node20d.get("asn") is None
            _t20b, _c20b = mv.classify_network_type("1.2.3.4", "US", _huge20, "x", allow_rdns=False)
            assert isinstance(_t20b, str) and isinstance(_c20b, int)

        # FREE-57-N10: 国家码归一化 + export_all 非 dict 守卫
        assert "美国" in mv.make_node_name({"country": "us"}, 1)
        assert "其他地区" in mv.make_node_name({"country": "invalid"}, 1)
        with _tempfile20.TemporaryDirectory() as _td20:
            _out20 = _os20.path.join(_td20, "out")
            _os20.makedirs(_out20)
            _node20e = {"raw": "vless://u@1.2.3.4:443?security=tls#n", "server": "1.2.3.4", "port": 443, "proto": "vless",
                        "country": "us", "outbound": _ob20}
            with _patch20.object(mv, "OUTPUT_DIR", _out20), \
                 _patch20.object(mv, "COUNTRY_DIR", _os20.path.join(_out20, "by-country")), \
                 _patch20.object(mv, "RESIDENTIAL_COUNTRY_DIR", _os20.path.join(_out20, "residential-by-country")), \
                 _patch20.object(mv, "AIRPORT_COUNTRY_DIR", _os20.path.join(_out20, "airport-by-country")), \
                 _patch20.object(mv, "VPNGATE_STATE_PATH", _os20.path.join(_out20, "vpngate_state.json")), \
                 _patch20.object(mv, "ensure_directories", return_value=None), \
                 _patch20.object(mv, "export_clash_yaml", return_value=None):
                _tot20, _res20c, _air20 = mv.export_all([None, _node20e], [None, _node20e], [None])
            assert (_tot20, _res20c, _air20) == (1, 1, 0)

        # FREE-61-N04: VPN Gate 域名解析有界且必须全公网
        vgs._DNS_CACHE.clear()
        with _patch20.object(vgs.socket, "getaddrinfo", return_value=[(vgs.socket.AF_INET, vgs.socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]):
            assert vgs._resolve_public_host("pub.example.test") is True
        with _patch20.object(vgs.socket, "getaddrinfo", return_value=[(vgs.socket.AF_INET, vgs.socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))]):
            assert vgs._resolve_public_host("priv.example.test") is False
        with _patch20.object(vgs.socket, "getaddrinfo", return_value=[]):
            assert vgs._resolve_public_host("empty.example.test") is False
        def _slow_dns20(*a, **k):
            _time20.sleep(0.2)
            return [(vgs.socket.AF_INET, vgs.socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]
        with _patch20.object(vgs.socket, "getaddrinfo", side_effect=_slow_dns20):
            _t0_20b = _time20.monotonic()
            assert vgs._resolve_public_host("slow.example.test", timeout=0.02) is False
            assert _time20.monotonic() - _t0_20b < 0.15
        with _patch20.object(vgs, "_resolve_public_host", return_value=True):
            assert vgs._is_public_server("vpn.example.test") is False
        assert vgs._is_public_server("1.2.3.4") is True
        with _patch20.object(vgs.socket, "getaddrinfo", side_effect=_slow_dns20):
            assert vgs._resolve_public_host("slow2.example.test", timeout=0.02) is False
            _t0_20c = _time20.monotonic()
            assert vgs._resolve_public_host("slow2.example.test", timeout=0.5) is False
            assert _time20.monotonic() - _t0_20c < 0.1

        # FREE-61-N07/N08: OpenVPN 默认 UDP + 端口边界
        _p20 = vgs.parse_ovpn_safe(_ovpn20(proto=None))
        assert _p20 and _p20["proto"] == "udp"
        assert vgs.parse_ovpn_safe(_ovpn20(remote="1.2.3.4 1194abc")) is None
        _p20b = vgs.parse_ovpn_safe(_ovpn20(remote="1.2.3.4 1194 # comment"))
        assert _p20b and _p20b["port"] == 1194

        # FREE-61-N09: 只为最终候选注册 URI
        vgs._VPNGATE_REGISTRY.clear()
        _rows20 = [{"host": f"h{i}", "ip": f"1.2.3.{i + 1}", "score": i, "ping": 10, "country_short": "JP",
                    "config_b64": _ovpn20(remote=f"1.2.3.{i + 1} 1194")} for i in range(5)]
        with _patch20.object(vgs, "fetch_vpngate_rows", return_value=(_rows20, "https://x")):
            _uris20, _src20 = vgs.fetch_vpngate_uris(max_candidates=2)
        assert len(_uris20) == 2 and len(vgs._VPNGATE_REGISTRY) == 2
        assert set(_uris20) == set(vgs._VPNGATE_REGISTRY.keys())
        vgs._VPNGATE_REGISTRY.clear()

        # FREE-61-N12: 抓取超时下限 + 流式读取上限
        class _FakeResp20:
            def __init__(self, status=200, text="", headers=None, chunks=None):
                self.status_code = status
                self.text = text
                self.headers = headers or {}
                self._chunks = chunks or []
            def iter_content(self, chunk_size=65536):
                for _c in self._chunks:
                    yield _c
            def close(self):
                pass
        class _FakeSess20:
            def __init__(self, resp):
                self.resp = resp
                self.calls = []
            def get(self, url, **kw):
                self.calls.append((url, kw))
                return self.resp
        _sess20 = _FakeSess20(_FakeResp20())
        _rows20b, _src20b = vgs.fetch_vpngate_rows(session=_sess20, deadline=_time20.time() + 0.01)
        assert _rows20b == [] and _src20b == "none" and not _sess20.calls
        _big20 = _FakeResp20(headers={"Content-Length": str(vgs.MAX_VPNGATE_RESPONSE_BYTES + 1)}, text="OpenVPN_ConfigData_Base64")
        _sess20b = _FakeSess20(_big20)
        _rows20c, _src20c = vgs.fetch_vpngate_rows(session=_sess20b)
        assert _rows20c == [] and _src20c == "none"
        assert _sess20b.calls and _sess20b.calls[0][1].get("stream") is True
        try:
            vgs._read_response_text_limited(_FakeResp20(chunks=[b"a" * 20]), max_bytes=10)
            raise AssertionError("response limit must raise")
        except ValueError:
            pass

        # FREE-61-N17: 状态写入失败清理临时文件
        with _tempfile20.TemporaryDirectory() as _td20:
            _sp20b = _os20.path.join(_td20, "vpngate_state.json")
            with _patch20.object(vgs.os, "replace", side_effect=RuntimeError("replace boom")):
                try:
                    vgs.update_vpngate_state(_sp20b, ["a"])
                    raise AssertionError("replace failure should raise")
                except RuntimeError:
                    pass
            assert not [f for f in _os20.listdir(_td20) if ".tmp." in f]

        # FREE-61-N18: fetch_vpngate_uris 非 dict / 非字符串字段
        _rows20d = [None, 123, {"host": 456, "country_short": 789, "config_b64": "x", "score": 1, "ping": 1}]
        with _patch20.object(vgs, "fetch_vpngate_rows", return_value=(_rows20d, "https://x")), \
             _patch20.object(vgs, "parse_ovpn_safe", return_value={"server": "1.2.3.4", "port": 1194, "proto": "udp"}):
            _uris20b, _src20d = vgs.fetch_vpngate_uris(target_countries=())
        assert len(_uris20b) == 1

        print("  ✅ 阶段20 全部断言通过 (FREE-55/56/57/61 第三轮复审修复回归)")
    except Exception as e:
        FAIL.append(f"[PHASE20] {type(e).__name__}: {e}")
    finally:
        try:
            vgs._VPNGATE_REGISTRY.clear()
            vgs._DNS_CACHE.clear()
            mv._PEER_RECORD.by_host = {}
            mv._PEER_RECORD.request = None
            mv._PEER_RECORD.last = None
        except Exception:
            pass


def _phase21():
    print()
    print("=" * 70)
    print("阶段21: 2026-12-29 第四轮复审 scripts/airport 修复回归 (FREE-65/66/67/69)")
    print("=" * 70)
    try:
        from unittest.mock import patch as _patch21
        import contextlib as _ctx21
        import io as _io21
        import os as _os21
        import sys as _sys21
        import socket as _socket21
        import threading as _th21
        import time as _time21
        import json as _json21
        import base64 as _b64_21

        # ---------- FREE-65-N03: FRONT_PROXY 日志脱敏 ----------
        assert "supersecret" not in mv._mask_proxy_url("socks5://user:supersecret@127.0.0.1:1080")
        assert "user" not in mv._mask_proxy_url("socks5://user:supersecret@127.0.0.1:1080")
        for _key21 in ("_FRONT_INVALID", "_FRONT_ENABLED"):
            mv._PRINTED_ONCE.discard(_key21)
        _buf21 = _io21.StringIO()
        with _patch21.dict(_os21.environ, {"FRONT_PROXY": "bad://user:supersecret@host:1"}):
            with _ctx21.redirect_stdout(_buf21):
                assert mv._resolve_front_proxy() == (None, "")
        assert "supersecret" not in _buf21.getvalue()
        with _patch21.dict(_os21.environ, {"FRONT_PROXY": "socks5://user:supersecret@127.0.0.1:1080"}):
            with _ctx21.redirect_stdout(_buf21):
                _fo21 = mv._resolve_front_proxy()
                assert _fo21[0] is not None
                _relay21, _rname21 = mv._resolve_test_relay()
                assert _relay21 is not None and _rname21 == "front-proxy"
        assert "supersecret" not in _buf21.getvalue()
        # 无效 URL 解析异常路径同样脱敏
        assert "supersecret" not in mv._mask_proxy_url("bad://user:supersecret@host:notaport")

        # ---------- FREE-65-N04: /path?query 首个 query 参数 ----------
        _ob21 = mv.parse_node_uri("vless://u@a.com:443/foo?security=tls&sni=a.com#n")[0]
        assert _ob21.get("tls", {}).get("enabled") is True and _ob21["tls"]["server_name"] == "a.com"
        _ob21b = mv.parse_node_uri("trojan://pw@a.com:443/foo?sni=other.com&allowInsecure=1#n")[0]
        assert _ob21b["tls"]["server_name"] == "other.com" and _ob21b["tls"]["insecure"] is True
        _ob21c = mv.parse_node_uri("hy2://pw@a.com:443/foo?sni=other.com&insecure=1#n")[0]
        assert _ob21c["tls"]["server_name"] == "other.com"
        # 值内 '?' 不被误截断
        assert mv._query_dict("path=/ws?ed=2560&security=tls") == {"path": "/ws?ed=2560", "security": "tls"}

        # ---------- FREE-65-N09/N10: DNS 信号量释放 + prefilter 畸形候选 ----------
        _sem21 = _th21.Semaphore(1)
        _sem21.acquire()
        # 直接验证 start 失败时释放槽位
        _sem21.release()
        class _BadThread21:
            def __init__(self, *a, **k):
                pass
            def start(self):
                raise RuntimeError("cannot start")
            def join(self, timeout=None):
                pass
            def is_alive(self):
                return False
        with _patch21.object(mv.threading, "Thread", _BadThread21):
            assert mv._getaddrinfo_timeout("example.com", timeout=0.01, sem=_sem21) == []
        assert _sem21.acquire(timeout=0.1) is True
        _sem21.release()
        # 超时不永久占用槽位
        _sem21b = _th21.Semaphore(1)
        def _slow_dns21(*a, **k):
            _time21.sleep(0.6)
            return [(mv.socket.AF_INET, mv.socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]
        with _patch21.object(mv.socket, "getaddrinfo", side_effect=_slow_dns21):
            assert mv._getaddrinfo_timeout("slow.example", timeout=0.05, sem=_sem21b) == []
            assert _sem21b.acquire(timeout=0.1) is True
            _sem21b.release()
        with _patch21.object(mv, "_open_openasn_db", return_value=None), \
             _patch21.object(mv, "_load_extra_residential_asns", return_value=set()), \
             _patch21.object(mv, "resolve_hosts", return_value=[]):
            _bad_cands21 = [
                ("raw", {}, "1.2.3.4", 443),
                ([], {}, "1.2.3.4", 443, "vless"),
                ("raw2", "bad", "1.2.3.4", 443, "openvpn"),
            ]
            with _patch21.dict(_os21.environ, {"GITHUB_ACTIONS": ""}):
                assert len(mv.prefilter_candidates(_bad_cands21)) == 3
            with _patch21.dict(_os21.environ, {"GITHUB_ACTIONS": "true"}):
                assert len(mv.prefilter_candidates(_bad_cands21)) == 2

        # ---------- FREE-65-N01: socks5h 域名目标端到端抓取不被误杀 ----------
        _srv21 = _socket21.socket(_socket21.AF_INET, _socket21.SOCK_STREAM)
        _srv21.bind(("127.0.0.1", 0))
        _srv21.listen(8)
        _srv_port21 = _srv21.getsockname()[1]
        _stop21 = _th21.Event()
        def _socks_handler21(conn):
            try:
                conn.settimeout(3)
                head = conn.recv(2)
                if len(head) < 2 or head[0] != 5:
                    return
                nm = head[1]
                if nm:
                    conn.recv(nm)
                conn.sendall(b"\x05\x00")
                req = conn.recv(4)
                if len(req) < 4:
                    return
                atyp = req[3]
                if atyp == 1:
                    conn.recv(4)
                elif atyp == 3:
                    ln = conn.recv(1)[0]
                    if ln:
                        conn.recv(ln)
                elif atyp == 4:
                    conn.recv(16)
                else:
                    return
                conn.recv(2)
                conn.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50")
                data = b""
                while b"\r\n\r\n" not in data and len(data) < 65536:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            except Exception:
                pass
            finally:
                try:
                    conn.close()
                except Exception:
                    pass
        def _socks_accept21():
            _srv21.settimeout(0.2)
            while not _stop21.is_set():
                try:
                    c, _ = _srv21.accept()
                except _socket21.timeout:
                    continue
                except OSError:
                    break
                _th21.Thread(target=_socks_handler21, args=(c,), daemon=True).start()
        _thr21 = _th21.Thread(target=_socks_accept21, daemon=True)
        _thr21.start()
        try:
            _proxy21 = f"socks5h://127.0.0.1:{_srv_port21}"
            with _patch21.dict(_os21.environ, {"HTTP_PROXY": _proxy21, "HTTPS_PROXY": _proxy21,
                                               "NO_PROXY": "", "no_proxy": ""}), \
                 _patch21.object(mv, "_is_safe_public_url", return_value=True):
                mv._clear_peer_request()
                _resp21 = mv.http_get("http://foo.example/ok", timeout=5)
                assert _resp21.status_code == 200 and _resp21.text == "ok"
                _rec21 = mv._get_peer_record("http://foo.example/ok")
                assert not _rec21 or _rec21.get("proxy") is True
        finally:
            _stop21.set()
            try:
                _srv21.close()
            except Exception:
                pass
        # SOCKS 对端记录/读取应取代理地址, 目标另存 target_ip
        class _Sock21:
            def __init__(self, peer):
                self._peer = peer
            def getpeername(self):
                return self._peer
        class _ConnS21:
            host = "foo.example"
            port = 80
            _socks_options = {"proxy_host": "127.0.0.1", "proxy_port": 1080}
            proxy = None
        mv._PEER_RECORD.last = None
        mv._PEER_RECORD.by_host = {}
        mv._PEER_RECORD.request = None
        mv._record_connection_peer(_ConnS21(), _Sock21(("foo.example", 80)), via_proxy=True)
        _rec21b = mv._PEER_RECORD.last
        assert _rec21b["ip"] == "127.0.0.1" and _rec21b.get("target_ip") == "foo.example" and _rec21b["proxy"] is True
        class _RawS21:
            _connection = _ConnS21()
        class _RespS21:
            raw = _RawS21()
            def close(self):
                pass
        assert mv._response_peer_ip(_RespS21(), None) == "127.0.0.1"
        # 远程代理访问公网目标也必须受 FREESUB_ALLOW_REMOTE_PROXY 约束
        class _ConnR21:
            host = "example.com"
            port = 443
            _socks_options = {"proxy_host": "8.8.8.8", "proxy_port": 1080}
            proxy = None
        class _RawR21:
            _connection = _ConnR21()
        class _RespR21:
            raw = _RawR21()
            def close(self):
                pass
        with _patch21.dict(_os21.environ, {"FREESUB_ALLOW_REMOTE_PROXY": ""}):
            try:
                mv._assert_public_peer(_RespR21(), "https://example.com/x",
                                       {"ip": "8.8.8.8", "proxy": True}, url_validated=True)
                raise AssertionError("remote socks proxy must be blocked by default")
            except ValueError:
                pass

        # ---------- FREE-66-N01/N02: chain_retest 批次隔离 ----------
        _relay21 = {"raw": "vless://relay@9.9.9.9:443?security=tls#relay", "alive": True, "is_stalled": False,
                    "mitm_risk": False, "exit_ip": "9.9.9.9", "exit_asn_online": 999, "latency_ms": 10,
                    "udp_ok": False, "server": "9.9.9.9", "port": 443, "proto": "vless",
                    "outbound": {"type": "vless", "server": "9.9.9.9", "server_port": 443, "uuid": "relay",
                                 "tls": {"enabled": True}}}
        def _mk21(raw, srv):
            return {"raw": raw, "alive": True, "is_stalled": False, "mitm_risk": False, "exit_ip": srv,
                    "ippure_checked": True, "net_type": "residential", "confidence": 90,
                    "server": srv, "port": 443, "proto": "vless",
                    "outbound": {"type": "vless", "server": srv, "server_port": 443, "uuid": raw,
                                 "tls": {"enabled": True}}}
        _c1 = _mk21("vless://u1@1.1.1.1:443?security=tls#r1", "1.1.1.1")
        _c2 = _mk21("vless://u2@1.1.1.2:443?security=tls#r2", "1.1.1.2")
        def _fake_race21(batch, chain_relay=None, fast_liveness=False, tested_out=None):
            raw = batch[0][0]
            if tested_out is not None:
                tested_out.add(raw)
            if raw.endswith("#r1"):
                return []
            if tested_out is not None:
                for _i in range(400):
                    tested_out.add(f"noise-{_i}")
                    _time21.sleep(0.001)
            return []
        with _patch21.object(mv, "BATCH_PROBES_SIZE", 1), \
             _patch21.object(mv.maxminddb, "open_database", side_effect=RuntimeError("no mmdb")), \
             _patch21.object(mv, "_open_openasn_db", return_value=None), \
             _patch21.object(mv, "test_batch_nodes", _fake_race21):
            mv.chain_retest([_c1, _c2, _relay21])
        assert _c1.get("_chain_failed") and _c2.get("_chain_failed")
        _c3 = _mk21("vless://u3@1.1.1.3:443?security=tls#r3", "1.1.1.3")
        _c4 = _mk21("vless://u4@1.1.1.4:443?security=tls#r4", "1.1.1.4")
        def _fake_fail21(batch, chain_relay=None, fast_liveness=False, tested_out=None):
            raw = batch[0][0]
            if tested_out is not None:
                tested_out.add(raw)
            if raw.endswith("#r3"):
                raise RuntimeError("batch failed")
            return []
        with _patch21.object(mv, "BATCH_PROBES_SIZE", 1), \
             _patch21.object(mv.maxminddb, "open_database", side_effect=RuntimeError("no mmdb")), \
             _patch21.object(mv, "_open_openasn_db", return_value=None), \
             _patch21.object(mv, "test_batch_nodes", _fake_fail21):
            mv.chain_retest([_c3, _c4, _relay21])
        assert not _c3.get("_chain_failed") and _c4.get("_chain_failed")

        # ---------- FREE-67-N01 / N04: meta null + main 终态写入失败 ----------
        import gzip as _gz21
        import tempfile as _tempfile21
        with _tempfile21.TemporaryDirectory() as _td21:
            _shard_dir = _os21.path.join(_td21, "shards")
            _res_dir = _os21.path.join(_shard_dir, "results")
            _os21.makedirs(_res_dir, exist_ok=True)
            _meta21 = {"shard_count": None, "raw_count": 0, "parse_fail": 0, "deduped_count": 0}
            with _gz21.open(_os21.path.join(_shard_dir, "meta.json.gz"), "wt", encoding="utf-8") as _f21:
                _json21.dump(_meta21, _f21)
            with _gz21.open(_os21.path.join(_res_dir, "result-0.json.gz"), "wt", encoding="utf-8") as _f21:
                _json21.dump([], _f21)
            with _patch21.object(mv, "_write_run_status_file", return_value=True) as _w21, \
                 _patch21.object(mv, "ensure_directories", return_value=None), \
                 _patch21.object(mv, "setup_environment", return_value=None):
                try:
                    mv.run_stage_merge(_shard_dir, _shard_dir)
                    raise AssertionError("null shard_count must be rejected")
                except Exception:
                    pass
                assert any("aborted_corrupt_meta" in str(c) for c in _w21.call_args_list)

        _writes21 = []
        def _impl21():
            return mv._write_main_terminal("ok")
        with _patch21.object(mv, "_write_run_status_file", side_effect=lambda *a, **k: _writes21.append(a) or False), \
             _patch21.object(mv, "_main_impl", _impl21):
            try:
                mv.main()
                raise AssertionError("main with failed terminal writes must raise")
            except RuntimeError:
                pass
        assert len(_writes21) >= 2

        # ---------- FREE-69-N06: reset+renew 待支付订单单次扣款 ----------
        _air_dir21 = _os21.path.join(BASEDIR, "airport", "subscribe")
        if _air_dir21 not in _sys21.path:
            _sys21.path.insert(0, _air_dir21)
        import renewal as _renewal21
        from config.models import RenewJob as _RJ21, RenewAccount as _RA21
        _job21 = _RJ21(account=_RA21(email="a@x.com", password="p"), plan_id=1, package="month_price",
                       method=1, enable=True)
        _info21 = _renewal21.SubscribeInfo(plan_id=1, renew_enable=True, reset_enable=True, used_rate=0.9,
                                           expired_days=2, package="month_price", sub_url="u", reset_day=30)
        _calls21 = []
        def _fake_flow21(domain, params, reset=False, retry=3, cookies="", authorization="", detail=None):
            _calls21.append(reset)
            if reset and detail is not None:
                detail["paid_pending"] = True
                detail["trade_no"] = "TRADE_PENDING"
            return True
        with _patch21.object(_renewal21, "get_cookies", return_value=("c=1", "")), \
             _patch21.object(_renewal21, "get_subscribe_info", return_value=_info21), \
             _patch21.object(_renewal21, "flow", side_effect=_fake_flow21):
            assert _renewal21.add_traffic_flow("https://example.com", _job21) == "u"
        assert _calls21 == [True], _calls21
        _info21b = _renewal21.SubscribeInfo(plan_id=1, renew_enable=True, reset_enable=True, used_rate=0.9,
                                            expired_days=2, package="month_price", sub_url="u", reset_day=30)
        _calls21b = []
        def _fake_flow21b(domain, params, reset=False, retry=3, cookies="", authorization="", detail=None):
            _calls21b.append(reset)
            return True
        with _patch21.object(_renewal21, "get_cookies", return_value=("c=1", "")), \
             _patch21.object(_renewal21, "get_subscribe_info", return_value=_info21b), \
             _patch21.object(_renewal21, "flow", side_effect=_fake_flow21b):
            assert _renewal21.add_traffic_flow("https://example.com", _job21) == "u"
        assert _calls21b == [True, False], _calls21b

        print("  ✅ 阶段21 全部断言通过 (第四轮复审批次1回归)")
    except Exception as e:
        FAIL.append(f"[PHASE21] {type(e).__name__}: {e}")


def _phase22():
    print()
    print("=" * 70)
    print("阶段22: IP/假凭据加固、坏节点索引精准剔除、CN 二段复测与 manifest.json")
    print("=" * 70)
    try:
        import base64 as _b64_22
        import contextlib as _ctx22
        import ipaddress as _ip22
        import json as _json22
        import os as _os22
        import tempfile as _tmp22
        from unittest.mock import patch as _patch22

        # 1) _is_public_ip: 显式拦截 198.18.0.0/15, 100.64.0.0/10, 多播 v4/v6
        for _bad_ip in (
            "198.18.0.1", "198.19.255.254", "100.64.0.1", "100.127.255.254",
            "224.0.0.1", "239.255.255.250", "ff02::1", "::ffff:198.18.0.1",
            "::ffff:224.0.0.1",
        ):
            assert mv._is_public_ip(_ip22.ip_address(_bad_ip)) is False, _bad_ip
        for _ok_ip in ("1.1.1.1", "8.8.4.4", "2606:4700:4700::1111"):
            assert mv._is_public_ip(_ip22.ip_address(_ok_ip)) is True, _ok_ip

        # 2) airport/subscribe 两处公网 IP 校验同样拦截
        _air_root = _os22.path.join(_os22.path.dirname(_os22.path.dirname(_os22.path.abspath(__file__))), "airport")
        if _air_root not in sys.path:
            sys.path.insert(0, _air_root)
        from subscribe import urlvalidator as _uv22
        from subscribe.crawl import helpers as _hlp22
        for _bad_ip in ("198.18.0.1", "100.64.0.1", "224.0.0.1", "ff02::1"):
            _obj = _ip22.ip_address(_bad_ip)
            assert _uv22._is_public_ip_obj(_obj) is False, _bad_ip
            assert _hlp22._is_public_ip(_obj) is False, _bad_ip

        # 3) "null" 假凭据拦截 (URI + Clash YAML)
        _null_vmess = "vmess://" + _b64_22.b64encode(_json22.dumps(
            {"v": "2", "ps": "x", "add": "1.2.3.4", "port": "443", "id": "null", "net": "tcp"}
        ).encode()).decode()
        _null_ss_sip = "ss://" + _b64_22.urlsafe_b64encode(b"aes-256-gcm:null").decode() + "@1.2.3.4:8388#x"
        _null_ss_leg = "ss://" + _b64_22.b64encode(b"null:pass@1.2.3.4:8388").decode() + "#x"
        _null_ss_empty_pw = "ss://" + _b64_22.b64encode(b"aes-256-gcm:@1.2.3.4:8388").decode() + "#x"
        for _bad_uri in (
            "vless://null@1.2.3.4:443?encryption=none&security=tls#n",
            "vless://%6e%75%6c%6c@1.2.3.4:443?encryption=none&security=tls#n",
            _null_vmess,
            "trojan://NULL@1.2.3.4:443?sni=a.com#n",
            _null_ss_sip,
            _null_ss_leg,
            _null_ss_empty_pw,
            "hy2://null@1.2.3.4:443?sni=a.com#n",
            "tuic://null:pass@1.2.3.4:443?sni=a.com#n",
            "tuic://11111111-1111-1111-1111-111111111111:null@1.2.3.4:443?sni=a.com#n",
            "anytls://Null@1.2.3.4:443?sni=a.com#n",
        ):
            assert mv.parse_node_uri(_bad_uri) is None, f"should reject fake cred: {_bad_uri}"
        _yaml_null = (
            "proxies:\n"
            "  - {name: b1, type: vless, server: 1.2.3.4, port: 443, uuid: 'null', tls: true}\n"
            "  - {name: b2, type: ss, server: 1.2.3.4, port: 8388, cipher: aes-256-gcm, password: 'NULL'}\n"
            "  - {name: b3, type: trojan, server: 1.2.3.4, port: 443, password: 'null'}\n"
            "  - {name: b4, type: hysteria2, server: 1.2.3.4, port: 443, password: 'null'}\n"
            "  - {name: b5, type: tuic, server: 1.2.3.4, port: 443, uuid: 'null', password: ok}\n"
            "  - {name: b6, type: anytls, server: 1.2.3.4, port: 443, password: 'null'}\n"
            "  - {name: ok, type: trojan, server: 1.2.3.4, port: 443, password: realpass}\n"
        )
        _y_uris = mv._clash_yaml_to_uris(_yaml_null)
        assert len(_y_uris) == 1 and next(iter(_y_uris)).startswith("trojan://realpass@"), _y_uris

        # 4) _parse_bad_proxy_indices + test_batch_nodes 精准剔除坏节点重试 (不触发二分回退)
        _cfg_proxies22 = [
            {"name": "relay-0"},
            {"name": "node-0"},
            {"name": "node-2"},
        ]
        assert mv._parse_bad_proxy_indices("invalid proxies[2]: bad", _cfg_proxies22, 3) == {2}
        assert mv._parse_bad_proxy_indices("failed to parse proxy 1", _cfg_proxies22, 3) == {0}
        assert mv._parse_bad_proxy_indices("bad relay proxy 0", _cfg_proxies22, 3) == set()
        assert mv._parse_bad_proxy_indices("error in node-1 config", _cfg_proxies22, 3) == {1}
        assert mv._parse_bad_proxy_indices("error in node-99 config", _cfg_proxies22, 3) == set()

        _item_a = ("vless://b831381d-6324-4d53-ad4f-8cda48b30811@1.1.1.1:443?encryption=none#a",
                   mv.parse_node_uri("vless://b831381d-6324-4d53-ad4f-8cda48b30811@1.1.1.1:443?encryption=none#a")[0],
                   "1.1.1.1", 443, "vless")
        _item_b = ("vless://b831381d-6324-4d53-ad4f-8cda48b30811@2.2.2.2:443?encryption=none#b",
                   mv.parse_node_uri("vless://b831381d-6324-4d53-ad4f-8cda48b30811@2.2.2.2:443?encryption=none#b")[0],
                   "2.2.2.2", 443, "vless")
        _item_c = ("vless://b831381d-6324-4d53-ad4f-8cda48b30811@3.3.3.3:443?encryption=none#c",
                   mv.parse_node_uri("vless://b831381d-6324-4d53-ad4f-8cda48b30811@3.3.3.3:443?encryption=none#c")[0],
                   "3.3.3.3", 443, "vless")
        _calls22 = []
        class _Proc22:
            def __init__(self, rc=None):
                self.returncode = rc
            def poll(self):
                return self.returncode
            def kill(self):
                self.returncode = -9
            def wait(self, timeout=None):
                return self.returncode
        def _fake_start22(exe, cfg_path, home_dir):
            _calls22.append(1)
            if len(_calls22) == 1:
                with open(_os22.path.join(home_dir, "concord.err"), "w", encoding="utf-8") as ef:
                    ef.write("config error at proxy 1 (node-1)\n")
                return _Proc22(rc=1)
            return _Proc22(rc=None)
        def _fake_ready22(proc, ports, timeout=6.0):
            return [] if proc.poll() is not None else list(ports)
        def _fake_probe22(it, port, fast_liveness=False):
            return {"raw": it[0], "alive": True, "is_stalled": False, "mitm_risk": False, "latency_ms": 50}
        _prev_bisect22 = mv.FUNNEL_STATS.get("batch_bisect_fallbacks", 0)
        _prev_pruned22 = mv.FUNNEL_STATS.get("concord_bad_proxy_pruned", 0)
        _tested22 = set()
        with _ctx22.ExitStack() as _st22:
            _st22.enter_context(_patch22.object(mv, "_start_mihomo", side_effect=_fake_start22))
            _st22.enter_context(_patch22.object(mv, "_wait_ready_ports", side_effect=_fake_ready22))
            _st22.enter_context(_patch22.object(mv, "_probe_via_socks", side_effect=_fake_probe22))
            _res22 = mv.test_batch_nodes([_item_a, _item_b, _item_c], tested_out=_tested22)
        assert len(_calls22) == 2, _calls22
        assert {r["raw"] for r in _res22} == {_item_a[0], _item_c[0]}, _res22
        assert _item_b[0] in _tested22
        assert mv.FUNNEL_STATS.get("batch_bisect_fallbacks", 0) == _prev_bisect22
        assert mv.FUNNEL_STATS.get("concord_bad_proxy_pruned", 0) == _prev_pruned22 + 1

        # 5) CN_LIVENESS_URLS 独立于 LIVENESS_URLS; probe_nodes_cn_delay mock; export_all 生成 cn-* 与 manifest.json
        assert all(u.startswith("https://") for u in mv.LIVENESS_URLS)
        assert len(mv.CN_LIVENESS_URLS) >= 2
        with _tmp22.TemporaryDirectory() as _td22:
            _out22 = _os22.path.join(_td22, "output")
            _os22.makedirs(_out22, exist_ok=True)
            _node_cn = {
                "raw": _item_a[0], "outbound": _item_a[1], "server": "1.1.1.1", "port": 443,
                "proto": "vless", "country": "JP", "net_type": "datacenter", "confidence": 80,
                "fraud_score": 10, "latency_ms": 120, "speed_mbps": 50.0,
            }
            _node_non = {
                "raw": _item_c[0], "outbound": _item_c[1], "server": "3.3.3.3", "port": 443,
                "proto": "vless", "country": "US", "net_type": "datacenter", "confidence": 80,
                "fraud_score": 10, "latency_ms": 100, "speed_mbps": 60.0,
            }
            _fake_exe22 = _os22.path.join(_td22, "concord")
            with open(_fake_exe22, "wb") as _ef:
                _ef.write(b"fake")
            with _ctx22.ExitStack() as _st22b:
                _st22b.enter_context(_patch22.object(mv, "OUTPUT_DIR", _out22))
                _st22b.enter_context(_patch22.object(mv, "COUNTRY_DIR", _os22.path.join(_out22, "by-country")))
                _st22b.enter_context(_patch22.object(mv, "RESIDENTIAL_COUNTRY_DIR", _os22.path.join(_out22, "residential-by-country")))
                _st22b.enter_context(_patch22.object(mv, "AIRPORT_COUNTRY_DIR", _os22.path.join(_out22, "airport-by-country")))
                _st22b.enter_context(_patch22.object(mv, "VPNGATE_STATE_PATH", _os22.path.join(_out22, "vpngate_state.json")))
                _st22b.enter_context(_patch22.object(mv, "_mihomo_exe", return_value=_fake_exe22))
                _st22b.enter_context(_patch22.object(mv, "_start_mihomo", return_value=_Proc22(rc=None)))
                _st22b.enter_context(_patch22.object(mv, "_wait_ready_ports", side_effect=lambda p, ps, timeout=6.0: list(ps)))
                _st22b.enter_context(_patch22.object(mv, "_probe_cn_delay_via_socks", side_effect=[88, None]))
                _cn_ok = mv.probe_nodes_cn_delay([_node_cn, _node_non])
                assert len(_cn_ok) == 1 and _node_cn.get("cn_ms") == 88 and "cn_ms" not in _node_non
                assert mv.probe_nodes_cn_delay([_node_cn], deadline_ts=0.0) == []
                _tot22, _res22c, _air22 = mv.export_all([_node_cn, _node_non], [], [_node_cn, _node_non])
                assert _tot22 == 2
                for _fn22 in ("cn-v2ray.txt", "cn-clash.yaml", "cn-concord.yaml", "manifest.json"):
                    assert _os22.path.isfile(_os22.path.join(_out22, _fn22)), _fn22
                with open(_os22.path.join(_out22, "manifest.json"), encoding="utf-8") as _mf22:
                    _mobj22 = _json22.load(_mf22)
                assert _mobj22["counts"]["total"] == 2 and _mobj22["counts"]["cn"] == 1
                assert _mobj22["protocols"]["vless"] == 2
                assert sum(_mobj22["protocols"].values()) == _mobj22["counts"]["total"]
                assert "cn-v2ray.txt" in _mobj22["files"] and "residential-clash.yaml" not in _mobj22["files"]
                _verrs22 = mv.verify_output_artifacts(_out22)
                assert _verrs22 == [], _verrs22
                # 无 cn_ms 节点时清理旧 cn-* 文件并从 manifest.files 移除
                _node_cn.pop("cn_ms", None)
                mv.export_all([_node_cn, _node_non], [], [_node_cn, _node_non])
                for _fn22 in ("cn-v2ray.txt", "cn-clash.yaml", "cn-concord.yaml"):
                    assert not _os22.path.exists(_os22.path.join(_out22, _fn22)), _fn22
                with open(_os22.path.join(_out22, "manifest.json"), encoding="utf-8") as _mf22b:
                    _mobj22b = _json22.load(_mf22b)
                assert "cn-v2ray.txt" not in _mobj22b["files"]
                assert mv.verify_output_artifacts(_out22) == []

        # 6) probe_nodes_cn_delay 清除超限节点旧 cn_ms + 坏节点索引精准剔除重试
        with _tmp22.TemporaryDirectory() as _td22c:
            _fake_exe22c = _os22.path.join(_td22c, "concord")
            with open(_fake_exe22c, "wb") as _ef22c:
                _ef22c.write(b"fake")
            _cn_n1 = {"outbound": _item_a[1], "latency_ms": 50, "cn_ms": 999}
            _cn_n2 = {"outbound": _item_b[1], "latency_ms": 60, "cn_ms": 888}
            _cn_n3 = {"outbound": _item_c[1], "latency_ms": 70, "cn_ms": 777}
            _cn_starts = []
            def _fake_cn_start(exe, cfg_path, home_dir):
                _cn_starts.append(1)
                if len(_cn_starts) == 1:
                    with open(_os22.path.join(home_dir, "concord.err"), "w", encoding="utf-8") as _efw:
                        _efw.write("invalid proxy 0 (node-0)\n")
                    return _Proc22(rc=1)
                return _Proc22(rc=None)
            with _ctx22.ExitStack() as _st22c:
                _st22c.enter_context(_patch22.object(mv, "CN_RETEST_MAX_NODES", 2))
                _st22c.enter_context(_patch22.object(mv, "_mihomo_exe", return_value=_fake_exe22c))
                _st22c.enter_context(_patch22.object(mv, "_start_mihomo", side_effect=_fake_cn_start))
                _st22c.enter_context(_patch22.object(mv, "_wait_ready_ports", side_effect=_fake_ready22))
                _st22c.enter_context(_patch22.object(mv, "_probe_cn_delay_via_socks", return_value=45))
                _cn_res2 = mv.probe_nodes_cn_delay([_cn_n1, _cn_n2, _cn_n3])
            assert len(_cn_starts) == 2
            assert "cn_ms" not in _cn_n1 and _cn_n2.get("cn_ms") == 45 and "cn_ms" not in _cn_n3
            assert _cn_res2 == [_cn_n2]

        print("  ✅ 阶段22 全部断言通过 (IP/假凭据/坏节点剔除/CN二段复测/manifest.json)")
    except Exception as e:
        FAIL.append(f"[PHASE22] {type(e).__name__}: {e}")


def _phase23():
    print()
    print("=" * 70)
    print("阶段23: HTTPS / SOCKS5 节点解析、独立导出、README 专栏与预算上限")
    print("=" * 70)
    try:
        import contextlib as _ctx23
        import json as _json23
        import os as _os23
        import tempfile as _tmp23
        from unittest.mock import patch as _patch23

        # 1) parse_https & parse_socks5 正向与拒绝用例
        _h_auth = mv.parse_node_uri("https://user1:pass%401@1.2.3.4:8443?sni=proxy.example.com&insecure=1#hs")
        assert _h_auth and _h_auth[3] == "http" and _h_auth[0]["username"] == "user1" and _h_auth[0]["password"] == "pass@1"
        assert _h_auth[0]["tls"]["enabled"] is True and _h_auth[0]["tls"]["server_name"] == "proxy.example.com" and _h_auth[0]["tls"]["insecure"] is True
        _h_noauth = mv.parse_node_uri("https://[2001:db8::1]:443#h6")
        assert _h_noauth and _h_noauth[1] == "2001:db8::1" and _h_noauth[2] == 443 and "username" not in _h_noauth[0]
        _s_auth = mv.parse_node_uri("socks5://u1:p1@5.6.7.8:1080#s5")
        assert _s_auth and _s_auth[3] == "socks5" and _s_auth[0]["username"] == "u1" and _s_auth[0]["password"] == "p1"
        _s_tls = mv.parse_node_uri("socks5h://5.6.7.8:1081?tls=1&sni=s5.example.com#s5t")
        assert _s_tls and _s_tls[0]["tls"]["enabled"] is True and _s_tls[0]["tls"]["server_name"] == "s5.example.com"

        for _bad23 in (
            "https://example.com:443/sub.yaml",
            "https://user:pass@example.com:443/sub.yaml",
            "https://example.com/no-port",
            "https://null:pass@1.2.3.4:443",
            "https://user:NULL@1.2.3.4:443",
            "https://onlyuser@1.2.3.4:443",
            "https://1.2.3.4:70000",
            "socks5://null:pass@1.2.3.4:1080",
            "socks5://user:null@1.2.3.4:1080",
            "socks5://onlyuser@1.2.3.4:1080",
            "socks5://1.2.3.4:1080/badpath",
            "socks5://1.2.3.4:0",
        ):
            assert mv.parse_node_uri(_bad23) is None, f"should reject: {_bad23}"

        # 2) extract_nodes_from_text: 不误抓普通网页/订阅 URL, 抓取带凭据无路径 https 与 socks5
        _txt23 = "\n".join([
            "Visit https://example.com/sub.txt or https://example.com:8443/api",
            "https://u:p@example.com:443/sub.yaml",
            "https://u1:p1@1.2.3.4:8443#okhttps",
            "socks5://5.6.7.8:1080#oksocks",
        ])
        _ext23 = mv.extract_nodes_from_text(_txt23)
        assert _ext23 == {"https://u1:p1@1.2.3.4:8443#okhttps", "socks5://5.6.7.8:1080#oksocks"}, _ext23
        # collector 逐行池: 保留无认证 https://host:port 节点, 仍拒绝带路径网页/订阅 URL
        _col23 = "\n".join([
            "https://172.64.68.89:443?insecure=1#US_speednode",
            "https://example.com:443/sub.yaml",
            "https://u1:p1@1.2.3.4:8443#okhttps",
            "socks5://5.6.7.8:1080#oksocks",
        ])
        _cext23 = mv._extract_collector_nodes(_col23)
        assert _cext23 == {
            "https://172.64.68.89:443?insecure=1#US_speednode",
            "https://u1:p1@1.2.3.4:8443#okhttps",
            "socks5://5.6.7.8:1080#oksocks",
        }, _cext23

        # 3) _clash_yaml_to_uris: http+tls 保留, 明文 http 跳过, socks5 保留, 半残/null 丢弃
        _yaml23 = (
            "proxies:\n"
            "  - {name: plain, type: http, server: 1.1.1.1, port: 8080}\n"
            "  - {name: htls, type: http, server: 1.1.1.2, port: 443, tls: true, sni: a.com, username: u, password: p}\n"
            "  - {name: hhalf, type: http, server: 1.1.1.3, port: 443, tls: true, username: u}\n"
            "  - {name: hnull, type: http, server: 1.1.1.4, port: 443, tls: true, username: 'null', password: p}\n"
            "  - {name: s5ok, type: socks5, server: 2.2.2.1, port: 1080, username: su, password: sp}\n"
            "  - {name: s5open, type: socks5, server: 2.2.2.2, port: 1080}\n"
            "  - {name: s5bad, type: socks5, server: 2.2.2.3, port: 1080, username: su, password: 'null'}\n"
        )
        _y23 = mv._clash_yaml_to_uris(_yaml23)
        assert len(_y23) == 3, _y23
        assert any(u.startswith("https://u:p@1.1.1.2:443") for u in _y23)
        assert any(u.startswith("socks5://su:sp@2.2.2.1:1080") for u in _y23)
        assert any(u.startswith("socks5://2.2.2.2:1080") for u in _y23)

        # 4) Clash/URI 导出往返 + cred_fingerprint 区分 username
        _ch = mv.outbound_to_clash(_h_auth[0], "HTTPS-1")
        assert _ch["type"] == "http" and _ch["tls"] is True and _ch["udp"] is False and _ch["username"] == "user1"
        _cs = mv.outbound_to_clash(_s_auth[0], "S5-1")
        assert _cs["type"] == "socks5" and _cs["udp"] is True and _cs["username"] == "u1"
        assert mv.outbound_to_clash({"type": "http", "server": "1.1.1.1", "server_port": 80}, "bad") is None
        assert mv.outbound_to_v2ray_link({"type": "http", "server": "1.1.1.1", "server_port": 80}, "bad") == ""
        _lh = mv.outbound_to_v2ray_link(_h_auth[0], "HTTPS-1")
        _ls = mv.outbound_to_v2ray_link(_s_auth[0], "S5-1")
        assert mv.parse_node_uri(_lh)[0]["password"] == "pass@1"
        assert mv.parse_node_uri(_ls)[0]["username"] == "u1"
        _h_auth2 = dict(_h_auth[0], username="user2")
        assert mv.cred_fingerprint(_h_auth[0], "http") != mv.cred_fingerprint(_h_auth2, "http")

        # 5) export_all + manifest.json + verify_output_artifacts + README 专栏顺序 (家宽 与 机场 之间)
        with _tmp23.TemporaryDirectory() as _td23:
            _out23 = _os23.path.join(_td23, "output")
            _os23.makedirs(_out23, exist_ok=True)
            _node_h = {
                "raw": _lh, "outbound": _h_auth[0], "server": "1.2.3.4", "port": 8443,
                "proto": "http", "country": "US", "net_type": "datacenter", "confidence": 80,
                "fraud_score": 5, "latency_ms": 90, "speed_mbps": 40.0,
            }
            _node_s = {
                "raw": _ls, "outbound": _s_auth[0], "server": "5.6.7.8", "port": 1080,
                "proto": "socks5", "country": "JP", "net_type": "datacenter", "confidence": 80,
                "fraud_score": 5, "latency_ms": 110, "speed_mbps": 35.0,
            }
            _v_uri = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@9.9.9.9:443?encryption=none#v"
            _node_v = {
                "raw": _v_uri, "outbound": mv.parse_node_uri(_v_uri)[0], "server": "9.9.9.9", "port": 443,
                "proto": "vless", "country": "DE", "net_type": "datacenter", "confidence": 80,
                "fraud_score": 5, "latency_ms": 80, "speed_mbps": 50.0,
            }
            with _ctx23.ExitStack() as _st23:
                _st23.enter_context(_patch23.object(mv, "BASEDIR", _td23))
                _st23.enter_context(_patch23.object(mv, "OUTPUT_DIR", _out23))
                _st23.enter_context(_patch23.object(mv, "COUNTRY_DIR", _os23.path.join(_out23, "by-country")))
                _st23.enter_context(_patch23.object(mv, "RESIDENTIAL_COUNTRY_DIR", _os23.path.join(_out23, "residential-by-country")))
                _st23.enter_context(_patch23.object(mv, "AIRPORT_COUNTRY_DIR", _os23.path.join(_out23, "airport-by-country")))
                _st23.enter_context(_patch23.object(mv, "VPNGATE_STATE_PATH", _os23.path.join(_out23, "vpngate_state.json")))
                _tot23, _res23, _air23 = mv.export_all([_node_v, _node_h, _node_s], [], [_node_v, _node_h, _node_s])
                assert _tot23 == 3
                for _fn23 in ("socks-https.txt", "socks-https-clash.yaml", "socks-https-concord.yaml"):
                    assert _os23.path.isfile(_os23.path.join(_out23, _fn23)), _fn23
                with open(_os23.path.join(_out23, "manifest.json"), encoding="utf-8") as _mf23:
                    _m23 = _json23.load(_mf23)
                assert _m23["counts"]["socks_https"] == 2 and _m23["files"]["socks-https.txt"] == 2
                assert _m23["protocols"]["http"] == 1 and _m23["protocols"]["socks5"] == 1
                assert sum(_m23["protocols"].values()) == _m23["counts"]["total"]
                assert mv.verify_output_artifacts(_out23) == []
                mv.update_readme(_tot23, _res23, _air23)
                with open(_os23.path.join(_td23, "README.md"), encoding="utf-8") as _rf23:
                    _rm23 = _rf23.read()
                _i_sub23 = _rm23.index("## 📌 全部节点总订阅")
                _i_res23 = _rm23.index("## 🏠 住宅 IP 家宽订阅")
                _i_socks23 = _rm23.index("## 🔌 HTTPS / SOCKS5 代理订阅")
                _i_air23 = _rm23.index("## 🛫 机场独立线路订阅")
                _i_country23 = _rm23.index("## 🗺️ 国家与地区订阅")
                _i_how23 = _rm23.index("## 🏗️ 工作原理")
                _i_lic23 = _rm23.index("## 📄 许可协议（MITNC-1.1）")
                _i_maint23 = _rm23.index("## 🏗️ 自动化链路")
                assert _i_sub23 < _i_res23 < _i_socks23 < _i_air23 < _i_country23 < _i_how23 < _i_lic23 < _i_maint23
                assert "| 🔌 HTTPS/SOCKS5 | **2** |" in _rm23
                assert "| 地区 | 节点数 | TXT | YAML |" in _rm23
                assert "▰" not in _rm23
                assert "`HTTPS`" in _rm23 and "`SOCKS5`" in _rm23
                assert "./assets/hero.svg" in _rm23
                assert "### 每 2 小时" not in _rm23
                assert "./assets/stats.svg" not in _rm23 and "./assets/subscribe.svg" not in _rm23
                # 新版式: 三张卖点卡 + 协议分布色带 (manifest.protocols) + endpoint 徽章 JSON
                with open(_os23.path.join(_td23, "assets", "stats.svg"), encoding="utf-8") as _sf23:
                    _svg23 = _sf23.read()
                for _ct23 in ("真测活", "实测速", "家宽复核"):
                    assert _ct23 in _svg23, _ct23
                for _pn23 in ("vless", "http", "socks5"):
                    assert _pn23 in _svg23, _pn23
                with open(_os23.path.join(_td23, "assets", "hero.svg"), encoding="utf-8") as _hf23:
                    _hero23 = _hf23.read()
                for _kw23 in ("真测活", "实测速", "家宽复核", "百万海选"):
                    assert _kw23 in _hero23, _kw23
                assert "VLESS 1" in _hero23 and "其他 2" in _hero23
                assert "复制订阅地址" not in _rm23
                with open(_os23.path.join(_out23, "badge-nodes.json"), encoding="utf-8") as _bf23:
                    assert _json23.load(_bf23)["message"] == "3"
                # 0 个 https/socks5 节点时清理旧 socks-https-*.yaml
                mv.export_all([_node_v], [], [_node_v])
                assert not _os23.path.exists(_os23.path.join(_out23, "socks-https-clash.yaml"))
                assert not _os23.path.exists(_os23.path.join(_out23, "socks-https-concord.yaml"))
                with open(_os23.path.join(_out23, "manifest.json"), encoding="utf-8") as _mf23b:
                    _m23b = _json23.load(_mf23b)
                assert _m23b["counts"]["socks_https"] == 0 and "socks-https-clash.yaml" not in _m23b["files"]
                assert mv.verify_output_artifacts(_out23) == []

        # 6) _queue_summary_tiers: HTTPS 与 SOCKS5 独立配额; SOCKS5 按认证/TLS/多源优先保留
        _h_noauth_u = "https://172.64.68.89:443?insecure=1#h"
        _s_auth_u = "socks5://u:p@9.8.7.6:1080#sa"
        _s_multi_u = "socks5://8.8.4.4:1080#sm"
        _q_items = [
            (f"socks5://1.1.1.{i}:1080", {"type": "socks5"}, f"1.1.1.{i}", 1080, "socks5")
            for i in range(1, 6)
        ] + [
            (_s_auth_u, {"type": "socks5", "username": "u", "password": "p"}, "9.8.7.6", 1080, "socks5"),
            (_s_multi_u, {"type": "socks5"}, "8.8.4.4", 1080, "socks5"),
            (_h_noauth_u, {"type": "http", "tls": {"enabled": True}}, "172.64.68.89", 443, "http"),
            (_v_uri, _node_v["outbound"], "9.9.9.9", 443, "vless"),
        ]
        _kmap = {it[0]: (it[2], it[3], it[4], str(idx)) for idx, it in enumerate(_q_items)}
        _seen = {v: [k] for k, v in _kmap.items()}
        _seen[_kmap[_s_multi_u]] = [_s_multi_u, _s_multi_u, _s_multi_u]
        _seen[_kmap[_v_uri]] = [_v_uri, _v_uri]
        with _ctx23.ExitStack() as _st23q:
            _st23q.enter_context(_patch23.object(mv, "MAX_HTTPS_CANDIDATES", 10))
            _st23q.enter_context(_patch23.object(mv, "MAX_SOCKS5_CANDIDATES", 2))
            _ord23, _prio23 = mv._queue_summary_tiers(_q_items, _kmap, set(), set(), _seen)
        assert _v_uri in _prio23
        assert _h_noauth_u in [it[0] for it in _ord23]
        _s5_kept23 = [it[0] for it in _ord23 if it[4] == "socks5"]
        assert _s5_kept23 == [_s_auth_u, _s_multi_u], _s5_kept23
        # 高价值 HTTPS/SOCKS5 (TLS/认证/多源) 必须进入优先层
        assert _h_noauth_u in _prio23 and _s_auth_u in _prio23 and _s_multi_u in _prio23

        # 6.1) R3-03/R3-05: 布尔 tls 不崩溃; 开放 SOCKS5 不进优先层; bool 凭据不算认证
        _s_open_u = "socks5://6.6.6.6:1080#sopen"
        _s_bool_tls_u = "socks5://7.7.7.7:1080#sbt"
        _s_bool_auth_u = "socks5://8.8.8.8:1080#sba"
        _q_items2 = [
            (_s_open_u, {"type": "socks5"}, "6.6.6.6", 1080, "socks5"),
            (_s_bool_tls_u, {"type": "socks5", "tls": True}, "7.7.7.7", 1080, "socks5"),
            (_s_bool_auth_u, {"type": "socks5", "username": True, "password": True}, "8.8.8.8", 1080, "socks5"),
        ]
        _kmap2 = {it[0]: (it[2], it[3], it[4], str(idx)) for idx, it in enumerate(_q_items2)}
        with _ctx23.ExitStack() as _st23t:
            _st23t.enter_context(_patch23.object(mv, "MAX_SOCKS5_CANDIDATES", 0))
            _st23t.enter_context(_patch23.object(mv, "MAX_HTTPS_CANDIDATES", 0))
            _ord23t, _prio23t = mv._queue_summary_tiers(_q_items2, _kmap2, set(), set(), {})
        assert {it[0] for it in _ord23t} == {_s_open_u, _s_bool_tls_u, _s_bool_auth_u}, _ord23t
        assert _s_bool_tls_u in _prio23t
        assert _s_open_u not in _prio23t and _s_bool_auth_u not in _prio23t

        # 7) classify_and_export + export_all: HTTPS/SOCKS5 专区保留 anti-MITM ⚠TLS, 主池保持严格隔离
        _hi_uri = "https://172.64.68.89:443?insecure=1#hi"
        _ht_uri = "https://1.2.3.4:443#ht"
        _v_ok_uri = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@9.9.9.9:443?security=tls&sni=a.com#vok"
        _r_hi = {
            "raw": _hi_uri, "outbound": mv.parse_node_uri(_hi_uri)[0], "server": "172.64.68.89", "port": 443,
            "proto": "http", "alive": True, "is_stalled": False, "mitm_risk": False, "mitm_verified": True,
            "latency_ms": 220,
            "exit_ip": "172.64.68.89", "country": "US", "net_type": "datacenter", "confidence": 80,
            "fraud_score": 15, "speed_probed": True, "speed_mbps": 18.0, "speed_probe_failed": False,
        }
        _r_hi_dup = dict(_r_hi, raw="https://172.64.68.90:443?insecure=1#hidup", server="172.64.68.90", speed_mbps=9.0)
        # 未完成双 HTTPS 防 MITM 校验 (mitm_verified 缺失/None) 的自签代理不得进入专区
        _r_hi_unverified = dict(
            _r_hi, raw="https://172.64.68.91:443?insecure=1#hiunv", server="172.64.68.91",
            exit_ip="172.64.68.91", mitm_verified=None,
        )
        _r_hi_unverified.pop("mitm_verified", None)
        _r_ht = {
            "raw": _ht_uri, "outbound": mv.parse_node_uri(_ht_uri)[0], "server": "1.2.3.4", "port": 443,
            "proto": "http", "alive": True, "is_stalled": False, "mitm_risk": False, "latency_ms": 180,
            "exit_ip": "1.2.3.4", "country": "US", "net_type": "datacenter", "confidence": 80,
            "fraud_score": 10, "speed_probed": True, "speed_mbps": 35.0, "speed_probe_failed": False,
        }
        _r_vok = {
            "raw": _v_ok_uri, "outbound": mv.parse_node_uri(_v_ok_uri)[0], "server": "9.9.9.9", "port": 443,
            "proto": "vless", "alive": True, "is_stalled": False, "mitm_risk": False, "latency_ms": 90,
            "exit_ip": "9.9.9.9", "country": "DE", "net_type": "datacenter", "confidence": 80,
            "fraud_score": 5, "speed_probed": True, "speed_mbps": 60.0, "speed_probe_failed": False,
        }
        with _tmp23.TemporaryDirectory() as _td23e:
            _out23e = _os23.path.join(_td23e, "output")
            _os23.makedirs(_out23e, exist_ok=True)
            with _ctx23.ExitStack() as _st23e:
                _st23e.enter_context(_patch23.object(mv, "BASEDIR", _td23e))
                _st23e.enter_context(_patch23.object(mv, "OUTPUT_DIR", _out23e))
                _st23e.enter_context(_patch23.object(mv, "COUNTRY_DIR", _os23.path.join(_out23e, "by-country")))
                _st23e.enter_context(_patch23.object(mv, "RESIDENTIAL_COUNTRY_DIR", _os23.path.join(_out23e, "residential-by-country")))
                _st23e.enter_context(_patch23.object(mv, "AIRPORT_COUNTRY_DIR", _os23.path.join(_out23e, "airport-by-country")))
                _st23e.enter_context(_patch23.object(mv, "VPNGATE_STATE_PATH", _os23.path.join(_out23e, "vpngate_state.json")))
                _st23e.enter_context(_patch23.object(mv, "SOCKS_HTTPS_ALLOW_INSECURE_TLS", True))
                _st23e.enter_context(_patch23.object(mv, "SOCKS_HTTPS_MIN_SPEED_MBPS", 5.0))
                _sh_extra23 = []
                _u23, _res23e, _non23e = mv.classify_and_export(
                    [_r_vok, _r_ht, _r_hi, _r_hi_dup, _r_hi_unverified], sh_extra_out=_sh_extra23
                )
                assert {n["raw"] for n in _u23} == {_v_ok_uri, _ht_uri}, _u23
                assert [n["raw"] for n in _sh_extra23] == [_hi_uri], _sh_extra23
                # 未显式传入 sh_extra_nodes 时不得泄漏上一轮专区节点 (无模块级全局状态)
                _tot23e0, _, _ = mv.export_all(_u23, _res23e, _non23e)
                assert _tot23e0 == 2
                with open(_os23.path.join(_out23e, "manifest.json"), encoding="utf-8") as _mf23e0:
                    _m23e0 = _json23.load(_mf23e0)
                assert _m23e0["counts"]["socks_https"] == 1, _m23e0
                _tot23e, _, _ = mv.export_all(_u23, _res23e, _non23e, sh_extra_nodes=_sh_extra23)
                assert _tot23e == 2  # 主池仅 2 个可信 TLS
                with open(_os23.path.join(_out23e, "manifest.json"), encoding="utf-8") as _mf23e:
                    _m23e = _json23.load(_mf23e)
                assert _m23e["counts"]["total"] == 2 and _m23e["counts"]["socks_https"] == 2
                assert mv.verify_output_artifacts(_out23e) == []

        # 8) _extract_https_proxy_list_nodes: 仅接受公网 IP 字面量 + 合法端口, 拒绝域名/路径/私网/多播
        _hl23 = "\n".join([
            "# comment line",
            "https://84.17.47.150:9002",
            "1.1.1.1:443",
            "[2606:4700:4700::1111]:8443",
            "https://8.8.8.8:443?sni=dns.google",
            "https://8.8.4.4:443?insecure=0",
            "0.0.0.0:80",
            "127.0.0.1:443",
            "198.18.0.1:443",
            "224.0.0.1:443",
            "https://example.com:443/sub.yaml",
            "example.com:443",
            "<html>bad</html>",
            "1.1.1.1:99999",
        ])
        _hl_got23 = mv._extract_https_proxy_list_nodes(_hl23)
        assert _hl_got23 == {
            "https://84.17.47.150:9002?insecure=1",
            "https://1.1.1.1:443?insecure=1",
            "https://[2606:4700:4700::1111]:8443?insecure=1",
            "https://8.8.8.8:443?sni=dns.google&insecure=1",
            "https://8.8.4.4:443?insecure=0",
        }, _hl_got23
        assert len(mv.HTTPS_PROXY_LIST_URLS) >= 7 and mv.MAX_HTTPS_CANDIDATES >= 40000

        # 9) R3-09: 专区候选独立测速预算切片与配额上限, 不挤占主池测速
        _sh_spd_calls = []

        def _fake_speed23(res_nodes, non_nodes, deadline_ts=None):
            _sh_spd_calls.append((list(res_nodes), list(non_nodes), deadline_ts))
            for n in list(res_nodes) + list(non_nodes):
                n["speed_probed"] = True
                n["speed_mbps"] = 60.0
                n["speed_probe_failed"] = False

        _r_vok_nospd = dict(
            _r_vok, raw="vless://b831381d-6324-4d53-ad4f-8cda48b30811@9.9.9.8:443?security=tls&sni=a.com#vok2",
            server="9.9.9.8", exit_ip="9.9.9.8", speed_probed=False, speed_mbps=None,
        )
        _r_hi_nospd1 = dict(
            _r_hi, raw="https://172.64.68.92:443?insecure=1#hi2", server="172.64.68.92",
            exit_ip="172.64.68.92", speed_probed=False, speed_mbps=None,
        )
        _r_hi_nospd2 = dict(
            _r_hi, raw="https://172.64.68.93:443?insecure=1#hi3", server="172.64.68.93",
            exit_ip="172.64.68.93", speed_probed=False, speed_mbps=None,
        )
        with _tmp23.TemporaryDirectory() as _td23s:
            _out23s = _os23.path.join(_td23s, "output")
            _os23.makedirs(_out23s, exist_ok=True)
            with _ctx23.ExitStack() as _st23s:
                _st23s.enter_context(_patch23.object(mv, "BASEDIR", _td23s))
                _st23s.enter_context(_patch23.object(mv, "OUTPUT_DIR", _out23s))
                _st23s.enter_context(_patch23.object(mv, "COUNTRY_DIR", _os23.path.join(_out23s, "by-country")))
                _st23s.enter_context(_patch23.object(mv, "RESIDENTIAL_COUNTRY_DIR", _os23.path.join(_out23s, "residential-by-country")))
                _st23s.enter_context(_patch23.object(mv, "AIRPORT_COUNTRY_DIR", _os23.path.join(_out23s, "airport-by-country")))
                _st23s.enter_context(_patch23.object(mv, "VPNGATE_STATE_PATH", _os23.path.join(_out23s, "vpngate_state.json")))
                _st23s.enter_context(_patch23.object(mv, "SOCKS_HTTPS_ALLOW_INSECURE_TLS", True))
                _st23s.enter_context(_patch23.object(mv, "SOCKS_HTTPS_MIN_SPEED_MBPS", 5.0))
                _st23s.enter_context(_patch23.object(mv, "SOCKS_HTTPS_SPEED_MAX_NODES", 1))
                _st23s.enter_context(_patch23.object(mv, "probe_top_nodes_speed", side_effect=_fake_speed23))
                _sh_out23s = []
                mv.classify_and_export(
                    [_r_vok_nospd, _r_hi_nospd1, _r_hi_nospd2], sh_extra_out=_sh_out23s
                )
        assert len(_sh_spd_calls) == 2, _sh_spd_calls
        assert [n["raw"] for n in _sh_spd_calls[0][1]] == [_r_vok_nospd["raw"]]
        assert len(_sh_spd_calls[1][1]) == 1  # 专区配额上限 1
        assert _sh_spd_calls[1][2] is not None  # 独立预算切片

        # 10) R3-06: 专项 HTTPS 列表重试不越过预算, 200 空内容记为健康
        class _FakeResp23:
            def __init__(self, status_code, text):
                self.status_code = status_code
                self.content = text.encode("utf-8")
                self.text = text

        with _patch23.object(mv, "http_get", return_value=_FakeResp23(200, "")):
            _g23, _st23, _er23, _ = mv._fetch_https_proxy_list_source("https://8.8.8.8/list.txt")
        assert _g23 == set() and _st23 == 200 and _er23 is None
        _calls23 = []

        def _hg23(url, **kw):
            _calls23.append(kw)
            if len(_calls23) == 1:
                return _FakeResp23(500, "")
            return _FakeResp23(200, "84.17.47.150:9002\n")

        with _patch23.object(mv, "http_get", side_effect=_hg23), \
             _patch23.object(mv.time, "sleep", return_value=None):
            _g23b, _st23b, _er23b, _ = mv._fetch_https_proxy_list_source("https://8.8.8.8/list.txt")
        assert _g23b == {"https://84.17.47.150:9002?insecure=1"} and _st23b == 200 and _er23b is None
        assert _calls23[0].get("require_https") is True
        _sleeps23 = []
        with _patch23.object(mv, "http_get", return_value=_FakeResp23(500, "")), \
             _patch23.object(mv.time, "sleep", side_effect=lambda s: _sleeps23.append(s)):
            _g23c, _st23c, _er23c, _ = mv._fetch_https_proxy_list_source(
                "https://8.8.8.8/list.txt", fetch_deadline=mv.time.time() + 1.0
            )
        assert _sleeps23 == [] and _st23c == 500 and _er23c

        # 11) R3-04: 专项 HTTPS 源强制 https/443
        assert mv._is_safe_public_url("https://8.8.8.8/list.txt", require_https=True) is True
        assert mv._is_safe_public_url("http://8.8.8.8/list.txt", require_https=True) is False
        assert mv._is_safe_public_url("https://8.8.8.8:8443/list.txt", require_https=True) is False

        # 12) R3-08: 环境变量容错解析, 非法/负数回退默认值
        with _patch23.dict(_os23.environ, {"FREESUB_TEST_INT": "abc", "FREESUB_TEST_FLOAT": "nan"}):
            assert mv._env_int("FREESUB_TEST_INT", 7, min_value=0) == 7
            assert mv._env_float("FREESUB_TEST_FLOAT", 1.5, min_value=0.0) == 1.5
        with _patch23.dict(_os23.environ, {"FREESUB_TEST_INT": "-5", "FREESUB_TEST_FLOAT": "-1"}):
            assert mv._env_int("FREESUB_TEST_INT", 7, min_value=0) == 7
            assert mv._env_float("FREESUB_TEST_FLOAT", 1.5, min_value=0.0) == 1.5
        with _patch23.dict(_os23.environ, {"FREESUB_TEST_INT": " 12 ", "FREESUB_TEST_FLOAT": "2.5"}):
            assert mv._env_int("FREESUB_TEST_INT", 7, min_value=0) == 12
            assert mv._env_float("FREESUB_TEST_FLOAT", 1.5, min_value=0.0) == 2.5
        assert mv.MAX_HTTPS_CANDIDATES >= 0 and mv.MAX_SOCKS5_CANDIDATES >= 0 and mv.SOCKS_HTTPS_MIN_SPEED_MBPS >= 0

        # 13) FREE-R3-02: 通用文本中带凭据的非代理 URL 不应被收进代理池
        assert mv.extract_nodes_from_text("clone: https://user:tok@github.example.com:443") == set()
        assert mv.extract_nodes_from_text("local: https://admin:pw@router.local:8443") == set()
        assert mv.extract_nodes_from_text("short: https://admin:pw@intranet:8443") == set()
        assert mv.extract_nodes_from_text("priv: https://u:p@192.168.1.1:8443") == set()
        assert "https://u:p@proxy.example.com:443" in mv.extract_nodes_from_text("ok: https://u:p@proxy.example.com:443")
        assert "https://u:p@8.8.8.8:8443" in mv.extract_nodes_from_text("ok: https://u:p@8.8.8.8:8443")

        # 14) FREE-R3-08: _check_mitm 三态返回 (异常返回 None, mitm_risk=False 且 mitm_verified=False)
        _mv_src23 = open(os.path.join(os.path.dirname(mv.__file__), "main_v2.py"), encoding="utf-8").read()
        assert "raw_mitm = val" in _mv_src23
        assert "mitm_risk = raw_mitm is True" in _mv_src23
        assert "mitm_verified = raw_mitm is False" in _mv_src23

        print("  ✅ 阶段23 全部断言通过 (HTTPS/SOCKS5 解析/导出/专栏顺序/预算保护)")
    except Exception as e:
        FAIL.append(f"[PHASE23] {type(e).__name__}: {e}")


def _phase24():
    print("阶段24: scripts 复审 S1-S6 回归 (YAML 别名守卫/非 CI 私网拦截/AAAA 混合记录/meta 校验)")
    import urllib.parse
    try:
        # S1/S6: 正常大订阅 (无锚点) 不被节点上限误杀, 且只解析一次 (不调用 compose)
        _big_lines = ["proxies:"]
        for _i in range(12000):
            _big_lines.append(
                f"  - {{name: n{_i}, type: ss, server: 1.2.3.{_i % 250 + 1}, port: 443, cipher: aes-128-gcm, password: p{_i}}}")
        _big_yaml = "\n".join(_big_lines)
        _orig_compose = mv.yaml.compose
        _compose_calls = []

        def _spy_compose(*a, **k):
            _compose_calls.append(1)
            return _orig_compose(*a, **k)

        mv.yaml.compose = _spy_compose
        try:
            _big_uris = mv._clash_yaml_to_uris(_big_yaml)
        finally:
            mv.yaml.compose = _orig_compose
        assert len(_big_uris) == 12000, f"正常大订阅被误杀: {len(_big_uris)}"
        assert len(_compose_calls) == 0, f"无锚点文档不应重复 compose: {len(_compose_calls)}"

        # S1: billion laughs 别名膨胀仍被拦截
        _bl_yaml = (
            'a: &a ["lol","lol","lol","lol","lol","lol","lol","lol","lol"]\n'
            "b: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a]\n"
            "c: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b]\n"
            "d: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c]\n"
            "e: &e [*d,*d,*d,*d,*d,*d,*d,*d,*d]\n"
            "f: &f [*e,*e,*e,*e,*e,*e,*e,*e,*e]\n"
            "g: &g [*f,*f,*f,*f,*f,*f,*f,*f,*f]\n"
            "h: &h [*g,*g,*g,*g,*g,*g,*g,*g,*g]\n"
            "i: &i [*h,*h,*h,*h,*h,*h,*h,*h,*h]\n"
            "proxies: *i\n"
        )
        assert mv._clash_yaml_to_uris(_bl_yaml) == set(), "billion laughs 未被拦截"

        # S1: 正常锚点合并文档仍可解析
        _anchor_yaml = (
            "base: &b {type: ss, server: 1.2.3.4, port: 443, cipher: aes-128-gcm, password: pw}\n"
            "proxies:\n  - <<: *b\n    name: a1\n  - <<: *b\n    name: a2\n"
        )
        assert len(mv._clash_yaml_to_uris(_anchor_yaml)) == 2, "合法锚点文档解析失败"

        # S2/S3: DoH 解析 mock
        class _FakeResp:
            def __init__(self, data):
                self.status_code = 200
                self._d = data

            def json(self):
                return self._d

        class _FakeSess:
            def __init__(self, answers):
                self.answers = answers
                self.queries = []

            def get(self, url, **kw):
                q = urllib.parse.parse_qs(urllib.parse.urlparse(url).query).get("type", ["?"])[0]
                self.queries.append(q)
                return _FakeResp({"Answer": self.answers.get(q, [])})

        _orig_direct = mv.get_direct_session
        _orig_ci = os.environ.get("GITHUB_ACTIONS")
        _orig_funnel = dict(mv.FUNNEL_STATS)
        _orig_res_hint = set(mv.RES_HINT_RAWS)
        try:
            # S3-a: A 记录混合公网+私网 -> 整域拦截
            _sess = _FakeSess({"A": [{"type": 1, "data": "93.184.216.34"}, {"type": 1, "data": "10.0.0.5"}], "AAAA": []})
            mv.get_direct_session = lambda: _sess
            mv._DNS_CACHE.clear(); mv._DNS_NEG_CACHE.clear(); mv._BLOCKED_PROBE_HOSTS.clear()
            assert mv.resolve_hosts("rebind1.example.test") == []
            assert mv._is_blocked_probe_host("rebind1.example.test")
            assert "A" in _sess.queries and "AAAA" in _sess.queries

            # S3-b: 公网 A + 私网 AAAA -> 整域拦截
            _sess = _FakeSess({"A": [{"type": 1, "data": "93.184.216.34"}], "AAAA": [{"type": 28, "data": "fd00::1"}]})
            mv.get_direct_session = lambda: _sess
            mv._DNS_CACHE.clear(); mv._DNS_NEG_CACHE.clear(); mv._BLOCKED_PROBE_HOSTS.clear()
            assert mv.resolve_hosts("rebind2.example.test") == []
            assert mv._is_blocked_probe_host("rebind2.example.test")

            # S3-c: 全公网 A + AAAA -> 返回全部记录
            _sess = _FakeSess({"A": [{"type": 1, "data": "93.184.216.34"}],
                               "AAAA": [{"type": 28, "data": "2606:2800:220:1:248:1893:25c8:1946"}]})
            mv.get_direct_session = lambda: _sess
            mv._DNS_CACHE.clear(); mv._DNS_NEG_CACHE.clear(); mv._BLOCKED_PROBE_HOSTS.clear()
            _ips = mv.resolve_hosts("good.example.test")
            assert len(_ips) == 2 and not mv._is_blocked_probe_host("good.example.test")

            # S2: 非 CI 路径下, 解析到私网的域名节点必须丢弃, 不得经 deferred 放回测活
            _sess = _FakeSess({"A": [{"type": 1, "data": "10.1.2.3"}], "AAAA": []})
            mv.get_direct_session = lambda: _sess
            mv._DNS_CACHE.clear(); mv._DNS_NEG_CACHE.clear(); mv._BLOCKED_PROBE_HOSTS.clear()
            os.environ.pop("GITHUB_ACTIONS", None)
            _cand = ("vless://u@rebind3.example.test:443?security=tls#n", {"proto": "vless"},
                     "rebind3.example.test", 443, "vless")
            assert mv.prefilter_candidates([_cand]) == [], "非 CI 路径私网域名节点被放行"
            assert mv.FUNNEL_STATS.get("prefilter_blocked") == 1
            # 私网 IP 字面量同样拦截
            _cand_lit = ("vless://u@192.168.1.10:443?security=tls#n", {"proto": "vless"},
                         "192.168.1.10", 443, "vless")
            assert mv.prefilter_candidates([_cand_lit]) == []

            # R6 回归: SS SIP002 padding / 纯 https+ssh 明文列表不解包 / Clash 未知传输与字段
            import base64 as _b64r6, urllib.parse as _up_r6
            _ss_b = _b64r6.b64encode(b"aes-128-gcm:secretpass").decode()
            _ss_u = "ss://" + _up_r6.quote(_ss_b, safe="") + "@1.2.3.4:443#n"
            _ss_p = mv.parse_node_uri(_ss_u)
            assert _ss_p and _ss_p[0].get("password") == "secretpass", f"SS padding 解码异常: {_ss_p}"
            assert mv.extract_nodes_from_text("ssh://x@1.2.3.4:22") == {"ssh://x@1.2.3.4:22"}
            assert mv.extract_nodes_from_text("https://u:p@8.8.8.8:443") == {"https://u:p@8.8.8.8:443"}
            _vm_r6 = mv._clash_yaml_to_uris(
                "proxies:\n  - {name: v1, type: vmess, server: 1.2.3.4, port: 443, "
                "uuid: 11111111-1111-1111-1111-111111111111, alterId: 0, cipher: auto, "
                "tls: true, skip-cert-verify: true, network: tcp}\n")
            assert len(_vm_r6) == 1
            _vm_obj = _b64r6.b64decode(next(iter(_vm_r6))[len("vmess://"):]).decode()
            assert '"allowInsecure": "1"' in _vm_obj, _vm_obj
            assert mv._clash_yaml_to_uris(
                "proxies:\n  - {name: v2, type: vless, server: 1.2.3.4, port: 443, "
                "uuid: 11111111-1111-1111-1111-111111111111, network: splithttp}\n") == set()
            _tr_r6 = mv._clash_yaml_to_uris(
                "proxies:\n  - {name: t, type: trojan, server: 1.2.3.4, port: 443, password: p, "
                "client-fingerprint: chrome, network: ws, ws-opts: {path: /x, headers: {host: a.com}}}\n")
            assert len(_tr_r6) == 1 and "fp=chrome" in next(iter(_tr_r6)) and "host=a.com" in next(iter(_tr_r6))
            assert mv._YAML_ANCHOR_HINT_RE.search('{"a":&x [1,2],"b":*x}')
        finally:
            mv.get_direct_session = _orig_direct
            mv.FUNNEL_STATS.clear()
            mv.FUNNEL_STATS.update(_orig_funnel)
            mv.RES_HINT_RAWS.clear()
            mv.RES_HINT_RAWS.update(_orig_res_hint)
            if _orig_ci is None:
                os.environ.pop("GITHUB_ACTIONS", None)
            else:
                os.environ["GITHUB_ACTIONS"] = _orig_ci

        print("  ✅ 阶段24 全部断言通过 (S1-S6 回归)")
    except Exception as e:
        FAIL.append(f"[PHASE24] {type(e).__name__}: {e}")


def run_test():
    print("=" * 70)
    print(f"阶段1: 协议解析器单元测试 ({len(SAMPLES)} 个样本)")
    print("=" * 70)
    try:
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
            if name == "vless_ipv6":
                assert server == "2001:db8::1" and "[" not in ob["server"], "IPv6 方括号未剥离"

        print()
        print("=" * 70)
        print(f"阶段2: Concord 配置合法性 ({len(outbounds)} 个 outbound)")
        print("=" * 70)
        import subprocess, tempfile, shutil, yaml as _yaml_chk
        if not os.path.exists(MH):
            print(f"  ⚠️ 未找到 Concord 内核 {MH}，显式跳过内核配置校验 (可在有内核环境下运行)")
        else:
            for idx, (name, ob) in enumerate(outbounds.items()):
                cfg = mv.build_test_config(ob, 53000 + idx)
                if not cfg:
                    FAIL.append(f"[CONFIG-NONE] {name}: build_test_config 返回空")
                    continue
                home_dir = tempfile.mkdtemp(prefix="mh_test_")
                path = os.path.join(home_dir, "config.yaml")
                try:
                    with open(path, "w", encoding="utf-8") as f:
                        _yaml_chk.safe_dump(cfg, f, allow_unicode=True, sort_keys=False)
                    ok, err = _kernel_check_config(MH, home_dir, path)
                    if ok:
                        print(f"  ✅ {name}: Concord 配置校验 PASS")
                    else:
                        err_short = (err or "?").splitlines()[-1][:120]
                        FAIL.append(f"[CHECK-FAIL] {name}: {err_short}")
                        print(f"  ❌ {name}: Concord 配置校验 FAIL → {err_short}")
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
            mark = "✅" if got == expect else "❌"
            if got != expect:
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
            "remote 1.2.3.4 1194",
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
        elif (
            "up /tmp/pwn.sh" in str(parsed_ovpn)
            or "script-security" in str(parsed_ovpn)
            or "up" in parsed_ovpn
            or "script-security" in parsed_ovpn
        ):
            FAIL.append("[VPNGATE-SEC] 危险 OpenVPN 指令未被剥离")
        elif mv.resolve_hosts("1.2.3.4") != ["1.2.3.4"] or mv.resolve_hosts("") != []:
            FAIL.append(f"[VPNGATE-KNOCK] 字面量 IP/空主机解析异常: {mv.resolve_hosts('1.2.3.4')}")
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
                mh_cfg = mv.build_clash_config([
                    {"name": "🇭🇰 香港 01 (家宽)", "type": "ss", "server": "1.1.1.1", "port": 443},
                    vg_clash,
                ], concord=False)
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
                    _n_prox = min(len([p for p in clash_cfg.get("proxies", []) if str(p.get("type", "")).lower() != "direct"]), 255)
                    vf.write(_b64.b64encode("\n".join(
                        f"ss://YWVzLTI1Ni1nY206cHc=@1.1.1.{i}:443#TW{i}" for i in range(_n_prox)
                    ).encode()).decode())
                with open(os.path.join(td, "clash.yaml"), "w", encoding="utf-8") as cf:
                    _yaml.safe_dump(clash_cfg, cf, allow_unicode=True)
                with open(os.path.join(td, "concord.yaml"), "w", encoding="utf-8") as cf:
                    _yaml.safe_dump(mv.build_clash_config(clash_cfg["proxies"], concord=True), cf, allow_unicode=True)
                for _sub in ("by-country", "residential-by-country", "airport-by-country"):
                    os.makedirs(os.path.join(td, _sub), exist_ok=True)
                with open(os.path.join(td, "residential-mihomo.yaml"), "w", encoding="utf-8") as mf:
                    _yaml.safe_dump(mh_cfg, mf, allow_unicode=True)
                with open(os.path.join(td, "residential.txt"), "w", encoding="utf-8") as rf:
                    rf.write(_b64.b64encode(b"ss://YWVzLTI1Ni1nY206cHc=@1.1.1.1:443#TW").decode())
                open(os.path.join(td, "airport.txt"), "w").close()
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
                        ok, err = _kernel_check_config(MH, home_dir, p)
                        if not ok:
                            FAIL.append(f"[RES-CONCORD-CHECK] Concord 配置校验失败: {err}")
                        else:
                            print("  ✅ residential-mihomo.yaml 通过真实 Concord 配置校验")
                    finally:
                        shutil.rmtree(home_dir, ignore_errors=True)
                print(f"  ✅ P0/P1/P2 回归及产物门禁正常 (score={s_good}>{s_bad}, name={spd_name})")
    except Exception as e:
        FAIL.append(f"[PHASE1-5] {type(e).__name__}: {e}")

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
        assert mv.TOTAL_TIME_BUDGET_SEC >= 0
        assert mv.IPPURE_BUDGET_SEC >= 0 and mv.SPEED_PROBE_BUDGET_SEC >= 0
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
        assert list(dict.fromkeys(order)) == ["R1", "A1", "O1"], f"unexpected speed probe order: {order}"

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
    except Exception as e:
        FAIL.append(f"[PHASE6] {type(e).__name__}: {e}")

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
                 _patch.object(mv, "HTTPS_PROXY_LIST_URLS", []), \
                 _patch.object(mv, "_get_airport_source_urls", return_value=[]), \
                 _patch.object(mv, "FREESUB_ENABLE_VPNGATE", False), \
                 _patch.object(mv, "http_get", side_effect=AssertionError("must not fetch local collector file over HTTP")):
                got_local = mv.fetch_raw_nodes()
            assert len(got_local) == 1 and "198.51.100.9" in got_local[0]
        assert mv.CONCORD_VERSION and len(mv.CONCORD_SHA256["linux"]) == 64
        assert mv.BATCH_PROBES_SIZE > 0 and mv.RES_SPEED_PROBE_TIMEOUT > 0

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
        _orig_mailtm = sys.modules.get("mailtm")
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
        if _orig_mailtm is not None:
            sys.modules["mailtm"] = _orig_mailtm
        else:
            sys.modules.pop("mailtm", None)
        assert got_otp == "482913", f"HTML OTP extraction failed: {got_otp!r}"

        print("  ✅ 阶段7 全部断言通过 (多源 / unknown修正 / 离线ASN预标 / 家宽记忆池 / 64批二分 / HTML验证码)")
    except Exception as e:
        FAIL.append(f"[PHASE7] {type(e).__name__}: {e}")

    # 阶段8: 10 分片并发流水线 (prepare -> probe -> merge) 端到端数据往返模拟
    print()
    print("=" * 70)
    print("阶段8: 分片流水线往返模拟")
    print("=" * 70)
    try:
        assert mv.SPEED_PROBE_WORKERS > 0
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
                 _patch.object(mv, "RAW_SOURCE_MAP", {u: "https://example.com/sub.txt" for u in fake_uris}), \
                 _patch.object(mv, "load_residential_state", return_value={}):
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
            def _fake_cls(results, deadline_ts=None, sh_extra_out=None):
                seen_merged["n"] = len(results)
                return [], [], []
            with _patch.object(mv, "setup_environment", return_value=None), \
                 _patch.object(mv, "OUTPUT_DIR", os.path.join(td, "out")), \
                 _patch.object(mv, "RESIDENTIAL_STATE_PATH", os.path.join(td, "out", "residential_state.json")), \
                 _patch.object(mv, "chain_retest", side_effect=lambda r, deadline_ts=None: r), \
                 _patch.object(mv, "classify_and_export", side_effect=_fake_cls):
                aborted = False
                try:
                    mv.run_stage_merge(sh_dir, rs_dir)
                except RuntimeError as _re_msg:
                    aborted = "无存活节点" in str(_re_msg)
                assert aborted is True, "empty classify must abort loudly"
            st_p = os.path.join(td, "out", "last_run_status.json")
            with open(st_p, encoding="utf-8") as sf:
                assert _json.load(sf)["status"] == "aborted_no_alive"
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
    except Exception as e:
        FAIL.append(f"[PHASE8] {type(e).__name__}: {e}")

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
    except Exception as e:
        FAIL.append(f"[PHASE9] {type(e).__name__}: {e}")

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
        assert len(m_tpl["direct_proxies"]) >= 1 and len(c_tpl["direct_proxies"]) >= 1
        assert m_tpl["group_base"].get("url")
        assert m_tpl["auto_params"].get("tolerance") is not None and c_tpl["auto_params"].get("tolerance") is not None

        m_cfg = mv.build_clash_config([{"name": "🇭🇰 中国香港 01", "type": "ss", "server": "1.1.1.1", "port": 443}], concord=False)
        m_groups = {g["name"]: g for g in m_cfg["proxy-groups"]}
        assert m_cfg["tun"].get("stack") and m_cfg["tun"].get("congestion-controller")
        assert m_groups["自动选择"].get("url") and m_groups["自动选择"].get("tolerance") is not None
        assert isinstance(m_cfg.get("dns"), dict) and isinstance(m_cfg.get("hosts"), dict)
        assert "proxy-providers" not in m_cfg and "group_common_auto" not in m_cfg

        c_cfg10 = mv.build_clash_config([{"name": "🇺🇸 美国 01", "type": "vless", "server": "2.2.2.2", "port": 443}], concord=True)
        c_groups10 = {g["name"]: g for g in c_cfg10["proxy-groups"]}
        assert c_groups10["智能选择"]["type"] == "smart" and c_groups10["智能选择"].get("tolerance") is not None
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

        print("  ✅ 阶段10 全部断言通过 (MyClash Lite 快照加载 / 模板结构 / 规则目标门禁)")
    except Exception as e:
        FAIL.append(f"[PHASE10] {type(e).__name__}: {e}")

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
                 _patch.object(mv, "HTTPS_PROXY_LIST_URLS", []), \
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
    except Exception as e:
        FAIL.append(f"[PHASE11] {type(e).__name__}: {e}")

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
            with open(os.path.join(repo_root, rel), encoding="utf-8") as tf:
                txt = tf.read()
            assert "CERT_NONE" not in txt, f"CERT_NONE left in {rel}"
        with open(os.path.join(repo_root, "airport/subscribe/airport.py"), encoding="utf-8") as af:
            ap_txt = af.read()
        assert "Loader=yaml.FullLoader" not in ap_txt and "yaml.SafeLoader.add_constructor" not in ap_txt and "yaml.FullLoader.add_constructor" not in ap_txt

        # 3) subconverter CRLF 注入拦截 + utils.hide 脱敏 (轻量加载，无第三方依赖)
        import types as _types12
        _sub12 = os.path.join(repo_root, "airport", "subscribe")
        _fu = _types12.ModuleType("utils")
        _fu.trim = lambda s: str(s).strip() if s is not None else ""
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
        with open(os.path.join(repo_root, "airport/subscribe/utils.py"), encoding="utf-8") as uf:
            utils_txt = uf.read()
        assert 'url[:-7] + "*" * 7' not in utils_txt and "_SafeRedirectHandler" in utils_txt and "len(seg) >= 6" in utils_txt
        uv_dir = os.path.join(repo_root, "airport", "subscribe")
        if uv_dir not in sys.path:
            sys.path.insert(0, uv_dir)
        import urlvalidator as _uv12
        for bad_au in ("http://127.0.0.1/sub", "http://169.254.169.254/sub", "https://[::ffff:127.0.0.1]/sub", "https://localhost/sub", "https://user:pw@example.com/sub"):
            assert _uv12.is_safe_public_url(bad_au) is False, f"urlvalidator must block {bad_au}"

        # 5) sync-myclash.yml & update.yml 健壮性 (结构性断言，避免模板/工作流同步时误报)
        with open(os.path.join(repo_root, ".github/workflows/sync-myclash.yml"), encoding="utf-8") as sf:
            sm_txt = sf.read()
        assert "scripts/requirements.txt" in sm_txt
        assert "rebase --abort" in sm_txt or "merge --abort" in sm_txt
        with open(os.path.join(repo_root, ".github/workflows/update.yml"), encoding="utf-8") as uf:
            up_txt = uf.read()
        assert "rebase --abort" in up_txt or "merge --abort" in up_txt
        assert "PUSHED=1" in up_txt or "git push" in up_txt
        assert "':!output/last_run_status.json'" not in up_txt and "output/last_run_status.json" in up_txt
        for dirpath, _, fnames in os.walk(os.path.join(repo_root, "airport", "subscribe")):
            for fn in fnames:
                if not fn.endswith(".py"):
                    continue
                with open(os.path.join(dirpath, fn), encoding="utf-8") as pyf:
                    for line in pyf:
                        stripped = line.lstrip()
                        if stripped.startswith("#"):
                            continue
                        assert "urllib.request.urlopen(" not in line, f"raw urlopen left in {fn}: {stripped[:80]}"

        # 6) airport.yml + GitHubService.cs 镜像收敛 + main_v2 重定向与真取消预算
        with open(os.path.join(repo_root, ".github/workflows/airport.yml"), encoding="utf-8") as ayf:
            ay_txt = ayf.read()
        assert "git add output/airport-pool/" not in ay_txt
        assert "airport-pool" in ay_txt and ("gh release" in ay_txt or "release upload" in ay_txt)
        with open(os.path.join(repo_root, "collector/core/GitHubService.cs"), encoding="utf-8") as ghf:
            gh_cs = ghf.read()
        assert "ghfast.top" not in gh_cs and "gh-proxy.com" not in gh_cs
        assert "cdn.jsdelivr.net" in gh_cs or "raw.githubusercontent.com" in gh_cs
        with open(os.path.join(repo_root, "scripts/main_v2.py"), encoding="utf-8") as mvf:
            mv_txt = mvf.read()
        assert "cancel_futures=True" in mv_txt and "corrupt_shards" in mv_txt and "last_run_status.json" in mv_txt

        print("  ✅ 阶段12 全部断言通过 (SSRF / VLESS明文 / 无CERT_NONE / 无FullLoader / CRLF拦截 / 脱敏 / CI门禁)")
    except Exception as e:
        FAIL.append(f"[PHASE12] {type(e).__name__}: {e}")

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
                with open(res_txt_p, encoding="utf-8") as rf:
                    assert mv.base64.b64decode(rf.read()).decode().strip() == ""
            assert os.path.exists(os.path.join(out13, "v2ray.txt")) and os.path.exists(os.path.join(out13, "clash.yaml"))

        # R2-02: airport.yml merge 前回读全部 5 个跨轮状态文件
        with open(os.path.join(repo_root, ".github/workflows/airport.yml"), encoding="utf-8") as ayf:
            ay_txt = ayf.read()
        for state_f in ("transient-failures.json", "subscribes.txt", "valid-domains.txt", "domains.txt", "blocked-domains.txt"):
            assert state_f in ay_txt, f"airport.yml missing Release restore for {state_f}"
        assert 'gh release download airport-pool -p "$f"' in ay_txt

        # R2-03: 单机 main() / merge 路径必须把 deadline_ts 传给 classify_and_export
        import re as _re13
        with open(os.path.join(repo_root, "scripts/main_v2.py"), encoding="utf-8") as mvf:
            mv_txt = mvf.read()
        _cls_calls13 = _re13.findall(r"classify_and_export\((.*?)\)", mv_txt, _re13.S)
        _cls_calls13 = [c for c in _cls_calls13 if "test_results" in c and ":" not in c]
        assert len(_cls_calls13) >= 2, _cls_calls13
        assert all("deadline_ts=" in c for c in _cls_calls13), _cls_calls13
        assert "classify_and_export(test_results)" not in mv_txt

        # R2-04: merge 条件容忍分片 failure + merge_shards 缺片/损坏计数并继续
        # S6-01 严格模式: 仅全部分片成功才合并发布, 缺片由 --require-complete-shards 阻断
        assert "needs.collect-shard.result == 'success'" in ay_txt and "!cancelled()" in ay_txt
        assert "--require-complete-shards" in ay_txt and "--shard-count 4" in ay_txt
        with open(os.path.join(repo_root, "airport/subscribe/merge_shards.py"), encoding="utf-8") as msf:
            ms_txt = msf.read()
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
            with open(os.path.join(out13m, "subscribes.txt"), "w", encoding="utf-8") as f:
                f.write("https://old.example.com/sub\n")
            shards13 = os.path.join(td13m, "shards")
            d0 = os.path.join(shards13, "shard-0"); os.makedirs(d0)
            with open(os.path.join(d0, "subscribes.txt"), "w", encoding="utf-8") as f:
                f.write("https://new0.example.com/sub\n")
            with open(os.path.join(d0, "valid-domains.txt"), "w", encoding="utf-8") as f:
                f.write("new0.example.com\n")
            # shard-1 缺失
            d2 = os.path.join(shards13, "shard-2"); os.makedirs(d2)
            with open(os.path.join(d2, "subscribes.txt"), "wb") as f:
                f.write(b"\xff\xfe\x00bad")
            d3 = os.path.join(shards13, "shard-3"); os.makedirs(d3)
            with open(os.path.join(d3, "subscribes.txt"), "w", encoding="utf-8") as f:
                f.write("https://new3.example.com/sub\n")
            # discovered-domains artifact 目录 (非 shard-N) 的增量文件也必须被合并
            dd = os.path.join(shards13, "discovered"); os.makedirs(dd)
            with open(os.path.join(dd, "domains.txt"), "w", encoding="utf-8") as f:
                f.write("discovered.example.com\n")
            with open(os.path.join(dd, "subscribes-extra.txt"), "w", encoding="utf-8") as f:
                f.write("https://extra.example.com/sub\n")
            with _patch.object(_ms13, "REPO_ROOT", repo13), \
                 _patch.object(_ms13, "DATA_BASE", data13), \
                 _patch.object(sys, "argv", ["merge_shards.py", "--shards-dir", shards13, "--shard-count", "4", "--skip-health-check", "--no-push"]):
                _ms13.main()
            with open(os.path.join(out13m, "merge-report.json"), encoding="utf-8") as f:
                report13 = _json.load(f)
            assert report13["missing_shards"] == [1] and report13["corrupt_shards"] == [2] and report13["partial_shards"] is True, report13
            with open(os.path.join(out13m, "merge-notes.txt"), encoding="utf-8") as f:
                notes13 = f.read()
            assert "缺失 shard 1" in notes13 and "损坏 shard 2" in notes13
            with open(os.path.join(out13m, "subscribes.txt"), encoding="utf-8") as f:
                subs13 = f.read().split()
            assert "https://old.example.com/sub" in subs13 and "https://new0.example.com/sub" in subs13 and "https://new3.example.com/sub" in subs13
            assert "https://extra.example.com/sub" in subs13
            with open(os.path.join(out13m, "domains.txt"), encoding="utf-8") as f:
                doms13 = f.read()
            assert "discovered.example.com" in doms13

        print("  ✅ 阶段13 全部断言通过 (R2-01 家宽退出 / R2-02 状态回读 / R2-03 deadline 传递 / R2-04 缺片容错)")
    except Exception as e:
        FAIL.append(f"[PHASE13] {type(e).__name__}: {e}")


    print()
    print("=" * 70)
    print("阶段14: 第三轮复审修复回归 (FREE-3/4/5/9/12)")
    print("=" * 70)
    try:
        import time as _time
        import gzip as _gz14
        import subprocess as _sp14
        import types as _types14
        import importlib.util as _ilu14
        import yaml as _yaml14

        repo_root14 = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

        # FREE-3-01: Clash YAML / base64(YAML) / proxy-groups
        yaml_min = "proxies:\n  - name: n\n    type: vless\n    server: a.com\n    port: 443\n    uuid: u\n    tls: true\n"
        assert mv.extract_nodes_from_text(yaml_min) == {"vless://u@a.com:443?security=tls#n"}
        yaml_b64 = mv.base64.b64encode(yaml_min.encode()).decode()
        assert mv.extract_nodes_from_text(yaml_b64) == {"vless://u@a.com:443?security=tls#n"}
        yaml_groups = yaml_min + "proxy-groups:\n  - name: g\n    type: select\n    proxies:\n      - n\n"
        assert len(mv.extract_nodes_from_text(yaml_groups)) == 1

        # FREE-3-03: /? query 形式
        ob_q = mv.parse_node_uri("vless://uuid@example.com:443/?security=tls&sni=a.com&type=ws&path=%2Fws#n")[0]
        assert ob_q.get("tls", {}).get("enabled") is True and ob_q["tls"]["server_name"] == "a.com"
        ob_q2 = mv.parse_node_uri("trojan://pw@example.com:443/?sni=a.com&allowInsecure=1#n")[0]
        assert ob_q2["tls"]["server_name"] == "a.com" and ob_q2["tls"]["insecure"] is True
        ob_q3 = mv.parse_node_uri("hy2://pw@example.com:443/?sni=a.com&insecure=1#n")[0]
        assert ob_q3["tls"]["server_name"] == "a.com" and ob_q3["tls"]["insecure"] is True

        # FREE-3-04: SSRF 守卫
        assert mv._is_public_ip(mv.ipaddress.ip_address("100.64.0.1")) is False
        assert mv._is_safe_public_url("http://example.com:99999/") is False
        assert mv._is_safe_public_url("http://example.com:abc/") is False
        with _patch.dict(os.environ, {"HTTPS_PROXY": "http://127.0.0.1:7890"}), \
             _patch.object(mv.socket, "getaddrinfo", side_effect=OSError("dns fail")):
            assert mv._is_safe_public_url("https://nonexistent.invalid.example/") is False

        # FREE-3-05: vmess 解析容错
        def _vm14(d):
            return mv.parse_vmess("vmess://" + mv.base64.b64encode(json.dumps(d).encode()).decode())
        vm_http = _vm14({"add": "a.com", "port": "443.0", "id": "u", "aid": "auto", "net": "http",
                         "tls": "TLS", "host": "h1.com,h2.com", "path": "/h", "verify_cert": "true"})
        assert vm_http and vm_http["server_port"] == 443 and vm_http["transport"]["type"] == "http"
        assert vm_http["transport"]["host"] == ["h1.com", "h2.com"] and vm_http["tls"]["insecure"] is False
        vm_insec = _vm14({"add": "a.com", "port": "443", "id": "u", "net": "tcp", "tls": "tls", "verify_cert": "false"})
        assert vm_insec["tls"]["insecure"] is True

        # FREE-3-08: Clash YAML 转换 (h2 / skip-cert-verify 字符串 / tuic 密码斜杠)
        yaml_h2 = ("proxies:\n  - name: v\n    type: vless\n    server: a.com\n    port: 443\n    uuid: u\n"
                   "    tls: true\n    network: h2\n    h2-opts:\n      host: [h.com]\n      path: /h\n"
                   "    skip-cert-verify: 'false'\n")
        got_h2 = mv._clash_yaml_to_uris(yaml_h2)
        assert len(got_h2) == 1
        h2_uri = next(iter(got_h2))
        assert "type=h2" in h2_uri and "allowInsecure" not in h2_uri
        yaml_tuic = "proxies:\n  - name: t\n    type: tuic\n    server: a.com\n    port: 443\n    uuid: u\n    password: p/w\n"
        tuic_uri = next(iter(mv._clash_yaml_to_uris(yaml_tuic)))
        assert "%2F" in tuic_uri and mv.parse_node_uri(tuic_uri) is not None

        # FREE-3-09: ss 解析
        ss_b64_pw = "ss://" + mv.base64.urlsafe_b64encode(b"aes-256-gcm:abc%20def").decode().rstrip("=") + "@h.com:8388#n"
        assert mv.parse_node_uri(ss_b64_pw)[0]["password"] == "abc%20def"
        assert mv.parse_node_uri("ss://aes-256-gcm%3Apass123@h.com:8388#n")[0]["password"] == "pass123"
        legacy_ss = "ss://" + mv.base64.urlsafe_b64encode(b"aes-256-gcm:pass@h.com:8388").decode().rstrip("=") + "?plugin=obfs-local#n"
        assert mv.parse_node_uri(legacy_ss)[0]["password"] == "pass"

        # FREE-3-10/11/12/15/17/20
        assert mv.parse_node_uri("vless://uuid@example.com:443?security=tls&type=#n") is not None
        assert mv.parse_node_uri("tuic://u:p/w@a.com:443#n")[0]["password"] == "p/w"
        assert mv.parse_node_uri("anytls://p/w@a.com:443#n")[0]["password"] == "p/w"
        assert mv.parse_node_uri("ssh://u:p@a.com:abc") is None
        assert mv.parse_node_uri("ssh://u:p@a.com:70000") is None
        md_nodes = mv.extract_nodes_from_text("see [node](vless://uuid@a.com:443?security=tls#name)")
        assert md_nodes == {"vless://uuid@a.com:443?security=tls#name"}
        ob_sni = mv.parse_node_uri("vless://u@a.com:443?security=tls&sni=#n")[0]
        assert ob_sni["tls"]["server_name"] == "a.com"
        assert mv.parse_node_uri("vless://u@a.com:70000?security=tls#n") is None
        ob_obfs = mv.parse_node_uri("hy2://pw@a.com:443?obfs=NONE&mport=2097-2087,443#n")[0]
        assert "obfs" not in ob_obfs and ob_obfs.get("server_ports") == ["443:443"]

        # FREE-3-13: relay 转换失败返回 None (ssh 已支持 Clash 导出, 改用未知协议作为失败样本)
        assert mv.build_test_config({"type": "vless", "server": "a.com", "server_port": 443, "uuid": "u"},
                                    51000, chain_relay={"type": "unknown-proto", "server": "b.com", "server_port": 22}) is None

        # FREE-3-16/07: gzip 限长解压
        gz_bytes = _gz14.compress(b"hello")
        class _R14:
            content = gz_bytes
            text = "hello"
        assert mv._response_body_text(_R14(), "x.gz") == "hello"
        try:
            mv._gunzip_limited(_gz14.compress(b"a" * 1000), max_bytes=100)
            raise AssertionError("gzip limit not enforced")
        except ValueError:
            pass

        # FREE-3-18/19: 端口去重 + FRONT_PROXY 解析
        p_a, p_b = mv._alloc_socks_port(), mv._alloc_socks_port()
        try:
            assert p_a != p_b
            with _patch.dict(os.environ, {"FRONT_PROXY": "socks5://user:pass@[::1]:1080/"}):
                fo, _ = mv._resolve_front_proxy()
            assert fo and fo["server"] == "::1" and fo["port"] == 1080 and fo["username"] == "user" and fo["password"] == "pass"
            with _patch.dict(os.environ, {"FRONT_PROXY": "bad-value"}):
                assert mv._resolve_front_proxy() == (None, "")
        finally:
            mv._release_reserved_ports([p_a, p_b])

        # FREE-3-22: DNS 缓存 TTL
        with mv._DNS_LOCK:
            mv._DNS_CACHE["ttl.example.test"] = (_time.monotonic() + 60, ["1.2.3.4"])
        assert mv.resolve_hosts("ttl.example.test") == ["1.2.3.4"]
        with mv._DNS_LOCK:
            mv._DNS_CACHE["ttl.example.test"] = (_time.monotonic() - 1, ["1.2.3.4"])
        class _BadSess14:
            def get(self, *a, **k):
                raise RuntimeError("no net")
        with _patch.object(mv, "get_direct_session", return_value=_BadSess14()), \
             _patch.object(mv, "_getaddrinfo_timeout", return_value=[]):
            assert mv.resolve_hosts("ttl.example.test") == []

        # FREE-4-02/03/05: chain_retest
        def _mk_node14(raw, server, proto, ob, **kw):
            d = {"raw": raw, "outbound": ob, "server": server, "port": 443, "proto": proto,
                 "alive": True, "is_stalled": False, "mitm_risk": False, "udp_ok": False,
                 "latency_ms": 50, "exit_ip": server, "exit_asn_online": 1}
            d.update(kw)
            return d
        relay = _mk_node14("vless://r@1.1.1.1:443?security=tls#r", "1.1.1.1", "vless",
                           {"type": "vless", "uuid": "r", "server": "1.1.1.1", "server_port": 443, "tls": {"enabled": True}}, latency_ms=10)
        orig = _mk_node14("vless://u@10.0.0.1:443?security=tls#rep", "10.0.0.1", "vless",
                          {"type": "vless", "uuid": "u", "server": "10.0.0.1", "server_port": 443, "tls": {"enabled": True}})
        clone = dict(orig)
        clone["raw"] = "vless://u@10.0.0.1:443?security=tls#clone"
        ovpn_cand = _mk_node14("vpngate://10.0.0.2:1194", "10.0.0.2", "openvpn",
                               {"type": "openvpn", "proto": "udp", "server": "10.0.0.2", "server_port": 1194, "ca": "x"})
        tested = []
        def _fake_batch14(b, chain_relay=None, fast_liveness=False, tested_out=None):
            tested.extend(b)
            if tested_out is not None:
                tested_out.update(it[0] for it in b)
            return []
        with _patch.object(mv, "classify_network_type",
                           side_effect=lambda ip, *a, **k: ("residential", 90) if str(ip).startswith("10.") else ("datacenter", 80)), \
             _patch.object(mv, "test_batch_nodes", side_effect=_fake_batch14):
            mv.chain_retest([relay, orig, clone, ovpn_cand])
        assert orig.get("_chain_failed") is True and clone.get("_chain_failed") is True, (orig.get("_chain_failed"), clone.get("_chain_failed"), tested)
        assert not ovpn_cand.get("_chain_failed") and all(it[2] != "10.0.0.2" for it in tested)
        d_orig = _mk_node14("vless://u@10.0.0.9:443?security=tls#d", "10.0.0.9", "vless",
                            {"type": "vless", "uuid": "u", "server": "10.0.0.9", "server_port": 443, "tls": {"enabled": True}})
        with _patch.object(mv, "classify_network_type", return_value=("residential", 90)):
            mv.chain_retest([relay, d_orig], deadline_ts=_time.time() - 1)
        assert not d_orig.get("_chain_failed")

        # FREE-4-04/10/11/12: 转换器
        tj = mv.parse_node_uri("trojan://p/w@1.2.3.4:443?security=tls&sni=a.com&type=ws&path=%2Fws%3Fed%3D2560&host=cdn.example.com#t")[0]
        tj_clash = mv.outbound_to_clash(tj, "t")
        assert tj_clash["ws-opts"]["headers"]["Host"] == "cdn.example.com"
        assert tj_clash["ws-opts"]["path"] == "/ws" and tj_clash["ws-opts"]["max-early-data"] == 2560
        tj_link = mv.outbound_to_v2ray_link(tj, "t")
        assert "%2F" in tj_link.split("@")[0] and "ed=2560" in tj_link
        tj_h2 = mv.parse_node_uri("trojan://pw@1.2.3.4:443?security=tls&sni=a.com&type=http&path=%2Fh&host=h.com#t")[0]
        assert mv.outbound_to_clash(tj_h2, "t")["h2-opts"]["path"] == "/h"
        assert "path=%2Fh" in mv.outbound_to_v2ray_link(tj_h2, "t")
        assert mv.outbound_to_v2ray_link({"type": "vless", "server": "a.com", "server_ports": ["bad"], "uuid": "u"}, "t") == ""

        # FREE-4-09: country OTHER 不覆盖离线兜底
        n_other = {"raw": "vless://u@1.2.3.4:443?security=tls#o",
                   "outbound": {"type": "vless", "uuid": "u", "server": "1.2.3.4", "server_port": 443, "tls": {"enabled": True}},
                   "server": "1.2.3.4", "port": 443, "proto": "vless", "alive": True, "is_stalled": False, "mitm_risk": False,
                   "udp_ok": True, "dns_ok": True, "latency_ms": 100, "exit_ip": "1.2.3.4", "speed_bps": 1_000_000,
                   "country": "OTHER", "net_type": "residential", "confidence": 90, "ippure_checked": True,
                   "fraud_score": 10, "speed_mbps": 50.0, "speed_probed": True, "speed_probe_failed": False}
        class _DummyReader14:
            def get(self, ip):
                return None
            def close(self):
                pass
        with _patch.object(mv.maxminddb, "open_database", side_effect=lambda *a, **k: _DummyReader14()), \
             _patch.object(mv, "_open_openasn_db", return_value=None), \
             _patch.object(mv, "resolve_host", return_value="5.6.7.8"), \
             _patch.object(mv, "offline_ip_lookup", return_value=("US", 1, "org")), \
             _patch.object(mv, "probe_nodes_ippure", return_value=0), \
             _patch.object(mv, "probe_top_nodes_speed", return_value=None), \
             _patch.object(mv, "probe_residential_ai_unlock", return_value=None), \
             _patch.object(mv, "_save_ip_cache", return_value=None):
            uo, ro, _ = mv.classify_and_export([n_other])
        assert uo[0]["country"] == "US"

        # FREE-4-17: 双栈不匹配只标首节点
        a17 = {"net_type": "datacenter", "confidence": 70, "fraud_score": 10}
        b17 = {"net_type": "datacenter", "confidence": 70, "fraud_score": 10}
        mv.apply_ippure_info([a17, b17], {"ip": "2001:db8::1", "countryCode": "JP", "isResidential": True,
                                          "isBroadcast": False, "fraudScore": 5}, expected_ip="1.2.3.4")
        assert a17.get("ippure_attempted") is True and not b17.get("ippure_attempted")

        # FREE-4-01/5-07: deadline 前未发请求不标 attempted
        n_dl = {"outbound": {"type": "vless"}, "exit_ip": "9.9.9.9", "net_type": "unknown", "confidence": 30, "fraud_score": -1}
        class _NoSess14:
            def get(self, *a, **k):
                raise AssertionError("must not request after deadline")
        with _tempfile.TemporaryDirectory() as td14i, \
             _patch.object(mv, "_mihomo_exe", return_value=__file__), \
             _patch.object(mv, "build_batch_test_config", return_value={"listeners": [{"port": 51234}]}), \
             _patch.object(mv, "_alloc_socks_port", return_value=51234), \
             _patch.object(mv, "_start_mihomo", return_value=object()), \
             _patch.object(mv, "_wait_ready_ports", side_effect=lambda proc, ports, **kw: (_time.sleep(0.3), list(ports))[1]), \
             _patch.object(mv, "_stop_mihomo", return_value=None), \
             _patch.object(mv, "get_probe_session", return_value=_NoSess14()), \
             _patch.object(mv.tempfile, "mkdtemp", return_value=td14i):
            mv.probe_nodes_ippure([n_dl], deadline_ts=_time.time() + 0.2)
        assert not n_dl.get("ippure_attempted")

        # FREE-4-18/19: 缓存坏值保护 + rDNS 空结果短 TTL
        with _patch.object(mv, "_load_ip_cache", return_value={"scam:1.2.3.4": {"ts": _time.time(), "val": "bad"}}), \
             _patch.object(mv, "get_direct_session", side_effect=RuntimeError("no net")):
            assert mv.scamalytics_fraud_score("1.2.3.4") == -1
        with _patch.object(mv, "_IP_CACHE_MEM", {}), \
             _patch.object(mv, "_load_ip_cache", side_effect=lambda: mv._IP_CACHE_MEM), \
             _patch.object(mv, "get_direct_session", side_effect=RuntimeError("no net")):
            assert mv.get_rdns("1.2.3.4") == ""
            assert mv._IP_CACHE_MEM["rdns:1.2.3.4"]["ttl"] == 300

        # FREE-5-03/04: verify_output_artifacts 损坏 concord / residential.txt 缺失与损坏
        with _tempfile.TemporaryDirectory() as td14:
            with open(os.path.join(td14, "v2ray.txt"), "w", encoding="utf-8") as f:
                f.write(mv.base64.b64encode(b"ss://YWVzLTI1Ni1nY206cHc=@1.1.1.1:443#A").decode())
            good_cfg = mv.build_clash_config([{"name": "A", "type": "ss", "server": "1.1.1.1", "port": 443}], concord=False)
            with open(os.path.join(td14, "clash.yaml"), "w", encoding="utf-8") as f:
                _yaml14.safe_dump(good_cfg, f, allow_unicode=True)
            with open(os.path.join(td14, "concord.yaml"), "w", encoding="utf-8") as f:
                f.write("proxies: [unclosed")
            errs14 = mv.verify_output_artifacts(td14)
            assert any("invalid YAML" in e for e in errs14), errs14
            os.remove(os.path.join(td14, "concord.yaml"))
            with open(os.path.join(td14, "residential-clash.yaml"), "w", encoding="utf-8") as f:
                _yaml14.safe_dump(good_cfg, f, allow_unicode=True)
            errs14b = mv.verify_output_artifacts(td14)
            assert any("residential.txt" in e for e in errs14b), errs14b
            with open(os.path.join(td14, "residential.txt"), "w", encoding="utf-8") as f:
                f.write("!!!not-base64!!!")
            errs14c = mv.verify_output_artifacts(td14)
            assert any("residential.txt" in e for e in errs14c), errs14c

        # FREE-5-05: cred_fingerprint 覆盖 obfs / alter_id / openvpn
        h1 = {"type": "hysteria2", "password": "p", "obfs": {"type": "salamander", "password": "a"}}
        h2 = {"type": "hysteria2", "password": "p", "obfs": {"type": "salamander", "password": "b"}}
        assert mv.cred_fingerprint(h1, "hysteria2") != mv.cred_fingerprint(h2, "hysteria2")
        v1 = {"type": "vmess", "uuid": "u", "alter_id": 0}
        v2 = {"type": "vmess", "uuid": "u", "alter_id": 1}
        assert mv.cred_fingerprint(v1, "vmess") != mv.cred_fingerprint(v2, "vmess")
        o1 = {"type": "openvpn", "proto": "udp", "cipher": "AES-128-CBC", "ca": "x"}
        o2 = {"type": "openvpn", "proto": "tcp", "cipher": "AES-256-CBC", "ca": "x"}
        assert mv.cred_fingerprint(o1, "openvpn") != mv.cred_fingerprint(o2, "openvpn")

        # FREE-5-06: --stage= 形式识别
        r_stage = _sp14.run([sys.executable, os.path.join(os.path.dirname(__file__), "main_v2.py"), "--stage=bogus"],
                            capture_output=True, text=True, timeout=15)
        assert r_stage.returncode == 2 and "invalid choice" in (r_stage.stderr or ""), (r_stage.returncode, r_stage.stderr)

        # FREE-5-08: export_all fraud_score None 兜底
        with _tempfile.TemporaryDirectory() as td14e:
            out14 = os.path.join(td14e, "out")
            n_none = {"raw": "ss://YWVzLTI1Ni1nY206cHc=@1.1.1.1:443#A", "server": "1.1.1.1", "port": 443, "proto": "ss",
                      "outbound": {"type": "shadowsocks", "method": "aes-256-gcm", "password": "pw", "server": "1.1.1.1", "server_port": 443},
                      "country": "US", "net_type": "datacenter", "confidence": 90, "fraud_score": None,
                      "latency_ms": 50, "speed_mbps": 30.0}
            with _patch.object(mv, "OUTPUT_DIR", out14), \
                 _patch.object(mv, "COUNTRY_DIR", os.path.join(out14, "by-country")), \
                 _patch.object(mv, "RESIDENTIAL_COUNTRY_DIR", os.path.join(out14, "residential-by-country")), \
                 _patch.object(mv, "AIRPORT_COUNTRY_DIR", os.path.join(out14, "airport-by-country")), \
                 _patch.object(mv, "VPNGATE_STATE_PATH", os.path.join(out14, "vpngate_state.json")):
                mv.export_all([n_none], [], [n_none])

        # FREE-5-09: filter_policy 记录 unique_exported
        with _tempfile.TemporaryDirectory() as td14p:
            mv.save_filter_policy(td14p, exported_count=77)
            assert mv.load_previous_export_count(td14p) == 77

        # FREE-5-13/14/15/16
        buckets14, _, _ = mv._group_names_by_region(["US-HK 节点"])
        assert buckets14["香港"] == ["US-HK 节点"] and buckets14["美国"] == []
        vm_ps = "vmess://" + mv.base64.b64encode(json.dumps({"ps": "剩余流量 50G", "add": "a.com", "port": "443", "id": "u"}).encode()).decode()
        assert mv.BLACKLIST_NAME_HINTS.search(mv._extract_node_name(vm_ps))
        assert mv.DEFAULT_SHARD_COUNT == 14
        with _tempfile.TemporaryDirectory() as td14s:
            sp14 = os.path.join(td14s, "residential_state.json")
            dup_nodes = [
                {"server": "1.2.3.4", "port": 443, "proto": "vless", "outbound": {"type": "vless", "uuid": "u1"}, "exit_ip": "1.2.3.4", "country": "US"},
                {"server": "1.2.3.4", "port": 443, "proto": "vless", "outbound": {"type": "vless", "uuid": "u1"}, "exit_ip": "1.2.3.4", "country": "US"},
            ]
            mv.update_residential_state(sp14, dup_nodes)
            st14 = mv.load_residential_state(sp14)
            assert next(iter(st14.values()))["alive_count"] == 1
            with open(sp14, "w", encoding="utf-8") as f:
                json.dump({"good|1|vless|fp": {"last_seen": int(_time.time()), "fail_streak": 0},
                           "bad|1|vless|fp": {"last_seen": "oops", "fail_streak": 0}}, f)
            st14b = mv.load_residential_state(sp14)
            assert "good|1|vless|fp" in st14b and "bad|1|vless|fp" not in st14b

        # FREE-12-11/12/13
        assert "阿尔巴尼亚" in mv.COUNTRY_NAMES.get("AL", "")
        assert mv.SHARD_POST_RESERVE_SEC > 0 and mv.MERGE_POST_RESERVE_SEC > 0
        with open(os.path.join(repo_root14, "scripts", "main_v2.py"), encoding="utf-8") as mvf14:
            mv_txt14 = mvf14.read()
        assert "TOTAL_TIME_BUDGET_SEC < merge_budget_sec" in mv_txt14

        # FREE-9-08/09/17/18/19/20/21: vpngate_source
        assert all(u.startswith("https://") for u in vgs.VPNGATE_API_URLS)
        assert vgs.safe_token("abc\n") is False and vgs.safe_token("abc-1.2:3") is True
        csv_text = "\ufeff\n*comment\n#HostName,IP,Score,Ping,Speed,CountryShort,OpenVPN_ConfigData_Base64\nh,1.2.3.4,10,0,100,JP,YWJj\n"
        rows_csv = vgs._parse_csv_rows(csv_text)
        assert len(rows_csv) == 1 and rows_csv[0]["ping"] == 0 and rows_csv[0]["country_short"] == "JP"
        rows_mirror = vgs._parse_mirror_json([{"IP": 123, "config_b64": "abc"},
                                              {"IP": "1.2.3.4", "config_b64": "YWJj", "Ping": 0, "HostName": 5}])
        assert len(rows_mirror) == 1 and rows_mirror[0]["ping"] == 0 and rows_mirror[0]["host"] == ""
        with _tempfile.TemporaryDirectory() as td14v:
            st_path = os.path.join(td14v, "vpngate_state.json")
            with open(st_path, "w", encoding="utf-8") as f:
                json.dump({"1.2.3.4:1194:udp": "bad", "5.6.7.8:1194:udp": {"alive_count": "x"}}, f)
            st_v = vgs.load_vpngate_state(st_path)
            assert st_v["5.6.7.8:1194:udp"]["alive_count"] == 0 and "1.2.3.4:1194:udp" not in st_v
            old_cwd = os.getcwd()
            try:
                os.chdir(td14v)
                vgs.update_vpngate_state("state_test.json", ["a"])
                assert os.path.isfile(os.path.join(td14v, "state_test.json"))
            finally:
                os.chdir(old_cwd)
        indented_ovpn = ("  proto udp\n  remote [2606:4700:4700::1111] 1194\n  cipher AES-128-CBC\n  auth SHA1\n"
                         "<ca>\n-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n</ca>\n")
        parsed_ind = vgs.parse_ovpn_safe(mv.base64.b64encode(indented_ovpn.encode()).decode())
        assert parsed_ind and parsed_ind["server"] == "2606:4700:4700::1111" and parsed_ind["proto"] == "udp"
        ovpn_a = dict(parsed_ind)
        ovpn_b = dict(parsed_ind)
        ovpn_b["cert"] = "different"
        assert vgs.make_vpngate_uri(ovpn_a) != vgs.make_vpngate_uri(ovpn_b)
        with _patch.object(vgs, "fetch_vpngate_rows", return_value=([{
                "host": "h", "ip": "1.2.3.4", "score": 1, "ping": 0, "speed": 1, "country_short": "JP",
                "config_b64": mv.base64.b64encode(indented_ovpn.encode()).decode()}], "https://x")), \
             _patch.object(vgs, "load_vpngate_state", return_value={"2606:4700:4700::1111:1194:udp": {"alive_count": 3, "last_seen": 1}}):
            uris_v, _ = vgs.fetch_vpngate_uris(state_path="unused")
        assert len(uris_v) == 1

        # FREE-9-34: config/crawl 基础覆盖
        _sub14 = os.path.join(repo_root14, "airport", "subscribe")
        _fu14 = _types14.ModuleType("utils")
        _fu14.trim = lambda s: str(s).strip() if s is not None else ""
        _fu14.isurl = lambda s: str(s).startswith(("http://", "https://"))
        _fu14.is_suspicious_url = lambda s: False
        _fl14 = _types14.ModuleType("logger")
        _fl14.logger = _types14.SimpleNamespace(error=lambda *a, **kw: None, warning=lambda *a, **kw: None,
                                                info=lambda *a, **kw: None, debug=lambda *a, **kw: None)
        _fp14 = _types14.ModuleType("push")
        class _PushTo14:
            pass
        _fp14.PushTo = _PushTo14
        _fa14 = _types14.ModuleType("airport")
        with _patch.dict(sys.modules, {"utils": _fu14, "logger": _fl14, "push": _fp14, "airport": _fa14}):
            if _sub14 not in sys.path:
                sys.path.insert(0, _sub14)
            for _m14 in ("config.models", "config.parse", "config"):
                sys.modules.pop(_m14, None)
            from config.models import ProcessConfig
            cfg14 = ProcessConfig.parse({})
            assert ProcessConfig.parse(cfg14.to_dict()).to_dict() == cfg14.to_dict()
            cfg14b = ProcessConfig.parse({"storage": {"engine": "sqlite"}, "crawl": {"pages": [{"url": "https://example.com/page"}]}})
            d14b = cfg14b.to_dict()
            assert d14b["storage"]["engine"] == "sqlite"
            assert d14b["crawl"]["pages"][0]["url"] == "https://example.com/page"
            _cm14 = _types14.ModuleType("crawl.models")
            class _ChannelResult14:
                def __init__(self):
                    self.items = []
                    self.nodes = None
                    self.uris = []
            class _SubItem14:
                def __init__(self, **kw):
                    self.__dict__.update(kw)
            _cm14.ChannelResult = _ChannelResult14
            _cm14.SubItem = _SubItem14
            _fc14 = _types14.ModuleType("crawl")
            _fc14.__path__ = []
            with _patch.dict(sys.modules, {"crawl": _fc14, "crawl.models": _cm14}):
                _spec14 = _ilu14.spec_from_file_location("crawl_extract_test", os.path.join(_sub14, "crawl", "extract.py"))
                _ex14 = _ilu14.module_from_spec(_spec14)
                _spec14.loader.exec_module(_ex14)
                res14 = _ex14.extract_subscribes("https://a.example.com/api/v1/client/subscribe?token=abcdef0123456789")
                assert len(res14.items) == 1 and "token=abcdef0123456789" in res14.items[0].url

        print("  ✅ 阶段14 全部断言通过 (FREE-3/4/5/9/12 修复回归)")
    except Exception as e:
        FAIL.append(f"[PHASE14] {type(e).__name__}: {e}")

    print()
    print("=" * 70)
    print("阶段15: 第四轮复审修复回归 (FREE-24/25/26/30 + 部分修复补完)")
    print("=" * 70)
    try:
        from unittest.mock import patch as _patch15
        import tempfile as _tempfile15
        import time as _time15
        import gzip as _gz15
        import base64 as _b64_15
        import hashlib as _hl15
        import io as _io15
        import tarfile as _tar15
        import zipfile as _zip15
        import threading as _th15
        import http.server as _hs15
        import types as _types15
        import importlib.util as _ilu15
        import yaml as _yaml15
        import contextlib as _ctx15

        _repo15 = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        _vm15 = lambda d: mv.parse_vmess("vmess://" + _b64_15.b64encode(json.dumps(d).encode()).decode())

        # FREE-24-N01: 慢滴流响应受 deadline 约束且活动响应被清理
        class _SlowHandler15(_hs15.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                try:
                    for _ in range(50):
                        self.wfile.write(b"a" * 1000)
                        self.wfile.flush()
                        _time15.sleep(0.1)
                except Exception:
                    pass
            def log_message(self, *a):
                pass
        _srv15 = _hs15.ThreadingHTTPServer(("127.0.0.1", 0), _SlowHandler15)
        _sport15 = _srv15.server_address[1]
        _th15.Thread(target=_srv15.serve_forever, daemon=True).start()
        try:
            with _patch15.object(mv, "_is_safe_public_url", return_value=True), \
                 _patch15.object(mv, "_assert_public_peer", return_value=None):
                _t0_15 = _time15.time()
                try:
                    mv.http_get(f"http://127.0.0.1:{_sport15}/slow", timeout=30, deadline=_time15.time() + 0.5)
                    raise AssertionError("slow trickle should hit deadline")
                except TimeoutError:
                    pass
                assert _time15.time() - _t0_15 < 2.0
                assert len(mv._ACTIVE_HTTP_RESPONSES) == 0
        finally:
            _srv15.shutdown()
            _srv15.server_close()

        # FREE-24-N02: 多 member gzip 串联
        assert mv._gunzip_limited(_gz15.compress(b"AAA") + _gz15.compress(b"BBB")) == b"AAABBB"

        # FREE-24-N03/N04: 非有限数值与 vmess 空字段
        assert mv._safe_int_field("inf") == 0 and mv._safe_int_field("1e309") == 0
        assert _vm15({"add": "a.com", "port": "inf", "id": "u"}) is None
        assert _vm15({"add": None, "port": 443, "id": "u"}) is None
        assert _vm15({"add": "a.com", "port": 443, "id": None}) is None
        _vm_sni15 = _vm15({"add": "a.com", "port": 443, "id": "u", "tls": "tls", "sni": " ", "verify_cert": None})
        assert _vm_sni15["tls"]["server_name"] == "a.com" and _vm_sni15["tls"]["insecure"] is False

        # FREE-24-N05 + FREE-3-04: 端口白名单 / FRONT_PROXY 默认端口 / 对端 IP 校验
        assert mv._is_safe_public_url("http://8.8.8.8:0/") is False
        assert mv._is_safe_public_url("http://8.8.8.8:12345/") is False
        with _patch15.dict(os.environ, {"FRONT_PROXY": "socks5://127.0.0.1"}):
            _fo15, _ = mv._resolve_front_proxy()
        assert _fo15["port"] == 1080
        with _patch15.dict(os.environ, {"FRONT_PROXY": "socks5://127.0.0.1:0"}):
            assert mv._resolve_front_proxy() == (None, "")
        class _Sock15:
            def getpeername(self):
                return ("127.0.0.1", 80)
        class _Raw15:
            _connection = _types15.SimpleNamespace(sock=_Sock15())
        class _Resp15:
            raw = _Raw15()
            def close(self):
                pass
        try:
            mv._assert_public_peer(_Resp15(), "https://x")
            raise AssertionError("private peer should be blocked")
        except ValueError:
            pass

        # FREE-24-N06: Concord 下载失败清理后重试 (按平台构造归档: Windows zip / Linux tar.gz)
        _zbuf15 = _io15.BytesIO()
        if os.name == "nt":
            with _zip15.ZipFile(_zbuf15, "w") as _z15:
                _z15.writestr("concord.exe", b"x" * 2048)
            _exe15_name = "concord.exe"
        else:
            with _tar15.open(fileobj=_zbuf15, mode="w:gz") as _t15:
                _ti15 = _tar15.TarInfo("concord")
                _ti15.size = 2048
                _t15.addfile(_ti15, _io15.BytesIO(b"x" * 2048))
            _exe15_name = "concord"
        _zdata15 = _zbuf15.getvalue()
        _zsha15 = _hl15.sha256(_zdata15).hexdigest()
        with _tempfile15.TemporaryDirectory() as _td15:
            _calls15 = []
            def _fake_dl15(url, dest, **kw):
                _calls15.append(kw.get("expected_sha256"))
                if len(_calls15) == 1:
                    raise RuntimeError("stale archive")
                with open(dest, "wb") as _f15:
                    _f15.write(_zdata15)
            _exe15 = os.path.join(_td15, _exe15_name)
            with _patch15.object(mv, "RUNTIME_DIR", _td15), \
                 _patch15.object(mv, "CONCORD_SHA256", {"windows": _zsha15, "linux": _zsha15}), \
                 _patch15.object(mv, "download_file", side_effect=_fake_dl15):
                mv._install_concord_exe(_exe15)
            assert os.path.isfile(_exe15) and len(_calls15) == 2 and _calls15[0] == _zsha15

        # FREE-24-N07: residential-asns 缺文件不缓存 / 坏 JSON strict 抛错
        with _tempfile15.TemporaryDirectory() as _td15:
            with _patch15.object(mv, "RUNTIME_DIR", _td15), _patch15.object(mv, "_EXTRA_RES_ASNS_CACHE", None):
                assert mv._load_extra_residential_asns(None, force_reload=True) == frozenset()
                assert mv._EXTRA_RES_ASNS_CACHE is None
                _p15 = os.path.join(_td15, "residential-asns.json")
                with open(_p15, "w", encoding="utf-8") as _f15:
                    json.dump({"countries": [{"asns": [{"asn": 64512}]}]}, _f15)
                assert 64512 in mv._load_extra_residential_asns(None, force_reload=False)
                with open(_p15, "w", encoding="utf-8") as _f15:
                    _f15.write("{bad")
                try:
                    mv._load_extra_residential_asns(None, force_reload=True, strict=True)
                    raise AssertionError("bad json should raise in strict mode")
                except ValueError:
                    pass

        # FREE-24-N08: 动态目录发现遵守 deadline
        with _patch15.object(mv, "SOURCE_DIRECTORY_URLS", ["https://dir.example.com/status"]), \
             _patch15.object(mv, "http_get", side_effect=AssertionError("must not fetch after deadline")):
            assert mv._discover_directory_source_urls(set(), deadline=_time15.time() - 1) == []

        # FREE-24-N09: DNS 缓存上限与解析信号量
        with _patch15.object(mv, "_DNS_CACHE", {}), _patch15.object(mv, "_DNS_NEG_CACHE", {}), _patch15.object(mv, "_DNS_CACHE_MAX", 2):
            for _i15 in range(3):
                mv._dns_cache_put(f"h{_i15}.example", [f"1.2.3.{_i15}"])
                mv._dns_neg_put(f"h{_i15}.example", _time15.monotonic() + 60)
            assert len(mv._DNS_CACHE) <= 2 and len(mv._DNS_NEG_CACHE) <= 2
        class _Sem15:
            def acquire(self, timeout=None):
                return False
            def release(self):
                pass
        with _patch15.object(mv, "_DNS_RESOLVE_SEM", _Sem15()):
            assert mv._getaddrinfo_timeout("example.com") == []

        # FREE-24-N10/N11/N12/N13 + FREE-3-09: 传输层/插件/指纹/大小写/legacy SS
        _y_grpc15 = "proxies:\n  - name: g\n    type: vless\n    server: a.com\n    port: 443\n    uuid: u\n    tls: true\n    network: grpc\n"
        assert "type=grpc" in next(iter(mv._clash_yaml_to_uris(_y_grpc15)))
        _y_http15 = ("proxies:\n  - name: h\n    type: vless\n    server: a.com\n    port: 443\n    uuid: u\n    tls: true\n"
                     "    network: http\n    http-opts:\n      path: [/h]\n      headers:\n        Host: hdr.example.com\n")
        _u_http15 = next(iter(mv._clash_yaml_to_uris(_y_http15)))
        assert "type=h2" in _u_http15 and "host=hdr.example.com" in _u_http15
        _y_alpn15 = ("proxies:\n  - name: v\n    type: vless\n    server: a.com\n    port: 443\n    uuid: u\n    tls: true\n"
                     "    alpn: [h2, http/1.1]\n    client-fingerprint: chrome\n")
        _ob_alpn15 = mv.parse_node_uri(next(iter(mv._clash_yaml_to_uris(_y_alpn15))))[0]
        assert _ob_alpn15["tls"]["alpn"] == ["h2", "http/1.1"] and _ob_alpn15["tls"]["utls"]["fingerprint"] == "chrome"
        _y_vm15 = ("proxies:\n  - name: vm\n    type: vmess\n    server: a.com\n    port: 443\n    uuid: u\n    tls: true\n"
                   "    alpn: [h2]\n    client-fingerprint: firefox\n")
        _ob_vm15 = mv.parse_vmess(next(iter(mv._clash_yaml_to_uris(_y_vm15))))
        assert _ob_vm15["tls"]["alpn"] == ["h2"] and _ob_vm15["tls"]["utls"]["fingerprint"] == "firefox"
        _y_ss15 = ("proxies:\n  - name: s\n    type: ss\n    server: a.com\n    port: 443\n    cipher: aes-256-gcm\n    password: pw\n"
                   "    plugin: obfs\n    plugin-opts:\n      mode: http\n      host: h.com\n")
        _ob_ss15 = mv.parse_node_uri(next(iter(mv._clash_yaml_to_uris(_y_ss15))))[0]
        assert _ob_ss15["plugin"] == "obfs" and "mode=http" in _ob_ss15["plugin_opts"]
        assert mv.outbound_to_clash(_ob_ss15, "s")["plugin-opts"]["mode"] == "http"
        assert "plugin=" in mv.outbound_to_v2ray_link(_ob_ss15, "s")
        _ob_any15 = mv.parse_node_uri("anytls://pw@a.com:443?fp=chrome#an")[0]
        assert _ob_any15["tls"]["utls"]["fingerprint"] == "chrome"
        assert mv.outbound_to_clash(_ob_any15, "an")["client-fingerprint"] == "chrome"
        assert "fp=chrome" in mv.outbound_to_v2ray_link(_ob_any15, "an")
        assert mv.parse_hysteria2("hysteria2://p@a.com:443?obfs=SALAMANDER&obfs-password=x#n")["obfs"]["type"] == "salamander"
        assert mv.parse_node_uri("ssh://u:p/w@a.com:2222")[0]["password"] == "p/w"
        _legacy_ss15 = "ss://" + _b64_15.b64encode(b"aes-256-gcm:pass%20word@legacy.example.com:8388").decode()
        assert mv.parse_ss(_legacy_ss15)["password"] == "pass%20word"

        # FREE-24-N14: collector 解压按字节限长
        with _tempfile15.TemporaryDirectory() as _td15:
            _col15 = os.path.join(_td15, "collector")
            os.makedirs(_col15)
            with _gz15.open(os.path.join(_col15, "hot.txt.gz"), "wb") as _gf15:
                _gf15.write(b"a" * 10 + "中".encode("utf-8"))
            with _patch15.dict(os.environ, {"FREESUB_COLLECTOR_DIR": _col15, "FREESUB_ENABLE_VPNGATE": "0", "FREESUB_AIRPORT_POOL_RELEASE": "0"}), \
                 _patch15.object(mv, "MAX_COLLECTOR_POOL_BYTES", 12), \
                 _patch15.object(mv, "BASEDIR", _td15), \
                 _patch15.object(mv, "SOURCE_URLS", []), \
                 _patch15.object(mv, "SOURCE_DIRECTORY_URLS", []), \
                 _patch15.object(mv, "HTTPS_PROXY_LIST_URLS", []), \
                 _patch15.object(mv, "_get_airport_source_urls", return_value=[]), \
                 _patch15.object(mv, "FREESUB_ENABLE_VPNGATE", False), \
                 _patch15.object(mv, "OUTPUT_DIR", _td15), \
                 _patch15.object(mv, "http_get", side_effect=AssertionError("no remote")):
                assert mv.fetch_raw_nodes() == []

        # FREE-24-N15 + FREE-3-18: 端口表不整体清空 / 保留 socket 释放
        with _patch15.object(mv, "_ALLOCATED_PORTS", {i: None for i in range(4097)}), \
             _patch15.object(mv, "_RESERVED_PORT_SOCKS", {}):
            _p15 = mv._alloc_socks_port()
            assert _p15 in mv._ALLOCATED_PORTS and len(mv._ALLOCATED_PORTS) <= 4097
            assert 1 in mv._ALLOCATED_PORTS
            assert _p15 in mv._RESERVED_PORT_SOCKS
            mv._release_reserved_ports([_p15])
            assert _p15 not in mv._RESERVED_PORT_SOCKS

        # FREE-24-N16: VPN Gate 请求遵守 deadline
        class _VgSess15:
            def __init__(self):
                self.calls = []
            def get(self, url, **kw):
                self.calls.append(kw.get("timeout"))
                raise TimeoutError("stop")
        _vs15 = _VgSess15()
        _rows15, _ = vgs.fetch_vpngate_rows(session=_vs15, timeout=20, deadline=_time15.time() + 0.2)
        assert _rows15 == [] and _vs15.calls and all(0 < t <= 0.6 for t in _vs15.calls)
        _vs15b = _VgSess15()
        _rows15b, _ = vgs.fetch_vpngate_rows(session=_vs15b, timeout=20, deadline=_time15.time() - 1)
        assert _rows15b == [] and _vs15b.calls == []

        # FREE-30-N03: VPN Gate 镜像空字符串回退与 0 值保留
        _rows30 = vgs._parse_mirror_json([{"OpenVPN_ConfigData_Base64": "", "config_b64": "YWJj", "IP": "1.2.3.4"}])
        assert len(_rows30) == 1 and _rows30[0]["config_b64"] == "YWJj"
        assert vgs._pick({"a": "", "b": 0}, "a", "b") == 0

        # FREE-25-N01: 三处探测在进程提前退出时触发二分且不请求
        class _DeadProc15:
            returncode = 1
            def poll(self):
                return 1
        class _LiveProc15:
            returncode = None
            def __init__(self, polls=None):
                self._polls = list(polls or [])
            def poll(self):
                return self._polls.pop(0) if self._polls else None
        _n1_15 = {"outbound": {"type": "vless"}, "exit_ip": "1.1.1.1", "latency_ms": 50}
        _n2_15 = {"outbound": {"type": "vless"}, "exit_ip": "1.1.1.2", "latency_ms": 60}
        _starts15 = []
        with _tempfile15.TemporaryDirectory() as _td15, \
             _patch15.object(mv, "_mihomo_exe", return_value=__file__), \
             _patch15.object(mv, "_alloc_socks_port", side_effect=[51234, 51235, 51236, 51237]), \
             _patch15.object(mv, "build_batch_test_config", side_effect=lambda pairs, **kw: {"listeners": [{"port": p, "proxy": f"node-{i}"} for i, (_, p) in enumerate(pairs)]}), \
             _patch15.object(mv, "_start_mihomo", side_effect=lambda *a: (_starts15.append(1), _DeadProc15())[1]), \
             _patch15.object(mv, "_wait_ready_ports", side_effect=lambda proc, ports, **kw: list(ports)), \
             _patch15.object(mv, "_stop_mihomo", return_value=None), \
             _patch15.object(mv, "get_probe_session", side_effect=AssertionError("must not request after dead proc")), \
             _patch15.object(mv.tempfile, "mkdtemp", return_value=_td15):
            mv.probe_top_nodes_speed([_n1_15, _n2_15], [])
        assert len(_starts15) == 3 and _n1_15.get("speed_probe_failed") and _n2_15.get("speed_probe_failed")

        _i1_15 = {"outbound": {"type": "vless"}, "exit_ip": "1.1.1.1", "net_type": "unknown", "confidence": 30, "fraud_score": -1}
        _i2_15 = {"outbound": {"type": "vless"}, "exit_ip": "1.1.1.2", "net_type": "unknown", "confidence": 30, "fraud_score": -1}
        _starts15 = []
        with _tempfile15.TemporaryDirectory() as _td15, \
             _patch15.object(mv, "_mihomo_exe", return_value=__file__), \
             _patch15.object(mv, "_alloc_socks_port", side_effect=[51234, 51235, 51236, 51237]), \
             _patch15.object(mv, "build_batch_test_config", side_effect=lambda pairs, **kw: {"listeners": [{"port": p, "proxy": f"node-{i}"} for i, (_, p) in enumerate(pairs)]}), \
             _patch15.object(mv, "_start_mihomo", side_effect=lambda *a: (_starts15.append(1), _DeadProc15())[1]), \
             _patch15.object(mv, "_wait_ready_ports", side_effect=lambda proc, ports, **kw: list(ports)), \
             _patch15.object(mv, "_stop_mihomo", return_value=None), \
             _patch15.object(mv, "get_probe_session", side_effect=AssertionError("must not request after dead proc")), \
             _patch15.object(mv.tempfile, "mkdtemp", return_value=_td15):
            mv.probe_nodes_ippure([_i1_15, _i2_15], label="n01")
        assert len(_starts15) == 3 and not _i1_15.get("ippure_attempted") and not _i2_15.get("ippure_attempted")

        _a1_15 = {"outbound": {"type": "vless"}}
        _a2_15 = {"outbound": {"type": "vless"}}
        _starts15 = []
        with _tempfile15.TemporaryDirectory() as _td15, \
             _patch15.object(mv, "_mihomo_exe", return_value=__file__), \
             _patch15.object(mv, "_alloc_socks_port", side_effect=[51234, 51235, 51236, 51237]), \
             _patch15.object(mv, "build_batch_test_config", side_effect=lambda pairs, **kw: {"listeners": [{"port": p, "proxy": f"node-{i}"} for i, (_, p) in enumerate(pairs)]}), \
             _patch15.object(mv, "_start_mihomo", side_effect=lambda *a: (_starts15.append(1), _DeadProc15())[1]), \
             _patch15.object(mv, "_wait_ready_ports", side_effect=lambda proc, ports, **kw: list(ports)), \
             _patch15.object(mv, "_stop_mihomo", return_value=None), \
             _patch15.object(mv, "get_probe_session", side_effect=AssertionError("must not request after dead proc")), \
             _patch15.object(mv.tempfile, "mkdtemp", return_value=_td15):
            mv.probe_residential_ai_unlock([_a1_15, _a2_15])
        assert len(_starts15) == 3 and "ai_tags" not in _a1_15 and "ai_tags" not in _a2_15

        # FREE-25-N02: 批量探测无结果且进程退出时触发单节点回退
        _proc15 = _LiveProc15([None, 1])
        _single_calls15 = []
        _items15 = [
            ("vless://u@1.2.3.4:443?security=tls#a", {"type": "vless", "uuid": "u", "server": "1.2.3.4", "server_port": 443, "tls": {"enabled": True}}, "1.2.3.4", 443, "vless"),
            ("vless://u@1.2.3.5:443?security=tls#b", {"type": "vless", "uuid": "u", "server": "1.2.3.5", "server_port": 443, "tls": {"enabled": True}}, "1.2.3.5", 443, "vless"),
        ]
        with _tempfile15.TemporaryDirectory() as _td15, \
             _patch15.object(mv, "_mihomo_exe", return_value=__file__), \
             _patch15.object(mv, "_alloc_socks_port", side_effect=[51234, 51235]), \
             _patch15.object(mv, "build_batch_test_config", return_value={"listeners": [{"port": 51234, "proxy": "node-0"}, {"port": 51235, "proxy": "node-1"}]}), \
             _patch15.object(mv, "_start_mihomo", return_value=_proc15), \
             _patch15.object(mv, "_wait_ready_ports", return_value=[51234, 51235]), \
             _patch15.object(mv, "_stop_mihomo", return_value=None), \
             _patch15.object(mv, "_probe_via_socks", return_value=None), \
             _patch15.object(mv, "test_single_node", side_effect=lambda *a, **k: _single_calls15.append(a) or None), \
             _patch15.object(mv.tempfile, "mkdtemp", return_value=_td15):
            _res15 = mv.test_batch_nodes(_items15)
        assert _res15 == [] and len(_single_calls15) == 2

        # FREE-25-N03: ws early data 往返
        _vm_ed15 = _vm15({"add": "a.com", "port": 443, "id": "u", "net": "ws", "path": "/ws?ed=2560", "host": "h.com"})
        assert _vm_ed15["transport"]["path"] == "/ws" and _vm_ed15["transport"]["max_early_data"] == 2560
        assert mv.outbound_to_clash(_vm_ed15, "v")["ws-opts"]["max-early-data"] == 2560
        _vm_link15 = mv.outbound_to_v2ray_link(_vm_ed15, "v")
        assert json.loads(mv.b64_decode(_vm_link15[8:]))["path"] == "/ws?ed=2560"

        # FREE-25-N04: rDNS 缓存 ttl=None 不抛 TypeError
        _cache15 = {"rdns:1.2.3.4": {"ts": _time15.time(), "val": "x", "ttl": None}}
        with _patch15.object(mv, "_IP_CACHE_MEM", _cache15), \
             _patch15.object(mv, "_load_ip_cache", side_effect=lambda: _cache15), \
             _patch15.object(mv, "get_direct_session", side_effect=RuntimeError("no net")):
            assert mv.get_rdns("1.2.3.4") == "x"

        # FREE-25-N05: 二分回退不重跑已处理节点 (IPPure / 测速 / AI)
        _j1_15 = {"outbound": {"type": "vless"}, "exit_ip": "1.1.1.1", "net_type": "unknown", "confidence": 30, "fraud_score": -1}
        _j2_15 = {"outbound": {"type": "vless"}, "exit_ip": "1.1.1.2", "net_type": "unknown", "confidence": 30, "fraud_score": -1}
        _sess_calls15 = {"n": 0}
        _sess_lock15 = _th15.Lock()
        class _OkSess15:
            def get(self, url, **kw):
                class _R15:
                    status_code = 200
                    def json(self):
                        return {"ip": "1.1.1.1", "countryCode": "JP", "isResidential": True, "isBroadcast": False, "fraudScore": 5}
                return _R15()
        def _get_sess15():
            with _sess_lock15:
                _sess_calls15["n"] += 1
                _n15 = _sess_calls15["n"]
            if _n15 == 1:
                return _OkSess15()
            raise RuntimeError("session fail")
        _ports15 = iter([51234, 51235, 51236])
        with _tempfile15.TemporaryDirectory() as _td15, \
             _patch15.object(mv, "_mihomo_exe", return_value=__file__), \
             _patch15.object(mv, "IPPURE_WORKERS", 1), \
             _patch15.object(mv, "_alloc_socks_port", side_effect=lambda: next(_ports15)), \
             _patch15.object(mv, "build_batch_test_config", side_effect=lambda pairs, **kw: {"listeners": [{"port": p, "proxy": f"node-{i}"} for i, (_, p) in enumerate(pairs)]}), \
             _patch15.object(mv, "_start_mihomo", return_value=_LiveProc15()), \
             _patch15.object(mv, "_wait_ready_ports", side_effect=lambda proc, ports, **kw: list(ports)), \
             _patch15.object(mv, "_stop_mihomo", return_value=None), \
             _patch15.object(mv, "get_probe_session", side_effect=_get_sess15), \
             _patch15.object(mv.tempfile, "mkdtemp", return_value=_td15):
            mv.probe_nodes_ippure([_j1_15, _j2_15], label="n05")
        assert _sess_calls15["n"] == 3 and _j1_15.get("ippure_checked") is True and not _j2_15.get("ippure_attempted")

        class _SpeedResp15:
            status_code = 200
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False
            def iter_content(self, chunk_size=65536):
                yield b"x" * 100
        class _SpeedSess15:
            def get(self, url, **kw):
                return _SpeedResp15()
        _sess_calls15 = {"n": 0}
        def _get_speed_sess15():
            with _sess_lock15:
                _sess_calls15["n"] += 1
                _n15 = _sess_calls15["n"]
            if _n15 == 1:
                return _SpeedSess15()
            raise RuntimeError("session fail")
        _s1_15 = {"outbound": {"type": "vless"}, "exit_ip": "1.1.1.1"}
        _s2_15 = {"outbound": {"type": "vless"}, "exit_ip": "1.1.1.2"}
        _ports15 = iter([51234, 51235, 51236])
        with _tempfile15.TemporaryDirectory() as _td15, \
             _patch15.object(mv, "_mihomo_exe", return_value=__file__), \
             _patch15.object(mv, "SPEED_PROBE_WORKERS", 1), \
             _patch15.object(mv, "_alloc_socks_port", side_effect=lambda: next(_ports15)), \
             _patch15.object(mv, "build_batch_test_config", side_effect=lambda pairs, **kw: {"listeners": [{"port": p, "proxy": f"node-{i}"} for i, (_, p) in enumerate(pairs)]}), \
             _patch15.object(mv, "_start_mihomo", return_value=_LiveProc15()), \
             _patch15.object(mv, "_wait_ready_ports", side_effect=lambda proc, ports, **kw: list(ports)), \
             _patch15.object(mv, "_stop_mihomo", return_value=None), \
             _patch15.object(mv, "get_probe_session", side_effect=_get_speed_sess15), \
             _patch15.object(mv.tempfile, "mkdtemp", return_value=_td15):
            mv.probe_top_nodes_speed([], [_s1_15, _s2_15])
        assert _sess_calls15["n"] == 3 and _s1_15.get("speed_probed") is True and _s2_15.get("speed_probe_failed") is True

        class _AiResp15:
            status_code = 200
            text = ""
            url = "https://example.com/"
            headers = {}
            history = []
        class _AiSess15:
            def get(self, url, **kw):
                return _AiResp15()
        class _SeqExec15:
            def __init__(self, *a, **k):
                pass
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False
            def map(self, fn, iterable):
                return [fn(x) for x in iterable]
        _sess_calls15 = {"n": 0}
        def _get_ai_sess15():
            with _sess_lock15:
                _sess_calls15["n"] += 1
                _n15 = _sess_calls15["n"]
            if _n15 == 1:
                return _AiSess15()
            raise RuntimeError("session fail")
        _ai1_15 = {"outbound": {"type": "vless"}}
        _ai2_15 = {"outbound": {"type": "vless"}}
        _ports15 = iter([51234, 51235, 51236])
        with _tempfile15.TemporaryDirectory() as _td15, \
             _patch15.object(mv, "_mihomo_exe", return_value=__file__), \
             _patch15.object(mv, "ThreadPoolExecutor", _SeqExec15), \
             _patch15.object(mv, "_alloc_socks_port", side_effect=lambda: next(_ports15)), \
             _patch15.object(mv, "build_batch_test_config", side_effect=lambda pairs, **kw: {"listeners": [{"port": p, "proxy": f"node-{i}"} for i, (_, p) in enumerate(pairs)]}), \
             _patch15.object(mv, "_start_mihomo", return_value=_LiveProc15()), \
             _patch15.object(mv, "_wait_ready_ports", side_effect=lambda proc, ports, **kw: list(ports)), \
             _patch15.object(mv, "_stop_mihomo", return_value=None), \
             _patch15.object(mv, "get_probe_session", side_effect=_get_ai_sess15), \
             _patch15.object(mv.tempfile, "mkdtemp", return_value=_td15):
            mv.probe_residential_ai_unlock([_ai1_15, _ai2_15])
        assert _sess_calls15["n"] == 3 and _ai1_15.get("ai_tags") and "ai_tags" not in _ai2_15

        # FREE-26-N01/N02/N03/N13: 产物一致性门禁口径
        def _write_clash15(path, proxies, groups=None):
            cfg = {
                "proxies": proxies,
                "proxy-groups": groups or [{"name": "PROXY", "type": "select", "proxies": [p["name"] for p in proxies]}],
                "rules": ["MATCH,PROXY"],
            }
            with open(path, "w", encoding="utf-8") as _f15:
                _yaml15.safe_dump(cfg, _f15, allow_unicode=True, sort_keys=False)
        _vless_proxy15 = {"name": "n", "type": "vless", "server": "a.com", "port": 443, "uuid": "u"}
        _ss_proxy15 = {"name": "s", "type": "ss", "server": "a.com", "port": 443, "cipher": "aes-256-gcm", "password": "pw"}
        _ovpn_proxy15 = lambda i: {"name": f"o{i}", "type": "openvpn", "server": "a.com", "port": 1194}
        _ssh_proxy15 = lambda i: {"name": f"sh{i}", "type": "ssh", "server": "a.com", "port": 22}
        _v2_one15 = _b64_15.b64encode(b"vless://u@a.com:443?security=tls#n").decode()
        with _tempfile15.TemporaryDirectory() as _td15:
            _out15 = os.path.join(_td15, "out")
            os.makedirs(_out15)
            with open(os.path.join(_out15, "v2ray.txt"), "w", encoding="utf-8") as _f15:
                _f15.write(_v2_one15)
            _write_clash15(os.path.join(_out15, "clash.yaml"), [_vless_proxy15])
            _write_clash15(os.path.join(_out15, "concord.yaml"), [_vless_proxy15])
            for _sub15 in ("by-country", "residential-by-country", "airport-by-country"):
                os.makedirs(os.path.join(_out15, _sub15), exist_ok=True)
            open(os.path.join(_out15, "residential.txt"), "w").close()
            open(os.path.join(_out15, "airport.txt"), "w").close()
            assert mv.verify_output_artifacts(_out15) == []

        with _tempfile15.TemporaryDirectory() as _td15:
            _out15 = os.path.join(_td15, "out")
            os.makedirs(_out15)
            with open(os.path.join(_out15, "v2ray.txt"), "w", encoding="utf-8") as _f15:
                _f15.write(_v2_one15)
            _write_clash15(os.path.join(_out15, "clash.yaml"), [_vless_proxy15])
            _write_clash15(os.path.join(_out15, "concord.yaml"), [_vless_proxy15])
            for _sub15 in ("by-country", "residential-by-country", "airport-by-country"):
                os.makedirs(os.path.join(_out15, _sub15), exist_ok=True)
            with open(os.path.join(_out15, "residential.txt"), "w", encoding="utf-8") as _f15:
                _f15.write(_b64_15.b64encode(b"ss://aes-256-gcm:pw@a.com:443#s").decode())
            _write_clash15(os.path.join(_out15, "residential-clash.yaml"), [_ss_proxy15] + [_ovpn_proxy15(i) for i in range(11)])
            open(os.path.join(_out15, "airport.txt"), "w").close()
            assert mv.verify_output_artifacts(_out15) == []

        with _tempfile15.TemporaryDirectory() as _td15:
            _out15 = os.path.join(_td15, "out")
            os.makedirs(os.path.join(_out15, "by-country"))
            os.makedirs(os.path.join(_out15, "residential-by-country"))
            os.makedirs(os.path.join(_out15, "airport-by-country"))
            with open(os.path.join(_out15, "v2ray.txt"), "w", encoding="utf-8") as _f15:
                _f15.write(_v2_one15)
            _write_clash15(os.path.join(_out15, "clash.yaml"), [_vless_proxy15])
            _write_clash15(os.path.join(_out15, "concord.yaml"), [_vless_proxy15])
            open(os.path.join(_out15, "residential.txt"), "w").close()
            open(os.path.join(_out15, "airport.txt"), "w").close()
            with open(os.path.join(_out15, "by-country", "US.txt"), "w", encoding="utf-8") as _f15:
                _f15.write(_b64_15.b64encode(b"ss://aes-256-gcm:pw@a.com:443#s1\nss://aes-256-gcm:pw@b.com:443#s2").decode())
            _write_clash15(os.path.join(_out15, "by-country", "clash-US.yaml"), [
                {"name": "s1", "type": "ss", "server": "a.com", "port": 443, "cipher": "aes-256-gcm", "password": "pw"},
                {"name": "s2", "type": "ss", "server": "b.com", "port": 443, "cipher": "aes-256-gcm", "password": "pw"},
                _ssh_proxy15(1), _ssh_proxy15(2), _ssh_proxy15(3),
            ])
            assert mv.verify_output_artifacts(_out15) == []

        with _tempfile15.TemporaryDirectory() as _td15:
            _out15 = os.path.join(_td15, "out")
            os.makedirs(_out15)
            with open(os.path.join(_out15, "v2ray.txt"), "w", encoding="utf-8") as _f15:
                _f15.write(_v2_one15)
            _write_clash15(os.path.join(_out15, "clash.yaml"), [_vless_proxy15])
            with open(os.path.join(_out15, "residential.txt"), "w", encoding="utf-8") as _f15:
                _f15.write(_b64_15.b64encode(b"ss://aes-256-gcm:pw@a.com:443#s").decode())
            _errs15 = mv.verify_output_artifacts(_out15)
            assert any("missing residential-clash.yaml" in e for e in _errs15)

        with _tempfile15.TemporaryDirectory() as _td15:
            _out15 = os.path.join(_td15, "out")
            os.makedirs(_out15)
            with open(os.path.join(_out15, "v2ray.txt"), "w", encoding="utf-8") as _f15:
                _f15.write(_v2_one15)
            _write_clash15(os.path.join(_out15, "clash.yaml"), [_vless_proxy15], groups=[{"name": "PROXY", "type": "select", "proxies": None}])
            _errs15 = mv.verify_output_artifacts(_out15)
            assert any("invalid proxies list" in e for e in _errs15)

        # FREE-26-N04/N05/N09/N10: merge 元数据校验 / 预算 / 缺片
        with _tempfile15.TemporaryDirectory() as _td15:
            _sd15 = os.path.join(_td15, "shards")
            _rd15 = os.path.join(_td15, "results")
            _od15 = os.path.join(_td15, "out")
            os.makedirs(_sd15); os.makedirs(_rd15); os.makedirs(_od15)
            with _gz15.open(os.path.join(_sd15, "meta.json.gz"), "wb") as _gf15:
                _gf15.write(json.dumps({"shard_count": "abc", "raw_count": 0, "parse_fail": 0, "deduped_count": 0}).encode())
            with _patch15.object(mv, "OUTPUT_DIR", _od15), \
                 _patch15.object(mv, "ensure_directories", return_value=None), \
                 _patch15.object(mv, "setup_environment", return_value=None):
                try:
                    mv.run_stage_merge(_sd15, _rd15)
                    raise AssertionError("corrupt meta should raise")
                except RuntimeError:
                    pass
            with open(os.path.join(_od15, "last_run_status.json"), encoding="utf-8") as _f15:
                _st15 = json.load(_f15)
            assert _st15["status"] == "aborted_corrupt_meta"

        with _tempfile15.TemporaryDirectory() as _td15:
            _sd15 = os.path.join(_td15, "shards")
            _rd15 = os.path.join(_td15, "results")
            _od15 = os.path.join(_td15, "out")
            os.makedirs(_sd15); os.makedirs(_rd15); os.makedirs(_od15)
            _meta15 = {"shard_count": 1, "raw_count": 1, "parse_fail": 0, "deduped_count": 1, "sources": [], "raw_source_counts": {}, "dedup_extra": {}}
            with _gz15.open(os.path.join(_sd15, "meta.json.gz"), "wb") as _gf15:
                _gf15.write(json.dumps(_meta15).encode())
            _alive15 = {"raw": "vless://u@1.2.3.4:443?security=tls#n", "alive": True, "is_stalled": False, "mitm_risk": False,
                        "server": "1.2.3.4", "port": 443, "proto": "vless",
                        "outbound": {"type": "vless", "server": "1.2.3.4", "server_port": 443, "uuid": "u"}, "exit_ip": "1.2.3.4"}
            with _gz15.open(os.path.join(_rd15, "result-0.json.gz"), "wb") as _gf15:
                _gf15.write(json.dumps([_alive15]).encode())
            _cap15 = {}
            def _fake_chain15(results, deadline_ts=None):
                _cap15["deadline"] = deadline_ts
                raise RuntimeError("chain boom")
            with _patch15.object(mv, "OUTPUT_DIR", _od15), \
                 _patch15.object(mv, "ensure_directories", return_value=None), \
                 _patch15.object(mv, "setup_environment", return_value=None), \
                 _patch15.object(mv, "MERGE_JOB_BUDGET_SEC", 10), \
                 _patch15.object(mv, "MERGE_POST_RESERVE_SEC", 240), \
                 _patch15.object(mv, "TOTAL_TIME_BUDGET_SEC", 0), \
                 _patch15.object(mv, "chain_retest", side_effect=_fake_chain15):
                try:
                    mv.run_stage_merge(_sd15, _rd15)
                    raise AssertionError("chain failure should raise")
                except RuntimeError:
                    pass
            with open(os.path.join(_od15, "last_run_status.json"), encoding="utf-8") as _f15:
                _st15 = json.load(_f15)
            assert _st15["status"] == "failed" and _cap15.get("deadline") is not None
            assert _cap15["deadline"] <= _time15.time() + 3

        with _tempfile15.TemporaryDirectory() as _td15:
            _sd15 = os.path.join(_td15, "shards")
            _rd15 = os.path.join(_td15, "results")
            _od15 = os.path.join(_td15, "out")
            os.makedirs(_sd15); os.makedirs(_rd15); os.makedirs(_od15)
            with _gz15.open(os.path.join(_sd15, "meta.json.gz"), "wb") as _gf15:
                _gf15.write(json.dumps({"shard_count": 14, "raw_count": 0, "parse_fail": 0, "deduped_count": 0, "sources": [], "raw_source_counts": {}, "dedup_extra": {}}).encode())
            for _i15 in range(9):
                with _gz15.open(os.path.join(_rd15, f"result-{_i15}.json.gz"), "wb") as _gf15:
                    _gf15.write(json.dumps([]).encode())
            with _patch15.object(mv, "OUTPUT_DIR", _od15), \
                 _patch15.object(mv, "ensure_directories", return_value=None), \
                 _patch15.object(mv, "setup_environment", return_value=None):
                try:
                    mv.run_stage_merge(_sd15, _rd15)
                    raise AssertionError("missing shards should raise")
                except RuntimeError:
                    pass
            with open(os.path.join(_od15, "last_run_status.json"), encoding="utf-8") as _f15:
                _st15 = json.load(_f15)
            assert _st15["status"] == "aborted_missing_shards"

        # FREE-26-N11: e2e 报告写入失败时状态必须为 failed
        with _tempfile15.TemporaryDirectory() as _td15:
            _out15 = os.path.join(_td15, "out")
            os.makedirs(_out15)
            _r15 = {"raw": "vless://u@1.2.3.4:443?security=tls#n", "alive": True, "is_stalled": False, "mitm_risk": False,
                    "udp_ok": False, "dns_ok": False, "exit_ip": "1.2.3.4", "outbound": {"type": "vless", "server": "1.2.3.4", "server_port": 443, "uuid": "u"},
                    "server": "1.2.3.4", "port": 443, "proto": "vless"}
            _node15 = {"raw": _r15["raw"], "net_type": "datacenter", "proto": "vless", "country": "US", "outbound": _r15["outbound"],
                       "server": "1.2.3.4", "port": 443, "latency_ms": 50, "speed_mbps": 30}
            with _ctx15.ExitStack() as _st15:
                for _cm15 in (
                    _patch15.object(mv, "OUTPUT_DIR", _out15),
                    _patch15.object(mv, "RESIDENTIAL_STATE_PATH", os.path.join(_td15, "res_state.json")),
                    _patch15.object(mv, "AIRPORT_RAW_URIS", set()),
                    _patch15.object(mv, "ensure_directories", return_value=None),
                    _patch15.object(mv, "setup_environment", return_value=None),
                    _patch15.object(mv, "fetch_raw_nodes", return_value=[_r15["raw"]]),
                    _patch15.object(mv, "load_residential_state", return_value={}),
                    _patch15.object(mv, "_queue_summary_tiers", side_effect=lambda c, *a, **k: (c, set())),
                    _patch15.object(mv, "prefilter_candidates", side_effect=lambda c, **k: c),
                    _patch15.object(mv, "run_liveness_test", return_value=[_r15]),
                    _patch15.object(mv, "chain_retest", return_value=[_r15]),
                    _patch15.object(mv, "load_previous_export_count", return_value=0),
                    _patch15.object(mv, "load_filter_policy", return_value={}),
                    _patch15.object(mv, "classify_and_export", return_value=([_node15], [], [_node15])),
                    _patch15.object(mv, "check_shrink_guard", return_value=(False, "")),
                    _patch15.object(mv, "export_all", return_value=(1, 0, 0)),
                    _patch15.object(mv, "save_filter_policy", return_value=None),
                    _patch15.object(mv, "update_residential_state", return_value=0),
                    _patch15.object(mv, "_compute_source_yield", return_value=[]),
                    _patch15.object(mv, "verify_output_artifacts", return_value=[]),
                    _patch15.object(mv, "update_readme", return_value=None),
                    _patch15.object(mv, "TOTAL_TIME_BUDGET_SEC", 0),
                    _patch15.object(mv, "_write_atomic_json", side_effect=RuntimeError("disk full")),
                ):
                    _st15.enter_context(_cm15)
                try:
                    mv._main_impl()
                    raise AssertionError("report write failure should raise")
                except RuntimeError:
                    pass
            with open(os.path.join(_out15, "last_run_status.json"), encoding="utf-8") as _f15:
                _st15 = json.load(_f15)
            assert _st15["status"] == "failed"

        # FREE-26-N12: prepare / probe 异常写 failed
        with _tempfile15.TemporaryDirectory() as _td15:
            _out15 = os.path.join(_td15, "out")
            os.makedirs(_out15)
            with _patch15.object(mv, "OUTPUT_DIR", _out15), \
                 _patch15.object(mv, "ensure_directories", return_value=None), \
                 _patch15.object(mv, "_prepare_candidates_pipeline", side_effect=RuntimeError("prepare boom")):
                try:
                    mv.run_stage_prepare(2, os.path.join(_td15, "shards"))
                    raise AssertionError("prepare failure should raise")
                except RuntimeError:
                    pass
            with open(os.path.join(_out15, "last_run_status.json"), encoding="utf-8") as _f15:
                _st15 = json.load(_f15)
            assert _st15["status"] == "failed"

        with _tempfile15.TemporaryDirectory() as _td15:
            _out15 = os.path.join(_td15, "out")
            _sd15 = os.path.join(_td15, "shards")
            os.makedirs(_out15)
            os.makedirs(_sd15)
            with _gz15.open(os.path.join(_sd15, "shard-0.json.gz"), "wb") as _gf15:
                _gf15.write(json.dumps([]).encode())
            with _patch15.object(mv, "OUTPUT_DIR", _out15), \
                 _patch15.object(mv, "ensure_directories", return_value=None), \
                 _patch15.object(mv, "setup_environment", side_effect=RuntimeError("probe boom")):
                try:
                    mv.run_stage_probe(0, _sd15, os.path.join(_td15, "result-0.json.gz"))
                    raise AssertionError("probe failure should raise")
                except RuntimeError:
                    pass
            with open(os.path.join(_out15, "last_run_status.json"), encoding="utf-8") as _f15:
                _st15 = json.load(_f15)
            assert _st15["status"] == "failed"

        # FREE-26-N06/N07: 家宽状态坏字段与导出缺 country
        with _tempfile15.TemporaryDirectory() as _td15:
            _sp15 = os.path.join(_td15, "residential_state.json")
            with open(_sp15, "w", encoding="utf-8") as _f15:
                json.dump({"a|1|vless|fp": {"last_seen": int(_time15.time()), "fail_streak": 0, "alive_count": "abc"}}, _f15)
            assert mv.load_residential_state(_sp15) == {}
            _n15 = {"outbound": {"type": "vless", "server": "1.2.3.4", "server_port": 443, "uuid": "u"},
                    "server": "1.2.3.4", "port": 443, "proto": "vless", "exit_ip": "1.2.3.4", "country": "US"}
            assert mv.update_residential_state(_sp15, [_n15]) == 1

        with _tempfile15.TemporaryDirectory() as _td15:
            _out15 = os.path.join(_td15, "out")
            os.makedirs(_out15)
            _node15 = {"outbound": {"type": "vless", "server": "1.2.3.4", "server_port": 443, "uuid": "u"},
                       "proto": "vless", "server": "1.2.3.4", "port": 443, "net_type": "datacenter",
                       "latency_ms": 50, "speed_mbps": 30}
            with _patch15.object(mv, "OUTPUT_DIR", _out15), \
                 _patch15.object(mv, "COUNTRY_DIR", os.path.join(_out15, "by-country")), \
                 _patch15.object(mv, "RESIDENTIAL_COUNTRY_DIR", os.path.join(_out15, "residential-by-country")), \
                 _patch15.object(mv, "AIRPORT_COUNTRY_DIR", os.path.join(_out15, "airport-by-country")), \
                 _patch15.object(mv, "VPNGATE_STATE_PATH", os.path.join(_out15, "vpngate_state.json")), \
                 _patch15.object(mv, "ensure_directories", return_value=None), \
                 _patch15.object(mv, "export_clash_yaml", return_value=None):
                _tot15, _res15, _air15 = mv.export_all([_node15], [], [_node15])
            assert (_tot15, _res15, _air15) == (1, 0, 0)

        # FREE-26-N08: probe 分片预算 deadline 非空
        with _tempfile15.TemporaryDirectory() as _td15:
            _sd15 = os.path.join(_td15, "shards")
            _out15 = os.path.join(_td15, "out")
            os.makedirs(_sd15); os.makedirs(_out15)
            with _gz15.open(os.path.join(_sd15, "shard-0.json.gz"), "wb") as _gf15:
                _gf15.write(json.dumps([["vless://u@1.2.3.4:443?security=tls#n", {"type": "vless"}, "1.2.3.4", 443, "vless", 0, 0, 0, -1]]).encode())
            _cap15 = {}
            def _fake_live15(candidates, deadline_ts=None, priority_raws=None):
                _cap15["deadline"] = deadline_ts
                return []
            with _patch15.dict(os.environ, {"FREESUB_SHARD_BUDGET_SEC": "0"}), \
                 _patch15.object(mv, "OUTPUT_DIR", _out15), \
                 _patch15.object(mv, "SHARD_JOB_BUDGET_SEC", 10), \
                 _patch15.object(mv, "SHARD_POST_RESERVE_SEC", 180), \
                 _patch15.object(mv, "ensure_directories", return_value=None), \
                 _patch15.object(mv, "setup_environment", return_value=None), \
                 _patch15.object(mv, "prefilter_candidates", side_effect=lambda c, **k: c), \
                 _patch15.object(mv, "run_liveness_test", side_effect=_fake_live15), \
                 _patch15.object(mv, "_enrich_shard_alive", return_value={}):
                mv.run_stage_probe(0, _sd15, os.path.join(_td15, "result-0.json.gz"))
            assert _cap15.get("deadline") is not None and _cap15["deadline"] <= _time15.time() + 3

        # FREE-4-05: chain_retest 批次间 deadline 生效且仅标记已测批次
        _res1_15 = {"raw": "vless://u1@1.1.1.1:443?security=tls#r1", "alive": True, "is_stalled": False, "mitm_risk": False,
                    "exit_ip": "1.1.1.1", "ippure_checked": True, "net_type": "residential", "confidence": 90,
                    "server": "1.1.1.1", "port": 443, "proto": "vless",
                    "outbound": {"type": "vless", "server": "1.1.1.1", "server_port": 443, "uuid": "u1"}}
        _res2_15 = {"raw": "vless://u2@1.1.1.2:443?security=tls#r2", "alive": True, "is_stalled": False, "mitm_risk": False,
                    "exit_ip": "1.1.1.2", "ippure_checked": True, "net_type": "residential", "confidence": 90,
                    "server": "1.1.1.2", "port": 443, "proto": "vless",
                    "outbound": {"type": "vless", "server": "1.1.1.2", "server_port": 443, "uuid": "u2"}}
        _res3_15 = {"raw": "vless://u3@1.1.1.3:443?security=tls#r3", "alive": True, "is_stalled": False, "mitm_risk": False,
                    "exit_ip": "1.1.1.3", "ippure_checked": True, "net_type": "residential", "confidence": 90,
                    "server": "1.1.1.3", "port": 443, "proto": "vless",
                    "outbound": {"type": "vless", "server": "1.1.1.3", "server_port": 443, "uuid": "u3"}}
        _res4_15 = {"raw": "vless://u4@1.1.1.4:443?security=tls#r4", "alive": True, "is_stalled": False, "mitm_risk": False,
                    "exit_ip": "1.1.1.4", "ippure_checked": True, "net_type": "residential", "confidence": 90,
                    "server": "1.1.1.4", "port": 443, "proto": "vless",
                    "outbound": {"type": "vless", "server": "1.1.1.4", "server_port": 443, "uuid": "u4"}}
        _relay15 = {"raw": "vless://relay@9.9.9.9:443?security=tls#relay", "alive": True, "is_stalled": False, "mitm_risk": False,
                    "exit_ip": "9.9.9.9", "exit_asn_online": "AS999", "latency_ms": 10, "udp_ok": False,
                    "server": "9.9.9.9", "port": 443, "proto": "vless",
                    "outbound": {"type": "vless", "server": "9.9.9.9", "server_port": 443, "uuid": "relay"}}
        _clock15 = {"t": 1000.0}
        _fake_time15 = _types15.SimpleNamespace(time=lambda: _clock15["t"], sleep=lambda s: None)
        _batch_calls15 = []
        _barrier15 = _th15.Barrier(3)
        def _fake_batch15(batch, chain_relay=None, fast_liveness=False, tested_out=None):
            if tested_out is not None:
                tested_out.update(it[0] for it in batch)
            _batch_calls15.append(len(batch))
            _barrier15.wait(timeout=5)
            _clock15["t"] += 10.0
            return []
        with _patch15.object(mv, "time", _fake_time15), \
             _patch15.object(mv, "BATCH_PROBES_SIZE", 1), \
             _patch15.object(mv, "test_batch_nodes", side_effect=_fake_batch15), \
             _patch15.object(mv, "_open_openasn_db", return_value=None):
            mv.chain_retest([_res1_15, _res2_15, _res3_15, _res4_15, _relay15], deadline_ts=1005.0)
        assert _batch_calls15 == [1, 1, 1], _batch_calls15
        assert _res1_15.get("_chain_failed") and _res2_15.get("_chain_failed") and _res3_15.get("_chain_failed")
        assert not _res4_15.get("_chain_failed")

        # FREE-9-34: crawl helpers 基础覆盖
        _h15 = os.path.join(_repo15, "airport", "subscribe")
        _u15 = _types15.ModuleType("utils")
        _u15.trim = lambda s: str(s).strip() if s is not None else ""
        _u15.isblank = lambda s: not str(s or "").strip()
        _u15.mask = lambda s: str(s)
        _u15.is_suspicious_url = lambda s: False
        _u15.isb64encode = lambda s: False
        _u15.DEFAULT_HTTP_HEADERS = {}
        _u15.CTX = None
        _u15.USER_AGENT = "test"
        _u15.FILEPATH_PROTOCAL = "file://"
        _l15 = _types15.ModuleType("logger")
        _l15.logger = _types15.SimpleNamespace(error=lambda *a, **k: None, warning=lambda *a, **k: None,
                                               info=lambda *a, **k: None, debug=lambda *a, **k: None)
        _p15 = _types15.ModuleType("push")
        class _Push15:
            pass
        _p15.PushTo = _Push15
        _a15 = _types15.ModuleType("airport")
        class _AirPort15:
            @staticmethod
            def check_protocol(line):
                return False
        _a15.AirPort = _AirPort15
        _cfg15 = _types15.ModuleType("config")
        _cfg15.__path__ = []
        _cm15 = _types15.ModuleType("config.models")
        class _StorageItem15:
            pass
        _cm15.StorageItem = _StorageItem15
        _cr15 = _types15.ModuleType("crawl")
        _cr15.__path__ = []
        _crm15 = _types15.ModuleType("crawl.models")
        class _ChannelResult15:
            def __init__(self):
                self.items = []
                self.nodes = None
                self.uris = []
        class _CrawlContext15:
            pass
        _crm15.ChannelResult = _ChannelResult15
        _crm15.CrawlContext = _CrawlContext15
        _crc15 = _types15.ModuleType("crawl.channels")
        _crc15.__path__ = []
        _crp15 = _types15.ModuleType("crawl.channels.page")
        class _PageChannel15:
            pass
        _crp15.PageChannel = _PageChannel15
        _o15 = _types15.ModuleType("origin")
        _o15.Origin = _types15.SimpleNamespace(TEMPORARY=_types15.SimpleNamespace(name="TEMPORARY"))
        _mods15 = {"utils": _u15, "logger": _l15, "push": _p15, "airport": _a15, "config": _cfg15,
                   "config.models": _cm15, "crawl": _cr15, "crawl.models": _crm15,
                   "crawl.channels": _crc15, "crawl.channels.page": _crp15, "origin": _o15}
        with _patch15.dict(sys.modules, _mods15):
            _spec15 = _ilu15.spec_from_file_location("crawl_helpers_test", os.path.join(_h15, "crawl", "helpers.py"))
            _hlp15 = _ilu15.module_from_spec(_spec15)
            _spec15.loader.exec_module(_hlp15)
            assert _hlp15.is_expired("upload=0; download=0; total=1073741824; expire=9999999999") == (True, False)
            assert _hlp15.is_expired("upload=0; download=0; total=0; expire=1") == (False, True)
            assert _hlp15.is_expired("") == (True, False)
            assert _hlp15._looks_like_subscription(b"vless://u@a.com:443#x") == "yes"
            assert _hlp15._looks_like_subscription(b"<!DOCTYPE html><html></html>") == "no"
            assert _hlp15.check_status("", retry=1) == (False, False)
            assert _hlp15.check_status("", retry=1, connectable=True) == (False, True)

        print("  ✅ 阶段15 全部断言通过 (FREE-24/25/26/30 + 部分修复补完)")
    except Exception as e:
        FAIL.append(f"[PHASE15] {type(e).__name__}: {e}")

    print()
    print("=" * 70)
    print("阶段16: Concord 版本校验回归 (FREE-18-r3)")
    print("=" * 70)
    try:
        from unittest.mock import patch as _patch16
        import types as _types16
        def _fake_run16(stdout):
            return lambda *a, **k: _types16.SimpleNamespace(returncode=0, stdout=stdout, stderr="")
        for _out16 in ("0.1.1", "v0.1.1+3", "concord 0.1.1", "concord version 0.1.1+3"):
            with _patch16.object(mv.subprocess, "run", side_effect=_fake_run16(_out16)):
                assert mv._verify_concord_exe("concord") == _out16
        for _out16 in ("0.1.2", "0.1.10", "concord 0.1.10", "0.1.1-rc1", "v0.1.1-rc1"):
            with _patch16.object(mv.subprocess, "run", side_effect=_fake_run16(_out16)):
                try:
                    mv._verify_concord_exe("concord")
                    raise AssertionError(f"version {_out16} should fail")
                except RuntimeError:
                    pass
        assert mv._concord_version_core("0.1.1-rc1") == ""
        def _fake_run16_err(stdout, stderr):
            return lambda *a, **k: _types16.SimpleNamespace(returncode=0, stdout=stdout, stderr=stderr)
        with _patch16.object(mv.subprocess, "run", side_effect=_fake_run16_err(" \n", "0.1.1")):
            assert mv._verify_concord_exe("concord") == "0.1.1"
        with _patch16.object(mv.subprocess, "run", side_effect=_fake_run16_err("warning line\n0.1.1\n", "")):
            assert mv._verify_concord_exe("concord") == "0.1.1"
        print("  ✅ 阶段16 全部断言通过 (Concord 版本归一化与边界匹配 / stderr / 预发布拒绝)")
    except Exception as e:
        FAIL.append(f"[PHASE16] {type(e).__name__}: {e}")

    print()
    print("=" * 70)
    print("阶段17: collector 主池体积上限回归 (clean-high-signal 缺席修复)")
    print("=" * 70)
    try:
        assert mv.MAX_COLLECTOR_POOL_BYTES > mv.MAX_DECOMPRESSED_BYTES
        _cs_url = "https://github.com/krisxu23/FreeProxy-sub/releases/download/collector-state/clean-high-signal.txt.gz"
        assert mv._is_collector_state_url(_cs_url) is True
        assert mv._is_collector_state_url("https://example.com/clean-high-signal.txt.gz") is False
        import gzip as _gz17
        for _bad_cs17 in (
            "https://example.com/releases/download/collector-state/x.gz",
            "https://raw.githubusercontent.com/evil/repo/main/releases/download/collector-state/x.gz",
            "https://cdn.jsdelivr.net/gh/evil/repo@main/releases/download/collector-state/x.gz",
            "https://github.com/other/repo/releases/download/collector-state/x.gz",
            "https://github.com/krisxu23/FreeProxy-sub/releases/download/collector-state/evil.txt.gz",
            "http://github.com/krisxu23/FreeProxy-sub/releases/download/collector-state/clean-high-signal.txt.gz",
        ):
            assert mv._is_collector_state_url(_bad_cs17) is False, _bad_cs17
        class _R17Plain:
            content = b"vless://u@a.com:443?security=tls#n"
            text = "vless://u@a.com:443?security=tls#n"
        assert mv._response_body_text(_R17Plain(), "https://example.com/a.txt.gz") == _R17Plain.text
        try:
            mv._gunzip_limited(b"hello")
            raise AssertionError("non-gzip must raise")
        except ValueError:
            pass
        _trunc17 = _gz17.compress(b"hello world" * 100)
        try:
            mv._gunzip_limited(_trunc17[:len(_trunc17) // 2])
            raise AssertionError("truncated gzip must raise")
        except ValueError:
            pass
        # 超过 64 MiB 防弹上限的 collector-state 池可正常解压, 普通来源仍保持 64 MiB 上限
        _payload17 = b"vless://u@a.com:443?security=tls#n\n" * 2_000_000  # 约 67 MiB
        _gz17_bytes = _gz17.compress(_payload17)
        class _R17:
            content = _gz17_bytes
            text = ""
        assert len(mv._response_body_text(_R17(), _cs_url)) == len(_payload17)
        try:
            mv._response_body_text(_R17(), "https://example.com/other.txt.gz")
            raise AssertionError("non collector-state gz must keep 64MiB cap")
        except ValueError:
            pass
        print("  ✅ 阶段17 全部断言通过 (collector-state 放宽上限 / 普通源维持 64MiB)")
    except Exception as e:
        FAIL.append(f"[PHASE17] {type(e).__name__}: {e}")

    _phase18()
    _phase19()
    _phase20()
    _phase21()
    _phase22()
    _phase23()
    _phase24()
    _phase25()
    _phase26()

    print()
    print("=" * 70)
    if FAIL:
        print(f"共 {len(FAIL)} 项失败:")
        for f in FAIL:
            print(f"  - {f}")
        sys.exit(1)
    else:
        print("全部测试通过 ✅")


def _phase25():
    """回归测试: S1-01/03/04/05/07/09/10/11/13, S2-01/02/03/05/06/07/10, M-02"""
    import contextlib as _ctx25
    import gzip as _gz25
    import io as _io25
    import json as _json25
    import os as _os25
    import socket as _sock25
    import struct as _struct25
    import tempfile as _tmp25
    import time as _time25
    from unittest.mock import patch as _patch25
    print()
    print("=" * 70)
    print("阶段25: pstack 复审修复回归 (S1 / S2 / M-02)")
    print("=" * 70)
    try:
        # S1-01: _parse_bad_proxy_indices 不误杀域名中的 node-N
        assert mv._parse_bad_proxy_indices("dial tcp node-12.example.com:443 failed", [], 20) == set()
        assert mv._parse_bad_proxy_indices("dial node-12-us.example.com:443", [], 20) == set()
        assert mv._parse_bad_proxy_indices("bad my-node-12", [], 20) == set()
        assert mv._parse_bad_proxy_indices("error in node-1 config", [], 20) == {1}
        assert mv._parse_bad_proxy_indices("failed on node-2.", [], 20) == {2}

        # S1-03: parse_vmess scy allowlist
        import base64 as _b6425
        for _scy, _exp_scy in (("none", "none"), ("zero", "zero"), ("aes-128-gcm", "aes-128-gcm"),
                               ("chacha20-poly1305", "chacha20-poly1305"), ("bogus", "auto")):
            _vm_raw = "vmess://" + _b6425.b64encode(_json25.dumps({
                "v": "2", "ps": "t", "add": "1.2.3.4", "port": 443,
                "id": "b831381d-6324-4d53-ad4f-8cda48b30811", "scy": _scy, "net": "tcp",
            }).encode()).decode()
            _vm_ob = mv.parse_vmess(_vm_raw)
            assert _vm_ob and _vm_ob["security"] == _exp_scy, (_scy, _vm_ob)

        # S1-04 & S1-13: vpngate_source data-ciphers fallback + skip private remote
        _ovpn25 = (
            "client\n"
            "remote 10.0.0.1 1194\n"
            "remote 8.8.8.8 1194\n"
            "proto udp\n"
            "data-ciphers AES-256-GCM:AES-128-CBC\n"
            "<ca>\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n</ca>\n"
        )
        _vp25 = vgs.parse_ovpn_safe(_b6425.b64encode(_ovpn25.encode()).decode())
        assert _vp25 and _vp25["server"] == "8.8.8.8" and _vp25["cipher"] == "AES-256-GCM", _vp25

        # S1-05: http_get iter_content 回退分支只创建一次迭代器
        _iter_calls25 = {"n": 0}
        class _IterResp25:
            status_code = 200
            headers = {}
            raw = None
            _freesub_aborted = False
            def iter_content(self, chunk_size=8192):
                _iter_calls25["n"] += 1
                yield b"hello-"
                yield b"world"
            def close(self):
                pass
        class _IterSess25:
            def get(self, *a, **k):
                return _IterResp25()
        with _patch25.object(mv, "get_direct_session", return_value=_IterSess25()), \
             _patch25.object(mv, "_is_safe_public_url", return_value=True), \
             _patch25.object(mv, "_assert_public_peer", return_value=None):
            _hr25 = mv.http_get("https://example.com/test", timeout=5)
        assert _iter_calls25["n"] == 1 and _hr25._content == b"hello-world", (_iter_calls25, _hr25._content)

        # S1-07: check_udp_dns maps "::" to "::1" over AF_INET6
        _sent_targets25 = []
        class _Ctrl25:
            def __init__(self):
                self._buf = b"\x05\x00" + b"\x05\x00\x00\x04" + _sock25.inet_pton(_sock25.AF_INET6, "::") + _struct25.pack("!H", 5353)
            def settimeout(self, _):
                pass
            def sendall(self, _):
                pass
            def recv(self, n):
                out, self._buf = self._buf[:n], self._buf[n:]
                return out
            def close(self):
                pass
        class _Udp25:
            def __init__(self, af, st):
                self.af = af
            def settimeout(self, _):
                pass
            def sendto(self, data, addr):
                _sent_targets25.append((self.af, addr))
            def recvfrom(self, _):
                raise _sock25.timeout()
            def close(self):
                pass
        with _patch25.object(mv.socket, "create_connection", return_value=_Ctrl25()), \
             _patch25.object(mv.socket, "socket", _Udp25):
            assert mv.check_udp_dns(1080, timeout=0.1) == (False, False)
        assert _sent_targets25 == [(_sock25.AF_INET6, ("::1", 5353))], _sent_targets25

        # S1-09: ipv4_mapped unwrap + CDN IPv6 prefixes
        class _FakeAsnReader25:
            def get(self, ip):
                return {"autonomous_system_number": 3462}
        assert mv._is_residential_asn_ip("::ffff:104.16.0.1", _FakeAsnReader25()) is False
        assert mv._is_residential_asn_ip("2606:4700::1", _FakeAsnReader25()) is False
        assert mv._is_residential_asn_ip("2001:4860::1", _FakeAsnReader25()) is False
        assert mv._is_residential_asn_ip("2a04:4e40::1", _FakeAsnReader25()) is False
        assert mv.classify_network_type("::ffff:104.16.0.1", None, 3462, "Chunghwa Telecom", None, allow_rdns=False)[0] == "cdn"
        assert mv.classify_network_type("2606:4700::1", None, 3462, "Chunghwa Telecom", None, allow_rdns=False)[0] == "cdn"

        # S1-10: port bounds, vless uuid unquote, alpn cleanup, tuic rfind("@")
        for _bad_u in (
            "vless://u@1.2.3.4:0?security=tls#x",
            "vless://u@1.2.3.4:65536?security=tls#x",
            "trojan://p@1.2.3.4:0#x",
            "hy2://p@1.2.3.4:70000#x",
            "tuic://u:p@1.2.3.4:0#x",
            "anytls://p@1.2.3.4:65536#x",
        ):
            assert mv.parse_node_uri(_bad_u) is None, _bad_u
        _vl_unq = mv.parse_vless("vless://abc%2F123@1.2.3.4:443?security=tls#x")
        assert _vl_unq and _vl_unq["uuid"] == "abc/123", _vl_unq
        _hy_alpn = mv.parse_hysteria2("hy2://pw@1.2.3.4:443?alpn=h3,,h2,#x")
        assert _hy_alpn and _hy_alpn["tls"]["alpn"] == ["h3", "h2"], _hy_alpn
        _an_alpn = mv.parse_anytls("anytls://pw@1.2.3.4:443?alpn=,#x")
        assert _an_alpn and "alpn" not in _an_alpn["tls"], _an_alpn
        _tu_at = mv.parse_tuic("tuic://u1:pa@ss@1.2.3.4:443?alpn=,#x")
        assert _tu_at and _tu_at["password"] == "pa@ss" and _tu_at["tls"]["alpn"] == ["h3"], _tu_at

        # S1-11: resolve_hosts normalizes case/brackets/trailing dot
        _doh_hits25 = {"n": 0}
        class _DohResp25:
            status_code = 200
            def json(self):
                return {"Answer": [{"type": 1, "data": "93.184.216.34"}]}
        class _DohSess25:
            def get(self, *a, **k):
                _doh_hits25["n"] += 1
                return _DohResp25()
        with _patch25.object(mv, "_DNS_CACHE", {}), \
             _patch25.object(mv, "_DNS_NEG_CACHE", {}), \
             _patch25.object(mv, "get_direct_session", return_value=_DohSess25()):
            _r1 = mv.resolve_hosts("Example-S111.COM.")
            _r2 = mv.resolve_hosts("example-s111.com")
        assert _r1 == ["93.184.216.34"] and _r2 == ["93.184.216.34"] and _doh_hits25["n"] == 2, (_r1, _r2, _doh_hits25)

        # S2-01: single-node IPPure mismatch updates exit_ip and marks checked/attempted; pops private key
        _sn25 = {"outbound": {"type": "vless"}, "exit_ip": "1.1.1.1", "net_type": "unknown", "confidence": 30, "fraud_score": -1, "_ippure_expected_ip": "1.1.1.1"}
        mv.apply_ippure_info([_sn25], {"ip": "9.9.9.9", "countryCode": "US", "isResidential": True, "isBroadcast": False, "fraudScore": 10}, expected_ip="1.1.1.1")
        assert _sn25["exit_ip"] == "9.9.9.9" and _sn25["ippure_checked"] is True and _sn25["ippure_attempted"] is True
        _sn25b = {"outbound": {"type": "vless"}, "exit_ip": "1.1.1.1", "net_type": "unknown", "confidence": 30, "fraud_score": -1}
        _sn_calls25 = {"n": 0}
        class _SnSess25:
            def get(self, *a, **k):
                _sn_calls25["n"] += 1
                class _R:
                    status_code = 200
                    def json(self):
                        return {"ip": "8.8.4.4", "countryCode": "JP", "isResidential": True, "isBroadcast": False, "fraudScore": 4}
                return _R()
        class _SnLive25:
            returncode = None
            def poll(self):
                return None
        with _tmp25.TemporaryDirectory() as _td25, \
             _patch25.object(mv, "_mihomo_exe", return_value=__file__), \
             _patch25.object(mv, "IPPURE_WORKERS", 1), \
             _patch25.object(mv, "_alloc_socks_port", return_value=51299), \
             _patch25.object(mv, "build_batch_test_config", side_effect=lambda pairs, **kw: {"listeners": [{"port": p, "proxy": f"node-{i}"} for i, (_, p) in enumerate(pairs)]}), \
             _patch25.object(mv, "_start_mihomo", return_value=_SnLive25()), \
             _patch25.object(mv, "_wait_ready_ports", side_effect=lambda proc, ports, **kw: list(ports)), \
             _patch25.object(mv, "_stop_mihomo", return_value=None), \
             _patch25.object(mv, "get_probe_session", return_value=_SnSess25()), \
             _patch25.object(mv.tempfile, "mkdtemp", return_value=_td25):
            mv.probe_nodes_ippure([_sn25b], label="p25-single-mismatch")
        assert _sn_calls25["n"] == 1 and _sn25b["exit_ip"] == "8.8.4.4" and "_ippure_expected_ip" not in _sn25b

        # S2-02: word boundary for BUSINESS_STATIC_PATTERNS / IDC_NAME_PATTERNS
        for _safe_org in ("Colombia Telecom", "Colorado Broadband", "Colombo Fiber", "backofficeisp"):
            _nt25, _ = mv.classify_network_type("198.51.100.1", None, 3462, _safe_org, None, allow_rdns=False)
            assert _nt25 == "residential", (_safe_org, _nt25)
        for _dc_org in ("colo", "ColoCrossing", "office-gw", "static-ip"):
            _nt25d, _ = mv.classify_network_type("198.51.100.1", None, None, _dc_org, None, allow_rdns=False)
            assert _nt25d == "datacenter", (_dc_org, _nt25d)

        # S2-03: s5_hi precedes tier_rest, s5_open stays at tail
        _q25 = [
            ("vless://u@1.1.1.1:443#v", {"type": "vless"}, "1.1.1.1", 443, "vless"),
            ("socks5://u:p@2.2.2.2:1080#s5hi", {"type": "socks5", "username": "u", "password": "p"}, "2.2.2.2", 1080, "socks5"),
            ("socks5://3.3.3.3:1080#s5open", {"type": "socks5"}, "3.3.3.3", 1080, "socks5"),
        ]
        _km25 = {it[0]: (it[2], it[3], it[4], str(i)) for i, it in enumerate(_q25)}
        with _patch25.object(mv, "MAX_SOCKS5_CANDIDATES", 0), _patch25.object(mv, "MAX_HTTPS_CANDIDATES", 0):
            _ord25, _ = mv._queue_summary_tiers(_q25, _km25, set(), set(), {})
        assert [it[4] for it in _ord25] == ["socks5", "vless", "socks5"], _ord25
        assert [it[0] for it in _ord25] == [_q25[1][0], _q25[0][0], _q25[2][0]]

        # S2-05: verify_output_artifacts catches empty sub-rules dangling SUB-RULE, secondary YAML mismatch, manifest mismatch
        with _tmp25.TemporaryDirectory() as _td25:
            _out25 = _os25.path.join(_td25, "output")
            _os25.makedirs(_out25, exist_ok=True)
            _vl_n = mv.parse_node_uri("vless://b831381d-6324-4d53-ad4f-8cda48b30811@9.9.9.9:443?encryption=none#v")[0]
            _node_v25 = {
                "raw": "vless://b831381d-6324-4d53-ad4f-8cda48b30811@9.9.9.9:443?encryption=none#v",
                "outbound": _vl_n, "server": "9.9.9.9", "port": 443,
                "proto": "vless", "country": "DE", "net_type": "datacenter", "confidence": 80,
                "fraud_score": 5, "latency_ms": 80, "speed_mbps": 50.0,
            }
            with _ctx25.ExitStack() as _st25:
                _st25.enter_context(_patch25.object(mv, "BASEDIR", _td25))
                _st25.enter_context(_patch25.object(mv, "OUTPUT_DIR", _out25))
                _st25.enter_context(_patch25.object(mv, "COUNTRY_DIR", _os25.path.join(_out25, "by-country")))
                _st25.enter_context(_patch25.object(mv, "RESIDENTIAL_COUNTRY_DIR", _os25.path.join(_out25, "residential-by-country")))
                _st25.enter_context(_patch25.object(mv, "AIRPORT_COUNTRY_DIR", _os25.path.join(_out25, "airport-by-country")))
                _st25.enter_context(_patch25.object(mv, "VPNGATE_STATE_PATH", _os25.path.join(_out25, "vpngate_state.json")))
                mv.export_all([_node_v25], [_node_v25], [])
            # 1) dangling SUB-RULE when sub-rules absent
            _cp25 = _os25.path.join(_out25, "clash.yaml")
            with open(_cp25, "r", encoding="utf-8") as _f:
                _y25 = mv.yaml.safe_load(_f)
            _y25.pop("sub-rules", None)
            _y25["rules"] = ["SUB-RULE,(NETWORK,UDP),MISSING_SR"]
            with open(_cp25, "w", encoding="utf-8") as _f:
                mv.yaml.safe_dump(_y25, _f)
            _e25_sr = mv.verify_output_artifacts(_out25)
            assert any("dangling sub-rule target" in e for e in _e25_sr), _e25_sr
            # 2) manifest mismatch + missing file
            _mp25 = _os25.path.join(_out25, "manifest.json")
            with open(_mp25, "r", encoding="utf-8") as _f:
                _m25 = _json25.load(_f)
            _m25["counts"]["total"] = 999
            _m25["files"]["ghost.yaml"] = 1
            with open(_mp25, "w", encoding="utf-8") as _f:
                _json25.dump(_m25, _f)
            _e25_mf = mv.verify_output_artifacts(_out25)
            assert any("manifest counts.total mismatch" in e for e in _e25_mf), _e25_mf
            assert any("ghost.yaml" in e for e in _e25_mf), _e25_mf
            # 3) secondary YAML (residential-concord.yaml) count mismatch (add 20 extra fake proxies beyond slack)
            _rc25 = _os25.path.join(_out25, "residential-concord.yaml")
            with open(_rc25, "r", encoding="utf-8") as _f:
                _ry25 = mv.yaml.safe_load(_f)
            _base_p = dict(_ry25["proxies"][0])
            for _pi in range(20):
                _ep = dict(_base_p, name=f"extra-{_pi}")
                _ry25["proxies"].append(_ep)
            with open(_rc25, "w", encoding="utf-8") as _f:
                mv.yaml.safe_dump(_ry25, _f)
            _e25_sec = mv.verify_output_artifacts(_out25)
            assert any("residential-concord.yaml" in e and "count mismatch" in e for e in _e25_sec), _e25_sec

        # S2-06: probe_top_nodes_speed rejects truncated exception burst
        _burst25 = {"outbound": {"type": "vless"}, "exit_ip": "1.2.3.4"}
        class _BurstResp25:
            status_code = 200
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False
            def iter_content(self, chunk_size=65536):
                yield b"x" * (128 * 1024)
                raise ConnectionResetError("reset")
        class _BurstSess25:
            def get(self, *a, **k):
                return _BurstResp25()
        class _BurstLive25:
            returncode = None
            def poll(self):
                return None
        with _tmp25.TemporaryDirectory() as _td25, \
             _patch25.object(mv, "_mihomo_exe", return_value=__file__), \
             _patch25.object(mv, "_alloc_socks_ports", return_value=[51298]), \
             _patch25.object(mv, "_release_reserved_ports", return_value=None), \
             _patch25.object(mv, "build_batch_test_config", return_value={"listeners": [{"port": 51298, "proxy": "node-0"}]}), \
             _patch25.object(mv, "_start_mihomo", return_value=_BurstLive25()), \
             _patch25.object(mv, "_wait_ready_ports", return_value=[51298]), \
             _patch25.object(mv, "_stop_mihomo", return_value=None), \
             _patch25.object(mv, "get_probe_session", return_value=_BurstSess25()), \
             _patch25.object(mv.tempfile, "mkdtemp", return_value=_td25):
            mv.probe_top_nodes_speed([], [_burst25])
        assert not _burst25.get("speed_probed") and _burst25.get("speed_probe_failed") is True, _burst25

        # S2-07: deadline marks speed_deferred; unprobed node dropped by _pass_speed
        _def25 = {"outbound": {"type": "vless"}, "exit_ip": "1.2.3.4"}
        with _patch25.object(mv, "_mihomo_exe", return_value=__file__):
            mv.probe_top_nodes_speed([], [_def25], deadline_ts=_time25.time() - 1)
        assert _def25.get("speed_deferred") is True and not _def25.get("speed_probe_failed"), _def25
        _unprobed25 = {
            "raw": "vless://b831381d-6324-4d53-ad4f-8cda48b30811@5.5.5.5:443?security=tls#u",
            "outbound": {"type": "vless", "server": "5.5.5.5", "server_port": 443, "uuid": "u", "tls": {"enabled": True}},
            "server": "5.5.5.5", "port": 443, "proto": "vless", "alive": True, "is_stalled": False,
            "mitm_risk": False, "exit_ip": "5.5.5.5", "latency_ms": 50, "speed_mbps": 99.0, "speed_probed": False,
        }
        with _patch25.object(mv, "probe_nodes_ippure", return_value=0), \
             _patch25.object(mv, "probe_top_nodes_speed", return_value=None), \
             _patch25.object(mv, "chain_retest", side_effect=lambda r, deadline_ts=None: r), \
             _patch25.object(mv, "probe_residential_ai_unlock", return_value=None), \
             _patch25.object(mv, "scamalytics_fraud_score", return_value=-1), \
             _patch25.object(mv, "_save_ip_cache", return_value=None):
            _uo25, _ro25, _ = mv.classify_and_export([_unprobed25])
        assert _uo25 == [] and _ro25 == [], (_uo25, _ro25)

        # S2-10: empty obfs {} must not emit obfs / salamander
        _hy_empty_obfs = {
            "type": "hysteria2", "server": "1.2.3.4", "server_port": 443,
            "password": "pw", "tls": {"enabled": True, "server_name": "a.com"}, "obfs": {},
        }
        _cp_obfs = mv.outbound_to_clash(_hy_empty_obfs, "h")
        _lk_obfs = mv.outbound_to_v2ray_link(_hy_empty_obfs, "h")
        assert _cp_obfs is not None and "obfs" not in _cp_obfs and "obfs-password" not in _cp_obfs, _cp_obfs
        assert "obfs=" not in _lk_obfs and "salamander" not in _lk_obfs, _lk_obfs

        # M-02: run_stage_probe excludes mitm_risk from alive_out & shard_meta alive_count
        with _tmp25.TemporaryDirectory() as _td25:
            _sd25 = _os25.path.join(_td25, "shards")
            _os25.makedirs(_sd25, exist_ok=True)
            _shard_p = _os25.path.join(_sd25, "shard-0.json.gz")
            with _gz25.open(_shard_p, "wt", encoding="utf-8") as _f:
                _json25.dump([["vless://u@1.2.3.4:443?security=tls#n", {"type": "vless", "server": "1.2.3.4", "server_port": 443, "uuid": "u", "tls": {"enabled": True}}, "1.2.3.4", 443, "vless", False, False, False, 0]], _f)
            _out_p25 = _os25.path.join(_td25, "result-0.json.gz")
            _live_res25 = [
                {"raw": "vless://u@1.2.3.4:443?security=tls#n", "alive": True, "is_stalled": False, "mitm_risk": True},
                {"raw": "vless://u@2.2.2.2:443?security=tls#ok", "alive": True, "is_stalled": False, "mitm_risk": False},
            ]
            with _patch25.object(mv, "ensure_directories", return_value=None), \
                 _patch25.object(mv, "setup_environment", return_value=None), \
                 _patch25.object(mv, "prefilter_candidates", side_effect=lambda c, **k: c), \
                 _patch25.object(mv, "run_liveness_test", return_value=_live_res25), \
                 _patch25.object(mv, "_enrich_shard_alive", return_value={}), \
                 _patch25.object(mv, "_write_run_status_file", return_value=True):
                mv.run_stage_probe(0, _sd25, _out_p25)
            with open(_out_p25 + ".meta.json", "r", encoding="utf-8") as _f:
                _meta25 = _json25.load(_f)
            assert _meta25["alive_count"] == 1 and _meta25["mitm_dropped"] == 1, _meta25

        # low: VPN Gate 状态 0 存活时推进 alive_count 衰减
        with _tmp25.TemporaryDirectory() as _td25:
            _sp25 = _os25.path.join(_td25, "vpngate_state.json")
            with open(_sp25, "w", encoding="utf-8") as _f:
                _json25.dump({"a:1:udp": {"alive_count": 3, "last_seen": int(_time25.time())}}, _f)
            vgs.update_vpngate_state(_sp25, [])
            assert vgs.load_vpngate_state(_sp25)["a:1:udp"]["alive_count"] == 2

        # low: probe_nodes_cn_delay 预算为 0 时立即跳过, 不再强行等待 1s
        with _patch25.object(mv, "CN_RETEST_BUDGET_SEC", 0), \
             _patch25.object(mv, "_mihomo_exe", return_value=_os25.path.abspath(mv.__file__)):
            _cn_t0 = _time25.time()
            assert mv.probe_nodes_cn_delay([{"outbound": {"type": "vless"}}]) == []
            assert _time25.time() - _cn_t0 < 0.5

        print("  ✅ 阶段25 全部断言通过 (S1/S2/M-02 回归)")
    except Exception as e:
        FAIL.append(f"[PHASE25] {type(e).__name__}: {e}")


def _phase26():
    """回归测试: A1 多目标兜底 / A2 失败原因分类 / A3 抖动评分 / A4 入池闸门 / B HTTPS 扩池"""
    import json as _json26
    import os as _os26
    import tempfile as _tmp26
    from unittest.mock import patch as _patch26
    print()
    print("=" * 70)
    print("阶段26: 多目标兜底 / 失败原因分类 / 抖动评分 / 批内入池闸门 / HTTPS 扩池")
    print("=" * 70)
    try:
        _req26 = mv.requests

        class _Resp26:
            def __init__(self, status_code=204, body=b""):
                self.status_code = status_code
                self.content = body if isinstance(body, bytes) else str(body).encode("utf-8")
                self.text = self.content.decode("utf-8", "ignore")

            def json(self):
                return {}

        class _Sess26:
            def __init__(self, handler):
                self.handler = handler
                self.calls = []

            def get(self, url, **kw):
                self.calls.append(url)
                return self.handler(url, kw)

        def _run_probe26(live_urls, handler, raw="vless://u26@1.2.3.4:443?security=tls#n26"):
            sess = _Sess26(handler)
            item = (raw, {"type": "vless", "server": "1.2.3.4", "server_port": 443, "uuid": "u26"}, "1.2.3.4", 443, "vless")
            with _patch26.object(mv, "LIVENESS_URLS", list(live_urls)), \
                 _patch26.object(mv, "get_probe_session", return_value=sess), \
                 _patch26.object(mv, "check_udp_dns", return_value=(False, False)), \
                 _patch26.object(mv, "RES_HINT_RAWS", set()):
                r = mv._probe_via_socks(item, 1080)
            return r, sess

        # A1: 目标池前两个目标失败、第 3/4 个目标成功 → 仍判活 (旧代码只看 LIVENESS_URLS[:2] 会误杀)
        _live26 = [f"https://t{i}.example.test/generate_204" for i in range(1, 5)]

        def _h_a1(url, kw):
            if url in _live26[:2]:
                raise _req26.exceptions.ConnectTimeout("connect timeout")
            if url in _live26[2:]:
                return _Resp26(204, b"")
            raise _req26.exceptions.ConnectionError("blocked in test")

        _r26, _sess26 = _run_probe26(_live26, _h_a1)
        assert isinstance(_r26, dict) and _r26.get("alive") is True, _r26
        assert _r26.get("probe_hits") == 2 and len(_r26.get("latencies_ms") or []) == 2, _r26
        assert sum(1 for c in _sess26.calls if c in _live26) == 4, _sess26.calls

        # A1: 同一目标不得重复计两次成功 (仅剩 1 个成功 → 判死且带 fail_reason)
        _live26b = ["https://only1.example.test/204", "https://only2.example.test/204"]

        def _h_a1b(url, kw):
            if url == _live26b[0]:
                raise _req26.exceptions.ConnectTimeout("connect timeout")
            if url == _live26b[1]:
                return _Resp26(204, b"")
            raise _req26.exceptions.ConnectionError("blocked in test")

        _r26b, _ = _run_probe26(_live26b, _h_a1b)
        assert isinstance(_r26b, dict) and _r26b.get("alive") is False, _r26b
        assert _r26b.get("fail_reason") in ("timeout", "deep_timeout"), _r26b

        # A1: 目标池可由环境变量覆盖, 仅接受 https 并去重
        with _patch26.dict(_os26.environ, {"FREESUB_LIVENESS_URLS": "https://a.example/204, http://bad.example/204, https://a.example/204, https://b.example/204"}):
            assert mv._load_liveness_urls() == ["https://a.example/204", "https://b.example/204"]
        assert len(mv.DEFAULT_LIVENESS_URLS) >= 5 and all(u.startswith("https://") for u in mv.DEFAULT_LIVENESS_URLS)

        # A2: 异常类型 → 失败原因映射
        assert mv._classify_probe_failure(_req26.exceptions.ConnectTimeout("x")) == "timeout"
        assert mv._classify_probe_failure(_req26.exceptions.ReadTimeout("x")) == "timeout"
        assert mv._classify_probe_failure(_req26.exceptions.SSLError("cert verify failed")) == "tls_handshake"
        assert mv._classify_probe_failure(mv.socket.gaierror("getaddrinfo failed")) == "dns"
        assert mv._classify_probe_failure(ConnectionRefusedError("refused")) == "conn_refused"
        assert mv._classify_probe_failure(ConnectionResetError("reset")) == "conn_reset"
        assert set(mv.FAIL_REASON_KEYS) >= {
            "timeout", "conn_refused", "dns", "tls_handshake", "conn_reset",
            "dial_failed", "deep_timeout", "semaphore_timeout", "aborted",
        }

        # A2: 死节点返回含 fail_reason 的结果 dict 而非 None (SSLError → tls_handshake)
        def _h_a2(url, kw):
            raise _req26.exceptions.SSLError("certificate verify failed")

        _r26c, _ = _run_probe26(["https://s1.example/204", "https://s2.example/204"], _h_a2)
        assert isinstance(_r26c, dict) and _r26c.get("alive") is False and _r26c.get("fail_reason") == "tls_handshake", _r26c

        # A2: 本轮失败原因聚合写入 sources_health.json (零跨轮状态, 仅按 reason 计数)
        mv._reset_fail_reasons()
        mv._record_fail_reason("timeout", 2)
        mv._record_fail_reason("tls_handshake", 1)
        assert mv._fail_reason_snapshot() == {"timeout": 2, "tls_handshake": 1}, mv._fail_reason_snapshot()
        with _tmp26.TemporaryDirectory() as _td26:
            _hp26 = _os26.path.join(_td26, "sources_health.json")
            with open(_hp26, "w", encoding="utf-8") as _f26:
                _json26.dump({"sources": []}, _f26)
            with _patch26.object(mv, "OUTPUT_DIR", _td26):
                mv._update_sources_health_fail_reasons()
            with open(_hp26, "r", encoding="utf-8") as _f26:
                _pl26 = _json26.load(_f26)
            assert _pl26["fail_reasons"] == {"timeout": 2, "tls_handshake": 1} and _pl26["fail_reason_total"] == 3, _pl26
        mv._reset_fail_reasons()

        # A3: 抖动评分 (大抖动更低分; 无抖动/小抖动中性)
        _base26 = {"latency_ms": 100, "speed_mbps": 30.0, "proto": "vless"}
        with _patch26.object(mv, "JITTER_FREE_MS", 20.0), \
             _patch26.object(mv, "JITTER_PENALTY_PER_MS", 0.5), \
             _patch26.object(mv, "JITTER_MAX_PENALTY", 60.0):
            _s_none26 = mv.compute_node_score(dict(_base26))
            _s_low26 = mv.compute_node_score(dict(_base26, jitter_ms=10.0))
            _s_high26 = mv.compute_node_score(dict(_base26, jitter_ms=200.0))
            _s_null26 = mv.compute_node_score(dict(_base26, jitter_ms=None))
        assert _s_low26 == _s_none26 and _s_null26 == _s_none26, (_s_none26, _s_low26, _s_null26)
        assert _s_high26 < _s_low26, (_s_high26, _s_low26)
        assert mv._jitter_from_timestamps([1.0]) is None
        _j26 = mv._jitter_from_timestamps([1.0, 1.1, 1.2])
        assert _j26 is not None and abs(_j26) < 0.01, _j26

        # A4: 同端点上限裁剪普通层, 高优先层豁免; 低产出协议配额生效
        _cands26 = []
        _keys26 = {}
        for _i26 in range(5):
            _raw26 = f"vless://u{_i26}@1.2.3.4:443?security=tls#g{_i26}"
            _cands26.append((_raw26, {"type": "vless", "server": "1.2.3.4", "server_port": 443}, "1.2.3.4", 443, "vless"))
            _keys26[_raw26] = ("1.2.3.4", 443, "vless", f"fp{_i26}")
        _pri_raw26 = "vless://pri@1.2.3.4:443?security=tls#pri"
        _cands26.append((_pri_raw26, {"type": "vless", "server": "1.2.3.4", "server_port": 443}, "1.2.3.4", 443, "vless"))
        _keys26[_pri_raw26] = ("1.2.3.4", 443, "vless", "fppri")
        with _patch26.object(mv, "PROBE_ENDPOINT_MAX_PER_ROUND", 3), \
             _patch26.object(mv, "PROBE_LOW_YIELD_PROTO_QUOTA", 2000), \
             _patch26.object(mv, "TG_FRESH_RAW_URIS", set()), \
             _patch26.object(mv, "AIRPORT_KEYS", set()), \
             _patch26.object(mv, "AIRPORT_RAW_URIS", set()), \
             _patch26.object(mv, "RES_HINT_RAWS", set()):
            _ord26, _pri26 = mv._queue_summary_tiers(_cands26, _keys26, set(), {_keys26[_pri_raw26]}, {})
        _ord_raws26 = [it[0] for it in _ord26]
        assert _pri_raw26 in _ord_raws26 and _pri_raw26 in _pri26, (_ord_raws26, _pri26)
        assert len(_ord_raws26) == 4, _ord_raws26  # 高优先 1 + 普通层同端点定额 3

        _cands26b = []
        _keys26b = {}
        for _i26 in range(4):
            _raw26b = f"ss://YWVzLTEyOC1nY206cHc=@10.0.0.{_i26 + 1}:8388#s{_i26}"
            _cands26b.append((_raw26b, {"type": "ss", "server": f"10.0.0.{_i26 + 1}", "server_port": 8388}, f"10.0.0.{_i26 + 1}", 8388, "ss"))
            _keys26b[_raw26b] = (f"10.0.0.{_i26 + 1}", 8388, "ss", f"f{_i26}")
        with _patch26.object(mv, "PROBE_ENDPOINT_MAX_PER_ROUND", 3), \
             _patch26.object(mv, "PROBE_LOW_YIELD_PROTO_QUOTA", 2), \
             _patch26.object(mv, "TG_FRESH_RAW_URIS", set()), \
             _patch26.object(mv, "AIRPORT_KEYS", set()), \
             _patch26.object(mv, "AIRPORT_RAW_URIS", set()), \
             _patch26.object(mv, "RES_HINT_RAWS", set()):
            _ord26b, _ = mv._queue_summary_tiers(_cands26b, _keys26b, set(), set(), {})
        assert len(_ord26b) == 2, _ord26b

        # B: HTTPS 检测池/源/专区测速配额已扩大 (防回退到 8000 候选 / 3 源)
        assert mv.MAX_HTTPS_CANDIDATES >= 40000, mv.MAX_HTTPS_CANDIDATES
        assert mv.MAX_SOCKS5_CANDIDATES >= 200000, mv.MAX_SOCKS5_CANDIDATES
        assert mv.SOCKS_HTTPS_SPEED_MAX_NODES >= 6000, mv.SOCKS_HTTPS_SPEED_MAX_NODES
        assert mv.SOCKS_HTTPS_SPEED_BUDGET_SEC >= 360, mv.SOCKS_HTTPS_SPEED_BUDGET_SEC
        assert len(mv.HTTPS_PROXY_LIST_URLS) >= 7, mv.HTTPS_PROXY_LIST_URLS
        assert all(str(u).lower().startswith("https://") for u in mv.HTTPS_PROXY_LIST_URLS)

        # README.md 生成物与 update_readme() 新文案一致 (子串匹配, 容忍动态计数变化)
        _repo_root26 = _os26.path.dirname(_os26.path.dirname(_os26.path.abspath(__file__)))
        with open(_os26.path.join(_repo_root26, "README.md"), encoding="utf-8") as _rf26:
            _readme_repo26 = _rf26.read()
        assert "多目标探测池真测活" in _readme_repo26
        assert f"{len(mv.DEFAULT_LIVENESS_URLS)} 个 HTTPS 目标" in _readme_repo26 and "2 次不同目标成功" in _readme_repo26
        assert f"单节点总时长上限 **{mv.LIVENESS_MAX_TOTAL_SEC:g}s**" in _readme_repo26
        assert f"本轮 **{len(mv.FAIL_REASON_KEYS)} 类**" in _readme_repo26
        assert "sources_health.json" in _readme_repo26 and "e2e_test_report.json" in _readme_repo26 and "不跨轮累计" in _readme_repo26
        assert "jitter_ms" in _readme_repo26 and f"≤ {mv.JITTER_FREE_MS:g}ms 免罚" in _readme_repo26
        assert f"封顶 {mv.JITTER_MAX_PENALTY:g} 分" in _readme_repo26 and "FREESUB_JITTER_*" in _readme_repo26
        assert "批内入池闸门" in _readme_repo26 and f"每轮最多 {mv.PROBE_ENDPOINT_MAX_PER_ROUND} 个候选" in _readme_repo26
        assert f"各 ≤ {mv.PROBE_LOW_YIELD_PROTO_QUOTA}" in _readme_repo26 and "高优先层豁免" in _readme_repo26
        assert f"HTTPS 候选配额 {mv.MAX_HTTPS_CANDIDATES}" in _readme_repo26
        assert f"专项列表源 {len(mv.HTTPS_PROXY_LIST_URLS)} 个" in _readme_repo26
        assert f"SOCKS5 候选配额 {mv.MAX_SOCKS5_CANDIDATES}" in _readme_repo26
        assert f"{mv.SOCKS_HTTPS_SPEED_MAX_NODES} 节点 / {mv.SOCKS_HTTPS_SPEED_BUDGET_SEC}s" in _readme_repo26
        assert "FREESUB_SHARD_BUDGET_SEC=2100" in _readme_repo26 and "FREESUB_SHARD_JOB_BUDGET_SEC=2400" in _readme_repo26
        assert "FREESUB_MERGE_JOB_BUDGET_SEC=1620" in _readme_repo26
        assert "prepare timeout 20m" in _readme_repo26 and "timeout 45m" in _readme_repo26 and "timeout 35m" in _readme_repo26
        assert "以当轮预算为准" in _readme_repo26
        assert "整轮约15分钟" not in _readme_repo26 and "整轮约 15 分钟" not in _readme_repo26
        # 新版式回归: 记忆钩子 / endpoint 徽章 JSON / 三卖点卡 / banner 副标题 / 折叠结构不丢文案
        import re as _re26
        _man26 = {}
        try:
            with open(_os26.path.join(_repo_root26, "output", "manifest.json"), encoding="utf-8") as _mf26:
                _man26 = _json26.load(_mf26)
        except Exception:
            _man26 = {}
        _cnt26 = _man26.get("counts", {}) if isinstance(_man26, dict) else {}
        _tot26 = int(_cnt26.get("total", 0) or 0)
        _res26 = int(_cnt26.get("residential", 0) or 0)
        assert "./assets/hero.svg" in _readme_repo26
        assert f'<img src="./assets/hero.svg"' in _readme_repo26
        assert "### 每 2 小时" not in _readme_repo26
        for _anchor26 in (
            "## 📌 全部节点总订阅", "## 🏠 住宅 IP 家宽订阅", "## 🔌 HTTPS / SOCKS5 代理订阅",
            "## 🛫 机场独立线路订阅", "## 🗺️ 国家与地区订阅",
            "## 🏗️ 工作原理", "## 🗺️ 路线图", "## 🙏 致谢", "## 📄 许可协议（MITNC-1.1）",
        ):
            assert _anchor26 in _readme_repo26, _anchor26
        assert "| 订阅池 | 节点数 | Mihomo / Clash YAML | Concord YAML | Base64 TXT |" in _readme_repo26
        for _pool26 in ("🌍 全量总池", "🏠 家宽专区", "🔌 HTTPS/SOCKS5", "🛫 机场专线", "🇨🇳 大陆复测"):
            assert f"| {_pool26} |" in _readme_repo26, _pool26
        assert "[CDN](https://cdn.jsdelivr.net/gh/" in _readme_repo26
        assert _readme_repo26.count("| 地区 | 节点数 | TXT | YAML | 地区 | 节点数 | TXT | YAML |") >= 3
        assert "▰" not in _readme_repo26
        assert len(_readme_repo26.splitlines()) <= 460, len(_readme_repo26.splitlines())
        assert os.path.isfile(os.path.join(_repo_root26, "assets", "hero.svg"))
        assert os.path.isfile(os.path.join(_repo_root26, "assets", "footer.svg"))
        assert "./assets/footer.svg" in _readme_repo26
        assert "📋 一键复制订阅直链" in _readme_repo26
        assert "<sub>" not in _readme_repo26
        assert "style=for-the-badge" not in _readme_repo26
        assert _readme_repo26.count("· [Raw]") <= 2
        with open(_os26.path.join(_repo_root26, "assets", "footer.svg"), encoding="utf-8") as _ff26:
            assert "<text" not in _ff26.read()
        assert f"ALIVE-{_tot26}%20nodes" in _readme_repo26
        assert f"RESIDENTIAL-{_res26}%20IP" in _readme_repo26
        assert "复制订阅地址" not in _readme_repo26
        assert "./assets/stats.svg" not in _readme_repo26 and "./assets/subscribe.svg" not in _readme_repo26 and "./assets/banner.svg" not in _readme_repo26
        for _bjf26 in ("badge-nodes.json", "badge-residential.json", "badge-updated.json"):
            assert os.path.isfile(os.path.join(_repo_root26, "output", _bjf26)), _bjf26
            assert _bjf26 not in _readme_repo26, _bjf26
        with open(_os26.path.join(_repo_root26, "output", "badge-nodes.json"), encoding="utf-8") as _bf26:
            _bn26 = _json26.load(_bf26)
        assert _bn26["schemaVersion"] == 1 and _bn26["label"] == "NODES" and _bn26["message"] == f"{_tot26:,}", _bn26
        with open(_os26.path.join(_repo_root26, "output", "badge-residential.json"), encoding="utf-8") as _bf26:
            _br26 = _json26.load(_bf26)
        assert _br26["label"] == "RESIDENTIAL" and _br26["message"] == f"{_res26:,}", _br26
        with open(_os26.path.join(_repo_root26, "output", "badge-updated.json"), encoding="utf-8") as _bf26:
            _bu26 = _json26.load(_bf26)
        assert _bu26["label"] == "UPDATED" and _re26.fullmatch(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC", _bu26["message"]), _bu26
        assert "前" not in _bu26["message"]
        with open(_os26.path.join(_repo_root26, "assets", "banner.svg"), encoding="utf-8") as _bf26:
            _ban26 = _bf26.read()
        for _kw26 in ("真测活", "实测速", "家宽复核", "机场自动注册"):
            assert _kw26 in _ban26, _kw26
        with open(_os26.path.join(_repo_root26, "assets", "stats.svg"), encoding="utf-8") as _sf26:
            _svg26 = _sf26.read()
        for _ct26 in ("真测活", "实测速", "家宽复核"):
            assert _ct26 in _svg26, _ct26
        for _pn26 in (_man26.get("protocols", {}) if isinstance(_man26, dict) else {}):
            assert _pn26 in _svg26, _pn26
        with open(_os26.path.join(_repo_root26, "assets", "hero.svg"), encoding="utf-8") as _hf26:
            _hero_repo26 = _hf26.read()
        for _kw26 in ("真测活", "实测速", "家宽复核", "百万海选"):
            assert _kw26 in _hero_repo26, _kw26
        assert f"{_tot26:,}" in _hero_repo26 and f"家宽 {_res26:,}" in _hero_repo26
        for _bucket26 in ("VLESS", "VMess", "SS", "Hysteria2", "Trojan", "其他"):
            assert _bucket26 in _hero_repo26, _bucket26
        _anchors26 = [
            "## 📌 全部节点总订阅",
            "## 🏠 住宅 IP 家宽订阅",
            "## 🔌 HTTPS / SOCKS5 代理订阅",
            "## 🛫 机场独立线路订阅",
            "## 🗺️ 国家与地区订阅",
            "## 🏗️ 工作原理",
            "## 🗺️ 路线图",
            "## 🙏 致谢",
            "## 📄 许可协议（MITNC-1.1）",
            "## 🏗️ 自动化链路",
            "## 🗂️ 仓库结构与调度",
            "## ☁️ Cloudflare Pages 控制台部署",
        ]
        _apos26 = [_readme_repo26.index(_a26) for _a26 in _anchors26]
        assert _apos26 == sorted(_apos26), _apos26
        assert _readme_repo26.index("<summary><b>维护者文档</b>") < _readme_repo26.index("## 🏗️ 自动化链路") < _readme_repo26.index("```mermaid", _readme_repo26.index("## 🏗️ 自动化链路")) < _readme_repo26.index("## 🗂️ 仓库结构与调度")
        assert "家宽使用提醒" in _readme_repo26 and "上游配置同步" in _readme_repo26
        assert "sync-myclash.yml" in _readme_repo26 and "residential-mihomo.yaml" in _readme_repo26

        print("  ✅ 阶段26 全部断言通过 (A1/A2/A3/A4/B 回归)")
    except Exception as e:
        FAIL.append(f"[PHASE26] {type(e).__name__}: {e}")


if __name__ == "__main__":
    run_test()
