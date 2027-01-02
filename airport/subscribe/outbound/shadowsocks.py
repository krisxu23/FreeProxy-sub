# -*- coding: utf-8 -*-

from __future__ import annotations

import base64
import re

import utils
from .base import OutboundVerifier, VerifyContext
from .common import (
    canonical_key_value,
    ensure_bool,
    ensure_integer,
    strict_str,
    verify_ech_opts,
    verify_fingerprint,
    wrap,
)

COMMON_SS_SUPPORTED_CIPHERS = [
    "aes-128-gcm",
    "aes-192-gcm",
    "aes-256-gcm",
    "aes-128-cfb",
    "aes-192-cfb",
    "aes-256-cfb",
    "aes-128-ctr",
    "aes-192-ctr",
    "aes-256-ctr",
    "rc4-md5",
    "chacha20-ietf",
    "xchacha20",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
]

# reference: https://github.com/SagerNet/sing-shadowsocks2/blob/dev/shadowaead_2022/method.go
MIHOMO_SS_SUPPORTED_CIPHERS_SALT_LEN = {
    "2022-blake3-aes-128-gcm": 16,
    "2022-blake3-aes-256-gcm": 32,
    "2022-blake3-chacha20-poly1305": 32,
}

MIHOMO_SS_SUPPORTED_CIPHERS = (
    COMMON_SS_SUPPORTED_CIPHERS
    + list(MIHOMO_SS_SUPPORTED_CIPHERS_SALT_LEN.keys())
    + [
        "aes-128-ccm",
        "aes-192-ccm",
        "aes-256-ccm",
        "aes-128-gcm-siv",
        "aes-256-gcm-siv",
        "chacha20",
        "chacha8-ietf-poly1305",
        "xchacha8-ietf-poly1305",
        "lea-128-gcm",
        "lea-192-gcm",
        "lea-256-gcm",
        "rabbit128-poly1305",
        "aegis-128l",
        "aegis-256",
        "aez-384",
        "deoxys-ii-256-128",
        "none",
    ]
)

SSR_SUPPORTED_CIPHERS = COMMON_SS_SUPPORTED_CIPHERS + ["dummy", "none"]
SSR_SUPPORTED_OBFS = [
    "plain",
    "http_simple",
    "http_post",
    "random_head",
    "tls1.2_ticket_auth",
    "tls1.2_ticket_fastauth",
]
SSR_SUPPORTED_PROTOCOL = [
    "origin",
    "auth_sha1_v4",
    "auth_aes128_md5",
    "auth_aes128_sha1",
    "auth_chain_a",
    "auth_chain_b",
]

CLASH_SS_PLUGINS = ("", "obfs", "v2ray-plugin")
MIHOMO_SS_PLUGINS = CLASH_SS_PLUGINS + ("shadow-tls", "restls", "gost-plugin", "kcptun", "jls")


def verify_ss_2022_password(cipher: str, password: str) -> bool:
    password = utils.trim(password)
    if not password:
        return False

    words = password.split(":")
    if cipher == "2022-blake3-chacha20-poly1305" and len(words) > 1:
        return False

    key_len = MIHOMO_SS_SUPPORTED_CIPHERS_SALT_LEN.get(cipher)
    if not key_len:
        return False

    for word in words:
        if not word or not re.fullmatch(r"[A-Za-z0-9+/]+=*$", word) or len(word) % 4 != 0:
            return False
        try:
            text = base64.b64decode(word, validate=True)
        except Exception:
            return False
        if len(text) != key_len:
            return False

    return True


def _verify_plugin_common(opts: dict[str, object]) -> bool:
    for key in ("skip-cert-verify", "force-tls12", "tls", "mux", "v2ray-http-upgrade", "v2ray-http-upgrade-fast-open"):
        if key in opts and type(opts[key]) != bool:
            return False
    if "alpn" in opts:
        alpn = opts.get("alpn")
        if type(alpn) != list or not all(isinstance(part, str) and part.strip() for part in alpn):
            return False
        opts["alpn"] = [part.strip() for part in alpn]
    for key in (
        "fingerprint",
        "sni",
        "servername",
        "certificate",
        "private-key",
        "restls-script",
        "crypt",
        "name-cert-verify",
        "client-fingerprint",
    ):
        if key in opts:
            value = opts.get(key)
            if not isinstance(value, str) or not value.strip():
                return False
            opts[key] = value.strip()
    if "fingerprint" in opts and not verify_fingerprint(opts):
        return False
    if "headers" in opts:
        headers = opts.get("headers")
        if type(headers) != dict:
            return False
        for key, value in headers.items():
            if not isinstance(key, str) or not isinstance(value, str):
                return False
    if not verify_ech_opts(opts):
        return False
    return True


class ShadowsocksVerifier(OutboundVerifier):
    type_name = "ss"

    def verify_fields(self, item: dict[str, object], ctx: VerifyContext) -> bool:
        ciphers = MIHOMO_SS_SUPPORTED_CIPHERS if ctx.is_mihomo else COMMON_SS_SUPPORTED_CIPHERS
        if item.get("cipher") not in ciphers:
            return False

        if item["cipher"] in MIHOMO_SS_SUPPORTED_CIPHERS_SALT_LEN:
            if not verify_ss_2022_password(item["cipher"], str(item.get("password", ""))):
                return False
        if not ensure_bool(item, "udp-over-tcp"):
            return False
        if "client-fingerprint" in item and not isinstance(item.get("client-fingerprint"), str):
            return False
        if not verify_ech_opts(item):
            return False
        if "udp-over-tcp-version" in item:
            if not ensure_integer(item, "udp-over-tcp-version"):
                return False
            if item["udp-over-tcp-version"] not in (0, 1, 2):
                return False

        plugin = item.get("plugin", "")
        if not isinstance(plugin, str):
            return False
        plugins = MIHOMO_SS_PLUGINS if ctx.is_mihomo else CLASH_SS_PLUGINS
        if plugin not in plugins:
            return False
        if not plugin:
            if item.get("plugin-opts") not in (None, "", {}):
                return False
            item.pop("plugin-opts", None)
            return True

        plugin_opts = item.get("plugin-opts", {})
        if plugin_opts in (None, ""):
            plugin_opts = {}
        if type(plugin_opts) != dict:
            return False

        def _require_str(key: str) -> bool:
            value = plugin_opts.get(key)
            if not isinstance(value, str) or not value.strip():
                return False
            plugin_opts[key] = value.strip()
            return True

        if "mode" in plugin_opts:
            mode = strict_str(plugin_opts.get("mode"), allow_none=True)
            if mode is None:
                return False
            if mode:
                plugin_opts["mode"] = mode
            else:
                plugin_opts.pop("mode", None)
        else:
            mode = ""
        if not _verify_plugin_common(plugin_opts):
            return False
        if plugin == "jls":
            return all(_require_str(k) for k in ("host", "username", "password"))
        if plugin == "restls":
            return all(_require_str(k) for k in ("host", "password", "version-hint"))
        if plugin == "shadow-tls":
            if not _require_str("host"):
                return False
            if not _require_str("password"):
                return False
            version = plugin_opts.get("version")
            if version is None:
                version_value = 2
            elif isinstance(version, bool):
                return False
            elif isinstance(version, int):
                version_value = version
            elif isinstance(version, str) and version.strip().isascii() and version.strip().isdigit():
                version_value = int(version.strip())
            else:
                return False
            if version_value == 0:
                version_value = 2
            if not 1 <= version_value <= 3:
                return False
            plugin_opts["version"] = version_value
            return True
        if plugin == "kcptun":
            if not _require_str("key"):
                return False
            for key in ("crypt", "mode"):
                if key in plugin_opts and not _require_str(key):
                    return False
            for key in (
                "conn",
                "autoexpire",
                "scavengettl",
                "mtu",
                "ratelimit",
                "sndwnd",
                "rcvwnd",
                "datashard",
                "parityshard",
                "dscp",
                "nodelay",
                "interval",
                "resend",
                "nc",
                "sockbuf",
                "smuxver",
                "smuxbuf",
                "framesize",
                "streambuf",
                "keepalive",
            ):
                if key in plugin_opts:
                    if not ensure_integer(plugin_opts, key) or plugin_opts[key] < 0:
                        return False
            for key in ("nocomp", "acknodelay"):
                if key in plugin_opts and type(plugin_opts[key]) != bool:
                    return False
            return True
        if plugin == "obfs":
            if mode not in ("tls", "http"):
                return False
            if "host" in plugin_opts and not _require_str("host"):
                return False
            return True
        if plugin in ("v2ray-plugin", "gost-plugin"):
            if mode != "websocket":
                return False
            for key in ("host", "path"):
                if key in plugin_opts and not _require_str(key):
                    return False
            return True
        return False

    def duplicate_key(self, item: dict[str, object]) -> tuple[object, ...]:
        return (
            self.type_name,
            str(item.get("password") or ""),
            wrap(item.get("cipher", "")).lower(),
            wrap(item.get("plugin", "")).lower(),
            canonical_key_value(item.get("plugin-opts") or {}),
        )


class ShadowsocksRVerifier(OutboundVerifier):
    type_name = "ssr"

    def verify_fields(self, item: dict[str, object], ctx: VerifyContext) -> bool:
        if item.get("cipher") not in SSR_SUPPORTED_CIPHERS:
            return False
        if item.get("obfs") not in SSR_SUPPORTED_OBFS:
            return False
        if item.get("protocol") not in SSR_SUPPORTED_PROTOCOL:
            return False
        return True

    def duplicate_key(self, item: dict[str, object]) -> tuple[str, object]:
        return (
            self.type_name,
            utils.trim(str(item.get("cipher", ""))).lower(),
            str(item.get("password", "")),
            utils.trim(str(item.get("protocol", ""))).lower(),
            utils.trim(str(item.get("protocol-param", ""))).lower(),
            utils.trim(str(item.get("obfs", ""))).lower(),
            utils.trim(str(item.get("obfs-param", ""))).lower(),
        )
