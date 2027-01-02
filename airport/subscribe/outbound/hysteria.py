# -*- coding: utf-8 -*-

from __future__ import annotations

import base64
import re

import utils
from .base import OutboundVerifier, VerifyContext
from .common import (
    ensure_bool,
    ensure_integer,
    ensure_str,
    normalize_ports_field,
    strict_str,
    verify_bbr_profile,
    verify_ech_opts,
    verify_fingerprint,
    verify_hop_interval,
    verify_strict_traffic,
    wrap,
)

HYSTERIA_PROTOCOLS = ("udp", "wechat-video", "faketcp")
HYSTERIA2_OBFS = ("salamander", "gecko")


HYSTERIA_TRAFFIC_RE = re.compile(r"^[0-9]+(?:\s*[KMGT]?[Bb]ps)?$")


def _traffic_positive(value: object) -> bool:
    text = wrap(value)
    if not HYSTERIA_TRAFFIC_RE.fullmatch(text):
        return False
    match = re.match(r"^([0-9]+)", text)
    return bool(match and int(match.group(1)) > 0)


class HysteriaVerifier(OutboundVerifier):
    type_name = "hysteria"
    mihomo_only = True

    def verify_fields(self, item: dict[str, object], ctx: VerifyContext) -> bool:
        for field in ("up", "down"):
            if field not in item:
                return False
            if not verify_strict_traffic(item, field) or not _traffic_positive(item.get(field)):
                return False
        if "auth_str" in item:
            alias = item.get("auth_str")
            if not isinstance(alias, str):
                return False
            if not wrap(item.get("auth-str", "")) and wrap(alias):
                item["auth-str"] = alias
            item.pop("auth_str", None)
        for field in ("ca", "ca-str", "auth-str", "obfs", "name-cert-verify", "certificate", "private-key"):
            if not ensure_str(item, field):
                return False
        if not verify_ech_opts(item):
            return False
        for field in ("up-speed", "down-speed"):
            if field in item:
                if not ensure_integer(item, field) or item[field] < 0:
                    return False
        if "disable_mtu_discovery" in item:
            if "disable-mtu-discovery" not in item:
                item["disable-mtu-discovery"] = item["disable_mtu_discovery"]
            item.pop("disable_mtu_discovery", None)
        for field in ("disable-mtu-discovery", "fast-open"):
            if not ensure_bool(item, field):
                return False
        if "protocol" in item:
            protocol = strict_str(item.get("protocol"), allow_none=True)
            if protocol is None:
                return False
            if not protocol:
                protocol = "udp"
            if protocol not in HYSTERIA_PROTOCOLS:
                return False
            item["protocol"] = protocol
        if "obfs-protocol" in item:
            obfs_protocol = strict_str(item.get("obfs-protocol"), allow_none=True)
            if obfs_protocol is None:
                return False
            if not obfs_protocol:
                item.pop("obfs-protocol", None)
            elif obfs_protocol not in HYSTERIA_PROTOCOLS:
                return False
            else:
                item["obfs-protocol"] = obfs_protocol
        if "auth" in item:
            auth = strict_str(item.get("auth"), allow_none=True)
            if auth is None:
                return False
            if not auth:
                item.pop("auth", None)
            else:
                try:
                    base64.b64decode(auth, validate=True)
                except Exception:
                    return False
                item["auth"] = auth
        if not normalize_ports_field(item):
            return False
        if not verify_hop_interval(item, allow_range=False, max_value=2**63 - 1):
            return False
        for field in ("recv_window_conn", "recv-window-conn", "recv_window", "recv-window"):
            if field in item and (not ensure_integer(item, field) or item[field] < 0):
                return False
        return True

    def auth_field(self, item: dict[str, object]) -> str | None:
        if wrap(item.get("auth-str", "")):
            return "auth-str"
        if wrap(item.get("auth", "")):
            return "auth"
        return "auth-str"

    def duplicate_key(self, item: dict[str, object]) -> tuple[object, ...]:
        field = self.auth_field(item)
        return (self.type_name, field, str(item.get(field) or ""))


class Hysteria2Verifier(OutboundVerifier):
    type_name = "hysteria2"
    mihomo_only = True

    def verify_fields(self, item: dict[str, object], ctx: VerifyContext) -> bool:
        if not verify_strict_traffic(item, "up") or not verify_strict_traffic(item, "down"):
            return False
        for field in ("ca", "ca-str", "obfs-password", "name-cert-verify", "certificate", "private-key"):
            if not ensure_str(item, field):
                return False
        if not verify_ech_opts(item):
            return False
        if not normalize_ports_field(item):
            return False
        if not verify_hop_interval(item) or not verify_bbr_profile(item):
            return False
        for field in (
            "cwnd",
            "handshake-timeout",
            "obfs-min-packet-size",
            "obfs-max-packet-size",
            "udp-mtu",
            "initial-stream-receive-window",
            "max-stream-receive-window",
            "initial-connection-receive-window",
            "max-connection-receive-window",
        ):
            if field in item:
                if not ensure_integer(item, field) or item[field] < 0:
                    return False
        for field in ("password", "obfs"):
            if field not in item:
                continue
            value = item[field]
            if isinstance(value, bool):
                return False
            if not isinstance(value, str) and not utils.is_number(value):
                return False
        if "realm-opts" in item:
            realm = item.get("realm-opts")
            if type(realm) != dict:
                return False
            if "enable" in realm and type(realm["enable"]) != bool:
                return False
            for key in (
                "server-url",
                "token",
                "realm-id",
                "sni",
                "name-cert-verify",
                "fingerprint",
                "certificate",
                "private-key",
            ):
                if key in realm:
                    value = realm[key]
                    if isinstance(value, bool):
                        return False
                    if isinstance(value, str):
                        continue
                    if isinstance(value, (int, float)):
                        if not utils.is_number(value):
                            return False
                        realm[key] = str(value)
                        continue
                    return False
            if "fingerprint" in realm and not verify_fingerprint(realm):
                return False
            if "skip-cert-verify" in realm and type(realm["skip-cert-verify"]) != bool:
                return False
            for key in ("stun-servers", "alpn"):
                if key in realm:
                    values = realm[key]
                    if not isinstance(values, list) or not all(
                        isinstance(part, str) and part.strip() for part in values
                    ):
                        return False
                    realm[key] = [part.strip() for part in values]

        if "obfs" in item:
            obfs = strict_str(item.get("obfs"), allow_none=True)
            if obfs is None:
                return False
        else:
            obfs = ""
        if obfs:
            if obfs not in HYSTERIA2_OBFS:
                return False
            if not wrap(item.get("obfs-password", "")):
                return False
            item["obfs"] = obfs
        elif "obfs" in item:
            item.pop("obfs", None)
        return True

    def auth_field(self, item: dict[str, object]) -> str | None:
        return "password" if wrap(item.get("password", "")) else None
