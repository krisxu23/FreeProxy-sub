# -*- coding: utf-8 -*-

from __future__ import annotations

import base64
import ipaddress

from .base import OutboundVerifier, VerifyContext
from .common import ensure_integer, wrap

OPENVPN_PROTOS = ("", "udp", "tcp")
OPENVPN_CIPHERS = (
    "",
    "AES-128-GCM",
    "AES-192-GCM",
    "AES-256-GCM",
    "AES-128-CBC",
    "AES-192-CBC",
    "AES-256-CBC",
    "AES-CBC",
    "CHACHA20-POLY1305",
)
OPENVPN_AUTH = ("", "MD5", "SHA1", "SHA256", "SHA384", "SHA512")
OPENVPN_COMP = ("", "yes", "no", "adaptive")
OPENVPN_CIPHERS_UPPER = {c.upper() for c in OPENVPN_CIPHERS}
MASQUE_NETWORKS = ("", "quic", "h2", "h3-l4proxy")
MASQUE_IP_STACKS = ("system", "gvisor", "mixed")


def _valid_base64_key(value: object, expected_len: int | None = None) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    try:
        raw = base64.b64decode(value.strip(), validate=True)
    except Exception:
        return False
    if not raw:
        return False
    if expected_len is not None and len(raw) != expected_len:
        return False
    return True


def _normalize_cidr_field(item: dict[str, object], field: str, version: int) -> bool | None:
    if field not in item:
        return None
    value = item[field]
    if isinstance(value, str):
        items = [part.strip() for part in value.split(",") if part.strip()]
    elif isinstance(value, list):
        items = [part.strip() for part in value if isinstance(part, str) and part.strip()]
    else:
        return False
    if not items:
        return False
    for text in items:
        try:
            network = ipaddress.ip_network(text, strict=False)
        except ValueError:
            return False
        if network.version != version:
            return False
    item[field] = ",".join(items)
    return True


def _validate_local_addresses(item: dict[str, object]) -> bool:
    ip_state = _normalize_cidr_field(item, "ip", 4)
    ipv6_state = _normalize_cidr_field(item, "ipv6", 6)
    if ip_state is False or ipv6_state is False:
        return False
    return ip_state is not None or ipv6_state is not None


class WireGuardVerifier(OutboundVerifier):
    type_name = "wireguard"
    mihomo_only = True

    def needs_server(self, item: dict[str, object]) -> bool:
        peers = item.get("peers")
        return not (isinstance(peers, list) and peers)

    def needs_port(self, item: dict[str, object]) -> bool:
        return self.needs_server(item)

    def verify_fields(self, item: dict[str, object], ctx: VerifyContext) -> bool:
        private_key = item.get("private-key")
        if not _valid_base64_key(private_key, 32):
            return False
        item["private-key"] = wrap(private_key)
        if not _validate_local_addresses(item):
            return False
        if "reserved" in item:
            reserved = item.get("reserved")
            if not isinstance(reserved, (list, tuple)) or len(reserved) != 3:
                return False
            values = []
            for value in reserved:
                if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 255:
                    return False
                values.append(value)
            item["reserved"] = values
        peers = item.get("peers")
        if isinstance(peers, list) and peers:
            for peer in peers:
                if type(peer) != dict:
                    return False
                public_key = peer.get("public-key")
                if not _valid_base64_key(public_key, 32):
                    return False
                peer["public-key"] = wrap(public_key)
                allowed_ips = peer.get("allowed-ips")
                if not isinstance(allowed_ips, list) or not allowed_ips:
                    return False
                if not all(isinstance(ip, str) and ip.strip() for ip in allowed_ips):
                    return False
                normalized = []
                for ip in allowed_ips:
                    try:
                        ipaddress.ip_network(ip.strip(), strict=False)
                    except ValueError:
                        return False
                    normalized.append(ip.strip())
                peer["allowed-ips"] = normalized
            return True
        public_key = item.get("public-key")
        if not _valid_base64_key(public_key, 32):
            return False
        item["public-key"] = wrap(public_key)
        return True

    def auth_field(self, item: dict[str, object]) -> str | None:
        return None

    def duplicate_key(self, item: dict[str, object]) -> tuple[str, object]:
        peers = item.get("peers")
        peer_key: tuple[object, ...] = ()
        if isinstance(peers, list):
            normalized = []
            for peer in peers:
                if not isinstance(peer, dict):
                    continue
                allowed = peer.get("allowed-ips")
                allowed_key = tuple(str(ip) for ip in allowed) if isinstance(allowed, list) else str(allowed or "")
                normalized.append((str(peer.get("public-key", "")), allowed_key))
            peer_key = tuple(sorted(normalized))
        return (self.type_name, item.get("private-key", ""), item.get("public-key", ""), peer_key)


class OpenVPNVerifier(OutboundVerifier):
    type_name = "openvpn"
    mihomo_only = True

    def verify_fields(self, item: dict[str, object], ctx: VerifyContext) -> bool:
        if not wrap(item.get("ca", "")):
            return False
        if "proto" in item:
            proto = wrap(item.get("proto", "")).lower()
            if proto not in OPENVPN_PROTOS:
                return False
            item["proto"] = proto
        if "cipher" in item:
            cipher = wrap(item.get("cipher", "")).upper()
            if cipher not in OPENVPN_CIPHERS_UPPER:
                return False
            item["cipher"] = cipher
        if "auth" in item:
            auth = wrap(item.get("auth", "")).upper()
            if auth not in OPENVPN_AUTH:
                return False
            item["auth"] = auth
        if "comp-lzo" in item:
            comp_lzo = wrap(item.get("comp-lzo", "")).lower()
            if comp_lzo not in OPENVPN_COMP:
                return False
            item["comp-lzo"] = comp_lzo

        has_user = bool(wrap(item.get("username", "")) and wrap(item.get("password", "")))
        has_cert = bool(wrap(item.get("cert", "")) and wrap(item.get("key", "")))
        return has_user or has_cert

    def auth_field(self, item: dict[str, object]) -> str | None:
        if wrap(item.get("password", "")):
            return "password"
        return None

    def duplicate_key(self, item: dict[str, object]) -> tuple[str, object]:
        return (
            self.type_name,
            item.get("username", ""),
            item.get("password", ""),
            item.get("cert", ""),
            item.get("key", ""),
        )


class MasqueVerifier(OutboundVerifier):
    type_name = "masque"
    mihomo_only = True

    def verify_fields(self, item: dict[str, object], ctx: VerifyContext) -> bool:
        private_key = item.get("private-key")
        public_key = item.get("public-key")
        if not _valid_base64_key(private_key) or not _valid_base64_key(public_key):
            return False
        item["private-key"] = wrap(private_key)
        item["public-key"] = wrap(public_key)
        if not _validate_local_addresses(item):
            return False
        network = wrap(item.get("network", ""))
        if network not in MASQUE_NETWORKS:
            return False
        if network:
            item["network"] = network
        else:
            item.pop("network", None)
        if "handshake-timeout" in item:
            if not ensure_integer(item, "handshake-timeout") or item["handshake-timeout"] < 0:
                return False
        if "ip-stack" in item:
            stack = wrap(item.get("ip-stack", "")).lower()
            if stack not in MASQUE_IP_STACKS:
                return False
            item["ip-stack"] = stack
        return True

    def auth_field(self, item: dict[str, object]) -> str | None:
        return None

    def duplicate_key(self, item: dict[str, object]) -> tuple[str, object]:
        peers = item.get("peers")
        peer_key: tuple[object, ...] = ()
        if isinstance(peers, list):
            normalized = []
            for peer in peers:
                if not isinstance(peer, dict):
                    continue
                allowed = peer.get("allowed-ips")
                allowed_key = tuple(str(ip) for ip in allowed) if isinstance(allowed, list) else str(allowed or "")
                normalized.append((str(peer.get("public-key", "")), allowed_key))
            peer_key = tuple(sorted(normalized))
        return (self.type_name, item.get("private-key", ""), item.get("public-key", ""), peer_key)
