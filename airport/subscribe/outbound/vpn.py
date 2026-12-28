# -*- coding: utf-8 -*-

from __future__ import annotations

from .base import OutboundVerifier, VerifyContext
from .common import wrap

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


class WireGuardVerifier(OutboundVerifier):
    type_name = "wireguard"
    mihomo_only = True

    def needs_server(self, item: dict[str, object]) -> bool:
        peers = item.get("peers")
        return not (isinstance(peers, list) and peers)

    def needs_port(self, item: dict[str, object]) -> bool:
        return self.needs_server(item)

    def verify_fields(self, item: dict[str, object], ctx: VerifyContext) -> bool:
        if not wrap(item.get("private-key", "")):
            return False
        peers = item.get("peers")
        if isinstance(peers, list) and peers:
            for peer in peers:
                if type(peer) != dict:
                    return False
                if not wrap(peer.get("public-key", "")):
                    return False
                allowed_ips = peer.get("allowed-ips")
                if not isinstance(allowed_ips, list) or not allowed_ips:
                    return False
                if not all(isinstance(ip, str) and ip.strip() for ip in allowed_ips):
                    return False
            return True
        return bool(wrap(item.get("public-key", "")))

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
        if not wrap(item.get("private-key", "")) or not wrap(item.get("public-key", "")):
            return False
        network = wrap(item.get("network", ""))
        if network not in MASQUE_NETWORKS:
            return False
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
