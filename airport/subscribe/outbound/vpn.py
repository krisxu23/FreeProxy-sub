# -*- coding: utf-8 -*-

from __future__ import annotations

import base64
import ipaddress
import re

import utils
from .base import OutboundVerifier, VerifyContext
from .common import (
    ensure_bool,
    ensure_integer,
    strict_str,
    verify_bbr_profile,
    verify_congestion_controller,
    wrap,
)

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


def _normalize_cidr_field(item: dict[str, object], field: str) -> bool | None:
    if field not in item:
        return None
    value = item[field]
    if not isinstance(value, str):
        return False
    text = value.strip()
    if not text or "," in text:
        return False
    if "/" in text:
        prefix = text.rsplit("/", 1)[1]
        if not prefix.isascii() or not prefix.isdigit():
            return False
        try:
            network = ipaddress.ip_network(text, strict=False)
        except ValueError:
            return False
        if int(prefix) > network.max_prefixlen:
            return False
    else:
        try:
            ipaddress.ip_network(text, strict=False)
        except ValueError:
            return False
    item[field] = text
    return True


def _valid_cidr_text(text: str) -> bool:
    if not text or "," in text:
        return False
    if "/" in text:
        prefix = text.rsplit("/", 1)[1]
        if not prefix.isascii() or not prefix.isdigit():
            return False
    try:
        ipaddress.ip_network(text, strict=False)
    except ValueError:
        return False
    return True


def _ensure_str_or_number(container: dict[str, object], key: str) -> bool:
    if key not in container:
        return True
    value = container[key]
    if isinstance(value, bool):
        return False
    if isinstance(value, str):
        return True
    if isinstance(value, (int, float)):
        if not utils.is_number(value):
            return False
        container[key] = str(value)
        return True
    return False


def _validate_local_addresses(item: dict[str, object], required: bool = True) -> bool:
    ip_state = _normalize_cidr_field(item, "ip")
    ipv6_state = _normalize_cidr_field(item, "ipv6")
    if ip_state is False or ipv6_state is False:
        return False
    if not required:
        return True
    return ip_state is not None or ipv6_state is not None


def _verify_ip_stack(item: dict[str, object]) -> bool:
    if "ip-stack" not in item:
        return True
    stack = item.get("ip-stack")
    if type(stack) != dict:
        return False
    if "mode" in stack:
        raw_mode = strict_str(stack.get("mode"), allow_none=True)
        if raw_mode is None:
            return False
        mode = raw_mode.lower()
        if mode not in ("", "auto", "mips", *MASQUE_IP_STACKS):
            return False
        if mode:
            stack["mode"] = mode
        else:
            stack.pop("mode", None)
    if "congestion-controller" in stack:
        raw_controller = strict_str(stack.get("congestion-controller"), allow_none=True)
        if raw_controller is None:
            return False
        controller = raw_controller.lower()
        if controller not in ("", "cubic", "reno", "bbr", "bbr3"):
            return False
        if controller:
            stack["congestion-controller"] = controller
        else:
            stack.pop("congestion-controller", None)
    return True


def _der_read_tlv(data: bytes, offset: int) -> tuple[int, bytes, int] | None:
    if offset >= len(data):
        return None
    tag = data[offset]
    offset += 1
    if offset >= len(data):
        return None
    first = data[offset]
    offset += 1
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0 or count > 4 or offset + count > len(data):
            return None
        length = int.from_bytes(data[offset : offset + count], "big")
        offset += count
    if offset + length > len(data):
        return None
    return tag, data[offset : offset + length], offset + length


def _der_items(value: bytes) -> list[tuple[int, bytes]] | None:
    items = []
    offset = 0
    while offset < len(value):
        item = _der_read_tlv(value, offset)
        if item is None:
            return None
        tag, item_value, offset = item
        items.append((tag, item_value))
    return items


def _der_sequence(data: bytes) -> list[tuple[int, bytes]] | None:
    parsed = _der_read_tlv(data, 0)
    if parsed is None:
        return None
    tag, value, end = parsed
    if tag != 0x30 or end != len(data):
        return None
    return _der_items(value)


_EC_CURVE_OIDS = {
    bytes.fromhex("2a8648ce3d030107"): (
        32,
        int("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", 16),
        int("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b", 16),
    ),
    bytes.fromhex("2b81040022"): (
        48,
        int("fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff", 16),
        int("b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef", 16),
    ),
    bytes.fromhex("2b81040023"): (
        66,
        (1 << 521) - 1,
        int("0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00", 16),
    ),
}


def _ec_point_valid(point: bytes, curve: tuple[int, int, int]) -> bool:
    if not point:
        return False
    coord_len, prime, coefficient = curve
    if point[0] == 0x04:
        if len(point) != 1 + 2 * coord_len:
            return False
        x = int.from_bytes(point[1 : 1 + coord_len], "big")
        y = int.from_bytes(point[1 + coord_len :], "big")
        if x >= prime or y >= prime:
            return False
        return (y * y - (x * x * x - 3 * x + coefficient)) % prime == 0
    if point[0] in (0x02, 0x03):
        return len(point) == 1 + coord_len
    return False


def _valid_ec_private_key_der(raw: bytes) -> bool:
    items = _der_sequence(raw)
    if not items or len(items) < 3:
        return False
    if items[0][0] != 0x02 or items[0][1] != b"\x01":
        return False
    if items[1][0] != 0x04 or not items[1][1] or not any(items[1][1]):
        return False
    curve = None
    seen_params = False
    for tag, value in items[2:]:
        if tag == 0xA0:
            if seen_params:
                return False
            parsed = _der_read_tlv(value, 0)
            if parsed is None or parsed[0] != 0x06 or parsed[2] != len(value):
                return False
            curve = _EC_CURVE_OIDS.get(parsed[1])
            if curve is None:
                return False
            seen_params = True
        elif tag == 0xA1:
            parsed = _der_read_tlv(value, 0)
            if parsed is None or parsed[0] != 0x03 or parsed[2] != len(value):
                return False
            bit_string = parsed[1]
            if len(bit_string) < 2 or bit_string[0] != 0:
                return False
            if curve is not None and not _ec_point_valid(bit_string[1:], curve):
                return False
        else:
            return False
    return seen_params


def _valid_ec_public_key_der(raw: bytes) -> bool:
    items = _der_sequence(raw)
    if not items or len(items) != 2:
        return False
    if items[0][0] != 0x30 or items[1][0] != 0x03:
        return False
    algorithm = _der_items(items[0][1])
    if not algorithm or len(algorithm) != 2:
        return False
    if algorithm[0][0] != 0x06 or algorithm[0][1] != bytes.fromhex("2a8648ce3d0201"):
        return False
    if algorithm[1][0] != 0x06:
        return False
    curve = _EC_CURVE_OIDS.get(algorithm[1][1])
    if curve is None:
        return False
    bit_string = items[1][1]
    if len(bit_string) < 2 or bit_string[0] != 0:
        return False
    return _ec_point_valid(bit_string[1:], curve)


def _valid_ec_der_key(value: object, private: bool) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    try:
        raw = base64.b64decode(value.strip(), validate=True)
    except Exception:
        return False
    if not raw:
        return False
    return _valid_ec_private_key_der(raw) if private else _valid_ec_public_key_der(raw)


_PEM_RE = re.compile(
    r"-----BEGIN ([A-Za-z0-9 _-]+)-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END \1-----"
)


def _pem_block(value: object, labels: tuple[str, ...]) -> bytes | None:
    if not isinstance(value, str):
        return None
    match = _PEM_RE.search(value)
    if not match:
        return None
    label = match.group(1).strip()
    if label not in labels:
        return None
    try:
        raw = base64.b64decode(re.sub(r"\s+", "", match.group(2)), validate=True)
    except Exception:
        return None
    return raw or None


def _is_pem_certificate(value: object) -> bool:
    return _pem_block(value, ("CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE")) is not None


def _is_pem_private_key(value: object) -> bool:
    return _pem_block(value, ("PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "OPENSSH PRIVATE KEY")) is not None


def _is_openvpn_static_key(value: object) -> bool:
    if not isinstance(value, str):
        return False
    match = _PEM_RE.search(value)
    if not match or match.group(1).strip() != "OpenVPN Static key V1":
        return False
    body = re.sub(r"\s+", "", match.group(2))
    return bool(re.fullmatch(r"[0-9a-fA-F]{512}", body))


def _is_openvpn_tls_crypt_v2_key(value: object) -> bool:
    raw = _pem_block(value, ("OpenVPN tls-crypt-v2 client key",))
    return raw is not None and len(raw) > 256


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
        if not _verify_ip_stack(item):
            return False
        for field in ("workers", "mtu", "persistent-keepalive"):
            if field in item:
                if not ensure_integer(item, field) or item[field] < 0:
                    return False
                if field == "mtu" and item[field] > 65535:
                    return False
        if not ensure_bool(item, "remote-dns-resolve"):
            return False
        if "dns" in item:
            dns = item.get("dns")
            if not isinstance(dns, list) or not all(isinstance(part, str) and part.strip() for part in dns):
                return False
            item["dns"] = [part.strip() for part in dns]
        if "refresh-server-ip-interval" in item:
            if not ensure_integer(item, "refresh-server-ip-interval") or item["refresh-server-ip-interval"] < 0:
                return False
        if "amnezia-wg-option" in item:
            amnezia = item.get("amnezia-wg-option")
            if type(amnezia) != dict:
                return False
            for key in ("jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "version", "itime"):
                if key in amnezia:
                    if not ensure_integer(amnezia, key) or amnezia[key] < 0:
                        return False
            for key in ("h1", "h2", "h3", "h4"):
                if key in amnezia:
                    value = amnezia.get(key)
                    if isinstance(value, bool):
                        return False
                    if isinstance(value, int):
                        if value < 0 or value > 2**32 - 1:
                            return False
                    elif isinstance(value, str):
                        text = value.strip()
                        if not re.fullmatch(r"[0-9]+(?:-[0-9]+)?", text):
                            return False
                        bounds = [int(part) for part in text.split("-")]
                        if any(bound < 0 or bound > 2**32 - 1 for bound in bounds):
                            return False
                        amnezia[key] = text
                    else:
                        return False
            for key in (
                "i1",
                "i2",
                "i3",
                "i4",
                "i5",
                "j1",
                "j2",
                "j3",
                "content-padding-addition",
                "rekey-after-time",
                "rekey-timeout",
                "reject-after-time",
                "keepalive-timeout",
                "max-handshake-attempts",
            ):
                if not _ensure_str_or_number(amnezia, key):
                    return False
            for key in ("random-trailers", "disable-cookies"):
                if key in amnezia and type(amnezia[key]) != bool:
                    return False
            if "header-protection-key" in amnezia:
                hp_key = amnezia.get("header-protection-key")
                if not isinstance(hp_key, str) or not hp_key.strip():
                    return False
                try:
                    raw_hp = base64.b64decode(hp_key.strip(), validate=True)
                except Exception:
                    return False
                if not raw_hp:
                    return False
                amnezia["header-protection-key"] = hp_key.strip()
        if "reserved" in item:
            reserved = item.get("reserved")
            if not isinstance(reserved, (list, tuple)):
                return False
            if reserved:
                if len(reserved) != 3:
                    return False
                values = []
                for value in reserved:
                    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 255:
                        return False
                    values.append(value)
                item["reserved"] = values
            else:
                item["reserved"] = []
        peers = item.get("peers")
        if "peers" in item and not isinstance(peers, list):
            return False
        if isinstance(peers, list) and peers:
            for peer in peers:
                if type(peer) != dict:
                    return False
                public_key = peer.get("public-key")
                if not _valid_base64_key(public_key, 32):
                    return False
                peer["public-key"] = wrap(public_key)
                if "pre-shared-key" in peer:
                    psk = peer.get("pre-shared-key")
                    if not isinstance(psk, str):
                        return False
                    psk = psk.strip()
                    if not psk:
                        peer.pop("pre-shared-key", None)
                    else:
                        if not _valid_base64_key(psk, 32):
                            return False
                        peer["pre-shared-key"] = psk
                if "reserved" in peer:
                    reserved = peer.get("reserved")
                    if not isinstance(reserved, (list, tuple)):
                        return False
                    if reserved:
                        if len(reserved) != 3:
                            return False
                        values = []
                        for value in reserved:
                            if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 255:
                                return False
                            values.append(value)
                        peer["reserved"] = values
                    else:
                        peer["reserved"] = []
                if "persistent-keepalive" in peer:
                    if not ensure_integer(peer, "persistent-keepalive") or peer["persistent-keepalive"] < 0:
                        return False
                allowed_ips = peer.get("allowed-ips")
                if not isinstance(allowed_ips, list) or not allowed_ips:
                    return False
                if not all(isinstance(ip, str) and ip.strip() for ip in allowed_ips):
                    return False
                normalized = []
                for ip in allowed_ips:
                    text = ip.strip()
                    if not _valid_cidr_text(text):
                        return False
                    normalized.append(text)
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
                allowed_key = tuple(str(ip) for ip in allowed) if isinstance(allowed, list) else (str(allowed),) if allowed else ()
                normalized.append((str(peer.get("public-key", "")), allowed_key))
            peer_key = tuple(sorted(normalized))
        return (self.type_name, item.get("private-key", ""), item.get("public-key", ""), peer_key)


class OpenVPNVerifier(OutboundVerifier):
    type_name = "openvpn"
    mihomo_only = True

    def verify_fields(self, item: dict[str, object], ctx: VerifyContext) -> bool:
        if not _is_pem_certificate(item.get("ca")):
            return False
        if "proto" in item:
            raw_proto = strict_str(item.get("proto"), allow_none=True)
            if raw_proto is None:
                return False
            proto = raw_proto.lower()
            proto = {
                "tcp-client": "tcp",
                "tcp4": "tcp",
                "tcp6": "tcp",
                "tcp4-client": "tcp",
                "tcp6-client": "tcp",
                "udp4": "udp",
                "udp6": "udp",
            }.get(proto, proto)
            if proto not in OPENVPN_PROTOS:
                return False
            item["proto"] = proto
        if "cipher" in item:
            raw_cipher = strict_str(item.get("cipher"), allow_none=True)
            if raw_cipher is None:
                return False
            cipher = raw_cipher.upper()
            if cipher not in OPENVPN_CIPHERS_UPPER:
                return False
            item["cipher"] = cipher
        if "auth" in item:
            raw_auth = strict_str(item.get("auth"), allow_none=True)
            if raw_auth is None:
                return False
            auth = raw_auth.upper().replace("-", "")
            if auth not in OPENVPN_AUTH:
                return False
            item["auth"] = auth
        if "comp-lzo" in item:
            raw_comp = strict_str(item.get("comp-lzo"), allow_none=True)
            if raw_comp is None:
                return False
            comp_lzo = raw_comp.lower()
            if comp_lzo not in OPENVPN_COMP:
                return False
            item["comp-lzo"] = comp_lzo
        if "dev" in item:
            raw_dev = strict_str(item.get("dev"), allow_none=True)
            if raw_dev is None:
                return False
            dev = raw_dev.lower()
            if dev and dev != "tun":
                return False
            if not dev:
                item.pop("dev", None)
        if "key-direction" in item:
            direction = item.get("key-direction")
            if not isinstance(direction, str) or direction not in ("", "0", "1"):
                return False
        tls_fields = []
        for field in ("tls-auth", "tls-crypt", "tls-crypt-v2"):
            if field in item:
                tls_val = strict_str(item.get(field), allow_none=True)
                if tls_val is None:
                    return False
                if tls_val:
                    tls_fields.append(field)
        if len(tls_fields) > 1:
            return False
        for field in tls_fields:
            value = item.get(field)
            if field == "tls-crypt-v2":
                if not _is_openvpn_tls_crypt_v2_key(value):
                    return False
            elif not _is_openvpn_static_key(value):
                return False
        for field in ("ping", "ping-restart"):
            if field in item:
                if not ensure_integer(item, field) or item[field] < 0:
                    return False
        for field in ("tran-window", "handshake-timeout"):
            if field in item:
                if not ensure_integer(item, field) or item[field] < 0:
                    return False
                if field == "tran-window" and item[field] > (2**63 - 1) // 10**9:
                    return False
        if "data-ciphers" in item:
            ciphers = item.get("data-ciphers")
            if not isinstance(ciphers, list) or not all(isinstance(part, str) and part.strip() for part in ciphers):
                return False
            item["data-ciphers"] = [part.strip() for part in ciphers]
        if "data-ciphers-fallback" in item and not isinstance(item.get("data-ciphers-fallback"), str):
            return False
        if "peer-info" in item:
            peer_info = item.get("peer-info")
            if type(peer_info) != dict or not all(
                isinstance(key, str) and isinstance(value, str) for key, value in peer_info.items()
            ):
                return False
        if "mtu" in item:
            if not ensure_integer(item, "mtu") or item["mtu"] < 0:
                return False
        if not ensure_bool(item, "remote-dns-resolve"):
            return False
        for field in ("username", "password"):
            if field in item:
                value = item.get(field)
                if isinstance(value, bool) or not (isinstance(value, str) or utils.is_number(value)):
                    return False
                if isinstance(value, str):
                    item[field] = value.strip()
        if not _verify_ip_stack(item):
            return False
        has_cert_fields = "cert" in item or "key" in item
        if has_cert_fields:
            if not _is_pem_certificate(item.get("cert")) or not _is_pem_private_key(item.get("key")):
                return False
        has_user = bool(wrap(item.get("username", "")))
        return has_user or has_cert_fields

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
        if not _valid_ec_der_key(private_key, private=True) or not _valid_ec_der_key(public_key, private=False):
            return False
        item["private-key"] = wrap(private_key)
        item["public-key"] = wrap(public_key)
        if "network" in item:
            network = strict_str(item.get("network"), allow_none=True)
            if network is None:
                return False
        else:
            network = ""
        if network not in MASQUE_NETWORKS:
            return False
        if network:
            item["network"] = network
        else:
            item.pop("network", None)
        if not _validate_local_addresses(item, required=network != "h3-l4proxy"):
            return False
        if not _verify_ip_stack(item):
            return False
        if "handshake-timeout" in item:
            if not ensure_integer(item, "handshake-timeout") or item["handshake-timeout"] < 0:
                return False
        if "mtu" in item:
            if not ensure_integer(item, "mtu") or not 0 <= item["mtu"] <= 65535:
                return False
        if "cwnd" in item:
            if not ensure_integer(item, "cwnd") or item["cwnd"] < 0:
                return False
        if not verify_congestion_controller(item) or not verify_bbr_profile(item):
            return False
        if not ensure_bool(item, "remote-dns-resolve"):
            return False
        for field in ("uri", "name-cert-verify"):
            if field in item and not isinstance(item[field], str):
                return False
        if "dns" in item:
            dns = item.get("dns")
            if not isinstance(dns, list) or not all(isinstance(part, str) and part.strip() for part in dns):
                return False
            item["dns"] = [part.strip() for part in dns]
        return True

    def auth_field(self, item: dict[str, object]) -> str | None:
        return None

    def duplicate_key(self, item: dict[str, object]) -> tuple[str, object]:
        return (self.type_name, item.get("private-key", ""), item.get("public-key", ""))
