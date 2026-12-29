# -*- coding: utf-8 -*-

from __future__ import annotations

import base64
import os
import re

from .base import OutboundVerifier, VerifyContext
from .common import quote_numeric_fields, wrap


_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN ([A-Z0-9 ]*PRIVATE KEY)-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END \1-----"
)


def _is_safe_relative_path(value: str) -> bool:
    text = value.strip()
    if not text or os.path.isabs(text):
        return False
    if "\\" in text or ":" in text or text.startswith("/"):
        return False
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        return False
    parts = [part for part in text.split("/") if part not in ("", ".")]
    return bool(parts) and all(part != ".." for part in parts)


def _read_der_tlv(data: bytes, pos: int) -> tuple[int, bytes, int] | None:
    if pos + 2 > len(data):
        return None
    tag = data[pos]
    pos += 1
    length = data[pos]
    pos += 1
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or count > 4 or pos + count > len(data):
            return None
        length = 0
        for byte in data[pos : pos + count]:
            length = (length << 8) | byte
        pos += count
    if length < 0 or pos + length > len(data):
        return None
    return tag, data[pos : pos + length], pos + length


def _der_items(data: bytes) -> list[tuple[int, bytes]] | None:
    items = []
    pos = 0
    while pos < len(data):
        parsed = _read_der_tlv(data, pos)
        if parsed is None:
            return None
        tag, value, next_pos = parsed
        if next_pos <= pos:
            return None
        items.append((tag, value))
        pos = next_pos
    return items


def _read_ssh_string(data: bytes, pos: int) -> tuple[bytes, int] | None:
    if pos + 4 > len(data):
        return None
    length = int.from_bytes(data[pos : pos + 4], "big")
    pos += 4
    if pos + length > len(data):
        return None
    return data[pos : pos + length], pos + length


def _valid_openssh_private_key(raw: bytes) -> bool:
    if not raw.startswith(b"openssh-key-v1\x00"):
        return False
    pos = 15
    fields = []
    for _ in range(3):
        parsed = _read_ssh_string(raw, pos)
        if parsed is None:
            return False
        value, pos = parsed
        fields.append(value)
    cipher, kdf, _kdfopts = fields
    if pos + 4 > len(raw):
        return False
    nkeys = int.from_bytes(raw[pos : pos + 4], "big")
    pos += 4
    if nkeys <= 0 or nkeys > 1024:
        return False
    for _ in range(nkeys):
        parsed = _read_ssh_string(raw, pos)
        if parsed is None:
            return False
        pubkey, pos = parsed
        if len(pubkey) < 4:
            return False
    parsed = _read_ssh_string(raw, pos)
    if parsed is None:
        return False
    private_section, pos = parsed
    if pos != len(raw) or len(private_section) < 8:
        return False
    if cipher == b"none":
        if kdf != b"none":
            return False
        if private_section[0:4] != private_section[4:8]:
            return False
    return True


def _valid_pem_private_key(text: str) -> bool:
    match = _PEM_PRIVATE_KEY_RE.search(text)
    if not match:
        return False
    label = match.group(1).strip()
    body = re.sub(r"\s+", "", match.group(2))
    try:
        raw = base64.b64decode(body, validate=True)
    except Exception:
        return False
    if not raw:
        return False
    if label == "OPENSSH PRIVATE KEY":
        return _valid_openssh_private_key(raw)
    items = _der_items(raw)
    if not items:
        return False
    if label == "RSA PRIVATE KEY":
        return len(items) == 9 and all(tag == 0x02 for tag, _ in items)
    if label == "EC PRIVATE KEY":
        return (
            len(items) >= 2
            and items[0][0] == 0x02
            and items[1][0] == 0x04
            and len(items[1][1]) > 0
            and all(tag in (0xA0, 0xA1) for tag, _ in items[2:])
        )
    if label == "PRIVATE KEY":
        return (
            len(items) >= 3
            and items[0][0] == 0x02
            and items[1][0] == 0x30
            and items[2][0] == 0x04
            and len(items[2][1]) > 0
        )
    if label == "ENCRYPTED PRIVATE KEY":
        return len(items) == 2 and items[0][0] == 0x30 and items[1][0] == 0x04 and len(items[1][1]) > 0
    return False


def _valid_private_key(value: object) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    text = value.strip()
    if text.startswith("-----BEGIN "):
        return _valid_pem_private_key(text)
    if not _is_safe_relative_path(text):
        return False
    base_dir = os.path.realpath(os.getcwd())
    try:
        full_path = os.path.realpath(os.path.join(base_dir, text))
        if os.path.commonpath([base_dir, full_path]) != base_dir or not os.path.isfile(full_path):
            return False
    except (OSError, ValueError):
        return False
    try:
        with open(full_path, "r", encoding="utf8", errors="ignore") as f:
            content = f.read(8192)
    except OSError:
        return False
    return _valid_pem_private_key(content)


def _valid_authorized_key(value: object) -> bool:
    if not isinstance(value, str):
        return False
    parts = value.strip().split()
    if len(parts) < 2:
        return False
    if not re.fullmatch(r"(?:ssh-|ecdsa-|sk-)[A-Za-z0-9@._-]+", parts[0]):
        return False
    try:
        raw = base64.b64decode(parts[1] + "=" * (-len(parts[1]) % 4), validate=True)
    except Exception:
        return False
    parsed = _read_ssh_string(raw, 0)
    if parsed is None:
        return False
    key_type, pos = parsed
    if key_type != parts[0].encode("ascii", "ignore"):
        return False
    if parts[0] == "ssh-ed25519":
        parsed = _read_ssh_string(raw, pos)
        return parsed is not None and len(parsed[0]) == 32 and parsed[1] == len(raw)
    if parts[0] == "ssh-rsa":
        for _ in range(2):
            parsed = _read_ssh_string(raw, pos)
            if parsed is None or not parsed[0]:
                return False
            _, pos = parsed
        return pos == len(raw)
    if parts[0] == "ssh-dss":
        for _ in range(4):
            parsed = _read_ssh_string(raw, pos)
            if parsed is None or not parsed[0]:
                return False
            _, pos = parsed
        return pos == len(raw)
    curve_sizes = {
        "ecdsa-sha2-nistp256": ("nistp256", 64),
        "ecdsa-sha2-nistp384": ("nistp384", 96),
        "ecdsa-sha2-nistp521": ("nistp521", 132),
    }
    if parts[0] in curve_sizes:
        curve, point_size = curve_sizes[parts[0]]
        parsed_curve = _read_ssh_string(raw, pos)
        if parsed_curve is None or parsed_curve[0] != curve.encode():
            return False
        pos = parsed_curve[1]
        parsed_point = _read_ssh_string(raw, pos)
        if parsed_point is None:
            return False
        point = parsed_point[0]
        return len(point) == point_size + 1 and point[0] == 0x04 and parsed_point[1] == len(raw)
    if parts[0].startswith("sk-ssh-ed25519@"):
        for expected_len in (32, None):
            parsed = _read_ssh_string(raw, pos)
            if parsed is None:
                return False
            if expected_len is not None and len(parsed[0]) != expected_len:
                return False
            if expected_len is None and not parsed[0]:
                return False
            pos = parsed[1]
        return pos == len(raw)
    if parts[0].startswith("sk-ecdsa-sha2-nistp256@"):
        parsed_curve = _read_ssh_string(raw, pos)
        if parsed_curve is None or parsed_curve[0] != b"nistp256":
            return False
        pos = parsed_curve[1]
        parsed_point = _read_ssh_string(raw, pos)
        if parsed_point is None:
            return False
        point = parsed_point[0]
        if len(point) != 65 or point[0] != 0x04:
            return False
        pos = parsed_point[1]
        parsed_app = _read_ssh_string(raw, pos)
        return parsed_app is not None and bool(parsed_app[0]) and parsed_app[1] == len(raw)
    return pos < len(raw)


class SshVerifier(OutboundVerifier):
    type_name = "ssh"
    mihomo_only = True

    def verify_fields(self, item: dict[str, object], ctx: VerifyContext) -> bool:
        if not wrap(item.get("username", "")):
            return False
        quote_numeric_fields(item, ("username",))
        if "private_key" in item:
            if "private-key" not in item or not wrap(item.get("private-key", "")):
                item["private-key"] = item.get("private_key")
            item.pop("private_key", None)
        for field in ("password", "private-key", "private-key-passphrase"):
            if field in item and type(item[field]) != str:
                return False
        has_password = bool(wrap(item.get("password", "")))
        private_key = item.get("private-key")
        has_key = bool(wrap(private_key))
        if has_key and not _valid_private_key(private_key):
            return False
        if "host-key" in item:
            host_keys = item.get("host-key")
            if not isinstance(host_keys, list) or not all(_valid_authorized_key(key) for key in host_keys):
                return False
            item["host-key"] = [key.strip() for key in host_keys]
        if "host-key-algorithms" in item:
            algorithms = item.get("host-key-algorithms")
            if not isinstance(algorithms, list) or not all(isinstance(part, str) and part.strip() for part in algorithms):
                return False
            item["host-key-algorithms"] = [part.strip() for part in algorithms]
        return has_password or has_key

    def auth_field(self, item: dict[str, object]) -> str | None:
        if wrap(item.get("password", "")):
            return "password"
        return None

    def duplicate_key(self, item: dict[str, object]) -> tuple[str, object]:
        return (
            self.type_name,
            item.get("username", ""),
            item.get("password", ""),
            item.get("private-key", ""),
        )
