# -*- coding: utf-8 -*-

from __future__ import annotations

import base64
import os
import re

from .base import OutboundVerifier, VerifyContext
from .common import quote_numeric_fields, wrap


_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----\s*[A-Za-z0-9+/=\s]+?\s*-----END [A-Z0-9 ]*PRIVATE KEY-----"
)


def _valid_private_key(value: object) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    text = value.strip()
    if "PRIVATE KEY" in text:
        return bool(_PEM_PRIVATE_KEY_RE.search(text))
    if not os.path.isfile(text):
        return False
    try:
        with open(text, "r", encoding="utf8", errors="ignore") as f:
            content = f.read(8192)
    except OSError:
        return False
    return bool(_PEM_PRIVATE_KEY_RE.search(content))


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
    return bool(raw)


class SshVerifier(OutboundVerifier):
    type_name = "ssh"
    mihomo_only = True

    def verify_fields(self, item: dict[str, object], ctx: VerifyContext) -> bool:
        if not wrap(item.get("username", "")):
            return False
        quote_numeric_fields(item, ("username",))
        item.pop("private_key", None)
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
