# -*- coding: utf-8 -*-

from __future__ import annotations

import base64
import re

import utils
from .common import QuotedStr, wrap


def verify_reality_public_key(public_key: str) -> bool:
    # mihomo uses base64.RawURLEncoding and requires 32 bytes
    public_key = utils.trim(public_key)
    if not public_key or not re.fullmatch(r"[A-Za-z0-9_-]+", public_key):
        return False

    try:
        decoded = base64.urlsafe_b64decode(public_key + "=" * (-len(public_key) % 4))
    except Exception:
        return False

    if len(decoded) != 32:
        return False

    canonical = base64.urlsafe_b64encode(decoded).decode("utf-8").rstrip("=")
    return canonical == public_key


def verify_reality_opts(item: dict[str, object], required: bool = False) -> bool:
    if "reality-opts" not in item:
        return not required

    reality_opts = item.get("reality-opts", {})
    if reality_opts is None or reality_opts == {}:
        item.pop("reality-opts", None)
        return not required
    if type(reality_opts) != dict:
        return False
    if "public-key" not in reality_opts or reality_opts.get("public-key") in ("", None):
        item.pop("reality-opts", None)
        return not required
    if type(reality_opts["public-key"]) != str:
        return False

    content = utils.trim(reality_opts["public-key"])
    if not content:
        item.pop("reality-opts", None)
        return not required
    if not verify_reality_public_key(content):
        return False
    reality_opts["public-key"] = content
    if "support-x25519mlkem768" in reality_opts and type(reality_opts["support-x25519mlkem768"]) != bool:
        return False

    if "short-id" not in reality_opts:
        return True

    short_id = reality_opts["short-id"]
    if type(short_id) != str:
        if utils.is_number(short_id):
            short_id = str(short_id)
        else:
            return False

    if short_id:
        if not re.fullmatch(r"[0-9a-fA-F]*", short_id) or len(short_id) % 2 != 0:
            return False
        try:
            sib = bytes.fromhex(short_id)
            if len(sib) > 8:
                return False
        except ValueError:
            return False

    reality_opts["short-id"] = QuotedStr(short_id)
    return True


def _verify_opt_extra_fields(opts: dict[str, object]) -> bool:
    if "skip-cert-verify" in opts and type(opts["skip-cert-verify"]) != bool:
        return False
    if "alpn" in opts:
        alpn = opts.get("alpn")
        if type(alpn) != list:
            return False
        if not all(isinstance(part, str) and part.strip() for part in alpn):
            return False
        opts["alpn"] = [part.strip() for part in alpn]
    for key in ("fingerprint", "sni", "servername"):
        if key in opts:
            value = opts.get(key)
            if not isinstance(value, str) or not value.strip():
                return False
            opts[key] = value.strip()
    return True


def verify_optional_str_dict(item: dict[str, object], field: str, required_keys: tuple[str, ...] = ()) -> bool:
    if field not in item:
        return True
    opts = item.get(field)
    if type(opts) != dict:
        return False
    if not required_keys:
        if not opts:
            return False
        for key, value in list(opts.items()):
            if not isinstance(value, str) or not value.strip():
                return False
            opts[key] = value.strip()
        return _verify_opt_extra_fields(opts)
    for key in required_keys:
        if key not in opts:
            return False
        value = opts.get(key)
        if key == "version":
            if isinstance(value, bool) or value is None:
                return False
            if isinstance(value, int):
                version = value
            elif isinstance(value, str) and value.strip().isascii() and value.strip().isdigit():
                version = int(value.strip())
            else:
                return False
            if not 1 <= version <= 3:
                return False
            opts[key] = version
            continue
        if not isinstance(value, str) or not value.strip():
            return False
        opts[key] = value.strip()
    return _verify_opt_extra_fields(opts)


def _verify_optional_str_field(opts: dict[str, object], key: str, required: bool = False) -> bool:
    if key not in opts:
        return not required
    value = opts.get(key)
    if not isinstance(value, str) or not value.strip():
        return False
    opts[key] = value.strip()
    return True


def verify_shadow_tls_opts(item: dict[str, object], field: str = "shadow-tls-opts") -> bool:
    if field not in item:
        return True
    opts = item.get(field)
    if type(opts) != dict:
        return False
    if not opts:
        item.pop(field, None)
        return True
    if not _verify_optional_str_field(opts, "password", required=True):
        return False
    if "host" in opts and not _verify_optional_str_field(opts, "host"):
        return False
    version = opts.get("version")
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
    opts["version"] = version_value
    return _verify_opt_extra_fields(opts)


def verify_restls_opts(item: dict[str, object], field: str = "restls-opts") -> bool:
    if field not in item:
        return True
    opts = item.get(field)
    if type(opts) != dict:
        return False
    if not opts:
        item.pop(field, None)
        return True
    if not _verify_optional_str_field(opts, "password", required=True):
        return False
    for key in ("host", "version-hint", "restls-script"):
        if key in opts and not _verify_optional_str_field(opts, key):
            return False
    return _verify_opt_extra_fields(opts)


def verify_jls_opts(item: dict[str, object], field: str = "jls-opts") -> bool:
    if field not in item:
        return True
    opts = item.get(field)
    if type(opts) != dict or not opts:
        return False
    for key in ("username", "password"):
        if not _verify_optional_str_field(opts, key, required=True):
            return False
    if "host" in opts and not _verify_optional_str_field(opts, "host"):
        return False
    return _verify_opt_extra_fields(opts)


def verify_tlsmirror_opts(item: dict[str, object], field: str = "tlsmirror-opts") -> bool:
    if field not in item:
        return True
    opts = item.get(field)
    if type(opts) != dict:
        return False
    if not opts:
        item.pop(field, None)
        return True
    for key in ("primary-key", "primary-key-id"):
        if key in opts and type(opts[key]) != str:
            return False
    return True


def verify_tls_string_fields(item: dict[str, object], fields: tuple[str, ...]) -> bool:
    for field in fields:
        if field in item and type(item[field]) != str:
            return False
    return True


def verify_security_modes(item: dict[str, object], require_tls: bool = False) -> bool:
    if not verify_shadow_tls_opts(item):
        return False
    if not verify_restls_opts(item):
        return False
    if not verify_jls_opts(item):
        return False
    if not verify_tlsmirror_opts(item):
        return False
    active = sum(
        1
        for field in ("reality-opts", "shadow-tls-opts", "restls-opts", "jls-opts", "tlsmirror-opts")
        if field in item
    )
    if active > 1:
        return False
    if require_tls and active and item.get("tls") is not True:
        return False
    return True
