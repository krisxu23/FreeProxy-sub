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
    password = opts.get("password", "")
    if "password" in opts and not isinstance(password, str):
        return False
    password = password.strip() if isinstance(password, str) else ""
    version = opts.get("version", 0)
    if "version" in opts:
        if isinstance(version, bool):
            return False
        if isinstance(version, int):
            version_value = version
        elif isinstance(version, str) and version.strip().isascii() and version.strip().isdigit():
            version_value = int(version.strip())
        else:
            return False
    else:
        version_value = 0
    if password == "" and version_value == 0:
        item.pop(field, None)
        return True
    # R4-06: 显式给出空白密码 (strip 后为空) 时拒绝该安全层, 不产出空密码节点;
    # 未给出密码但显式声明 version 时仍按既有语义放行 (与 test_free70 预期一致)
    if password == "" and "password" in opts:
        return False
    if version_value == 0:
        version_value = 2
    if not 1 <= version_value <= 3:
        return False
    opts["version"] = version_value
    if "password" in opts:
        opts["password"] = password
    if "host" in opts and not _verify_optional_str_field(opts, "host"):
        return False
    return _verify_opt_extra_fields(opts)


def verify_restls_opts(item: dict[str, object], field: str = "restls-opts") -> bool:
    if field not in item:
        return True
    opts = item.get(field)
    if type(opts) != dict:
        return False
    values = {}
    for key in ("password", "version-hint", "restls-script"):
        if key in opts:
            value = opts[key]
            if not isinstance(value, str):
                return False
            values[key] = value.strip()
        else:
            values[key] = ""
    if values["password"] == "" and values["version-hint"] == "" and values["restls-script"] == "":
        item.pop(field, None)
        return True
    if not values["password"]:
        return False
    for key in ("password", "version-hint", "restls-script"):
        if key in opts:
            if not values[key]:
                return False
            opts[key] = values[key]
    if "host" in opts and not _verify_optional_str_field(opts, "host"):
        return False
    return _verify_opt_extra_fields(opts)


def verify_jls_opts(item: dict[str, object], field: str = "jls-opts") -> bool:
    if field not in item:
        return True
    opts = item.get(field)
    if type(opts) != dict:
        return False
    if "username" not in opts or "password" not in opts:
        return False
    username = opts.get("username")
    password = opts.get("password")
    if not isinstance(username, str) or not isinstance(password, str):
        return False
    if username == "" and password == "":
        item.pop(field, None)
        return True
    if not username.strip() or not password.strip():
        return False
    opts["username"] = username.strip()
    opts["password"] = password.strip()
    if "host" in opts and not _verify_optional_str_field(opts, "host"):
        return False
    return _verify_opt_extra_fields(opts)


def _tlsmirror_uint(value: object, max_value: int) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if 0 <= value <= max_value else None
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")) or not value.is_integer():
            return None
        number = int(value)
        return number if 0 <= number <= max_value else None
    if isinstance(value, str):
        text = value.strip()
        if not text or not text.isascii() or not text.isdigit():
            return None
        number = int(text)
        return number if 0 <= number <= max_value else None
    return None


def _tlsmirror_int(value: object, min_value: int, max_value: int) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if min_value <= value <= max_value else None
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")) or not value.is_integer():
            return None
        number = int(value)
        return number if min_value <= number <= max_value else None
    if isinstance(value, str):
        text = value.strip()
        if not text or not text.isascii():
            return None
        try:
            number = int(text)
        except ValueError:
            return None
        return number if min_value <= number <= max_value else None
    return None


def _verify_tlsmirror_time_spec(value: object) -> bool:
    if type(value) != dict:
        return False
    for key in ("base-nanoseconds", "uniform-random-multiplier-nanoseconds"):
        if key in value:
            number = _tlsmirror_uint(value[key], 2**64 - 1)
            if number is None:
                return False
            value[key] = number
    return True


def _verify_tlsmirror_traffic_step(step: object) -> bool:
    if type(step) != dict:
        return False
    for key in ("name", "host", "path", "method"):
        if key in step and type(step[key]) != str:
            return False
    for key in ("connection-ready", "connection-recall-exit", "h2-do-not-wait-for-download-finish"):
        if key in step and type(step[key]) != bool:
            return False
    if "wait-time" in step and not _verify_tlsmirror_time_spec(step["wait-time"]):
        return False
    if "headers" in step:
        headers = step["headers"]
        if not isinstance(headers, list):
            return False
        for header in headers:
            if type(header) != dict:
                return False
            for key in ("name", "value"):
                if key in header and type(header[key]) != str:
                    return False
            if "values" in header:
                values = header["values"]
                if not isinstance(values, list) or not all(isinstance(part, str) for part in values):
                    return False
    if "next-step" in step:
        candidates = step["next-step"]
        if not isinstance(candidates, list):
            return False
        for candidate in candidates:
            if type(candidate) != dict:
                return False
            if "weight" in candidate:
                weight = _tlsmirror_int(candidate["weight"], -(2**31), 2**31 - 1)
                if weight is None:
                    return False
                candidate["weight"] = weight
            if "goto-location" in candidate:
                location = _tlsmirror_int(candidate["goto-location"], -(2**63), 2**63 - 1)
                if location is None:
                    return False
                candidate["goto-location"] = location
    return True


def verify_tlsmirror_opts(item: dict[str, object], field: str = "tlsmirror-opts") -> bool:
    if field not in item:
        return True
    opts = item.get(field)
    if type(opts) != dict:
        return False
    if not opts:
        item.pop(field, None)
        return True
    primary_key = opts.get("primary-key")
    if primary_key is None or (isinstance(primary_key, str) and not primary_key.strip()):
        item.pop(field, None)
        return True
    if not isinstance(primary_key, str):
        return False
    primary_key = primary_key.strip()
    try:
        raw_key = base64.b64decode(primary_key, validate=True)
    except Exception:
        return False
    if len(raw_key) != 32:
        return False
    if base64.b64encode(raw_key).decode("utf-8") != primary_key:
        return False
    opts["primary-key"] = primary_key
    if "explicit-nonce-ciphersuites" in opts:
        suites = opts["explicit-nonce-ciphersuites"]
        if not isinstance(suites, list):
            return False
        normalized = []
        for suite in suites:
            number = _tlsmirror_uint(suite, 65535)
            if number is None:
                return False
            normalized.append(number)
        opts["explicit-nonce-ciphersuites"] = normalized
    if "defer-instance-derived-write-time" in opts:
        if not _verify_tlsmirror_time_spec(opts["defer-instance-derived-write-time"]):
            return False
    if "transport-layer-padding" in opts:
        padding = opts["transport-layer-padding"]
        if type(padding) != dict:
            return False
        if "enabled" in padding and type(padding["enabled"]) != bool:
            return False
    if "connection-enrolment" in opts:
        enrolment = opts["connection-enrolment"]
        if type(enrolment) != dict:
            return False
        for key in ("primary-ingress-outbound", "primary-egress-outbound"):
            if key in enrolment and type(enrolment[key]) != str:
                return False
    if "embedded-traffic-generator" in opts:
        generator = opts["embedded-traffic-generator"]
        if type(generator) != dict:
            return False
        if "steps" in generator:
            steps = generator["steps"]
            if not isinstance(steps, list) or not all(_verify_tlsmirror_traffic_step(step) for step in steps):
                return False
    if "sequence-watermarking-enabled" in opts and type(opts["sequence-watermarking-enabled"]) != bool:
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
