# -*- coding: utf-8 -*-

from __future__ import annotations

import os
import re

from .base import OutboundVerifier, VerifyContext
from .common import ensure_bool, ensure_integer, ensure_str, wrap
from .vpn import _verify_ip_stack


def _is_safe_relative_path(value: object) -> bool:
    if not isinstance(value, str):
        return False
    text = value.strip()
    if not text or os.path.isabs(text):
        return False
    if "\\" in text or ":" in text or text.startswith("/"):
        return False
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        return False
    parts = [part for part in text.split("/") if part not in ("", ".")]
    return bool(parts) and all(part != ".." for part in parts)


def _valid_zt_address(value: object) -> bool:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-fA-F]{10}", value):
        return False
    number = int(value, 16)
    return number != 0 and (number >> 32) != 0xFF


def _verify_str_list(item: dict[str, object], field: str) -> bool:
    if field not in item:
        return True
    values = item.get(field)
    if not isinstance(values, list) or not all(isinstance(part, str) and part.strip() for part in values):
        return False
    item[field] = [part.strip() for part in values]
    return True


class EasyTierVerifier(OutboundVerifier):
    type_name = "easytier"
    mihomo_only = True
    require_server = False
    require_port = False

    def verify_fields(self, item: dict[str, object], ctx: VerifyContext) -> bool:
        for field in (
            "network-name",
            "network-secret",
            "hostname",
            "ipv4",
            "instance-name",
            "state-dir",
            "encryption-algorithm",
            "tld-dns-zone",
            "local-private-key",
            "local-public-key",
        ):
            if not ensure_str(item, field):
                return False
        if "state-dir" in item and not _is_safe_relative_path(item.get("state-dir")):
            return False
        for field in (
            "dhcp",
            "no-listener",
            "accept-dns",
            "enable-exit-node",
            "enable-encryption",
            "private-mode",
            "latency-first",
            "disable-p2p",
            "enable-kcp-proxy",
            "disable-kcp-input",
            "enable-quic-proxy",
            "disable-quic-input",
            "secure-mode",
        ):
            if not ensure_bool(item, field):
                return False
        if "mtu" in item:
            if not ensure_integer(item, "mtu") or not 0 <= item["mtu"] <= 65535:
                return False
        for field in ("mapped-listeners", "exit-nodes", "proxy-networks"):
            if not _verify_str_list(item, field):
                return False
        peers = item.get("peers")
        listeners = item.get("listeners")
        if peers is not None:
            if not isinstance(peers, list) or not all(isinstance(peer, str) and peer.strip() for peer in peers):
                return False
            item["peers"] = [peer.strip() for peer in peers]
        if listeners is not None:
            if not isinstance(listeners, list) or not all(
                isinstance(listener, str) and listener.strip() for listener in listeners
            ):
                return False
            item["listeners"] = [listener.strip() for listener in listeners]
        return True

    def auth_field(self, item: dict[str, object]) -> str | None:
        return None

    def duplicate_key(self, item: dict[str, object]) -> tuple[str, object]:
        return (self.type_name, item.get("network-name", ""), item.get("network-secret", ""))


class TailscaleVerifier(OutboundVerifier):
    type_name = "tailscale"
    mihomo_only = True
    require_server = False
    require_port = False

    def verify_fields(self, item: dict[str, object], ctx: VerifyContext) -> bool:
        for field in ("hostname", "auth-key", "control-url", "state-dir", "exit-node"):
            if not ensure_str(item, field):
                return False
        if "state-dir" in item and not _is_safe_relative_path(item.get("state-dir")):
            return False
        for field in ("ephemeral", "accept-routes", "exit-node-allow-lan-access"):
            if not ensure_bool(item, field):
                return False
        if "advertise-tags" in item:
            tags = item.get("advertise-tags")
            if not isinstance(tags, list) or not all(
                isinstance(tag, str) and re.fullmatch(r"tag:[A-Za-z][A-Za-z0-9-]*", tag.strip())
                for tag in tags
            ):
                return False
            item["advertise-tags"] = [tag.strip() for tag in tags]
        return True

    def auth_field(self, item: dict[str, object]) -> str | None:
        return None

    def duplicate_key(self, item: dict[str, object]) -> tuple[str, object]:
        return (self.type_name, item.get("auth-key", ""), item.get("hostname", ""), item.get("control-url", ""))


class ZeroTierVerifier(OutboundVerifier):
    type_name = "zerotier"
    mihomo_only = True
    require_server = False
    require_port = False

    def verify_fields(self, item: dict[str, object], ctx: VerifyContext) -> bool:
        network = item.get("network")
        if not isinstance(network, str) or not re.fullmatch(r"[0-9a-fA-F]{16}", network):
            return False
        network_value = int(network, 16)
        if network_value == 0:
            return False
        if network_value >> 56 != 0xFF:
            controller = (network_value >> 24) & 0xFFFFFFFFFF
            if controller == 0 or (controller >> 32) == 0xFF:
                return False
        item["network"] = network.lower()
        if "identity-secret" in item:
            secret = item.get("identity-secret")
            if not isinstance(secret, str):
                return False
            parts = secret.strip().split(":")
            if (
                len(parts) != 4
                or not _valid_zt_address(parts[0])
                or parts[1] != "0"
                or not re.fullmatch(r"[0-9a-fA-F]{128}", parts[2])
                or not re.fullmatch(r"[0-9a-fA-F]{128}", parts[3])
            ):
                return False
            item["identity-secret"] = secret.strip()
        if "mtu" in item:
            if not ensure_integer(item, "mtu") or (item["mtu"] != 0 and not 1280 <= item["mtu"] <= 10000):
                return False
        if "physical-mtu" in item:
            if not ensure_integer(item, "physical-mtu") or (
                item["physical-mtu"] != 0 and not 510 <= item["physical-mtu"] <= 10324
            ):
                return False
        if "planet" in item:
            planet = item.get("planet")
            if not isinstance(planet, str):
                return False
            planet = planet.strip()
            if planet:
                if not _is_safe_relative_path(planet):
                    return False
                base_dir = os.path.realpath(os.getcwd())
                try:
                    full_path = os.path.realpath(os.path.join(base_dir, planet))
                    if os.path.commonpath([base_dir, full_path]) != base_dir:
                        return False
                except (OSError, ValueError):
                    return False
                if not os.path.isfile(full_path) or os.path.getsize(full_path) <= 0:
                    return False
                item["planet"] = planet
            else:
                item.pop("planet", None)
        if "orbit" in item:
            orbit = item.get("orbit")
            if not isinstance(orbit, list):
                return False
            normalized = []
            seen_worlds = set()
            for entry in orbit:
                if type(entry) != dict:
                    return False
                world = entry.get("world")
                seed = entry.get("seed")
                if not isinstance(world, str) or not re.fullmatch(r"[0-9a-fA-F]{16}", world.strip()):
                    return False
                if world.strip() == "0" * 16:
                    return False
                if not isinstance(seed, str) or not _valid_zt_address(seed.strip()):
                    return False
                world_key = world.strip().lower()
                if world_key in seen_worlds:
                    return False
                seen_worlds.add(world_key)
                normalized.append({"world": world.strip(), "seed": seed.strip()})
            item["orbit"] = normalized
        if "tcp-fallback-mode" in item:
            mode = wrap(item.get("tcp-fallback-mode", "")).lower()
            if mode not in ("", "auto", "force", "disable"):
                return False
            if mode:
                item["tcp-fallback-mode"] = mode
            else:
                item.pop("tcp-fallback-mode", None)
        if "tcp-fallback-relay" in item:
            relay = item.get("tcp-fallback-relay")
            if not isinstance(relay, str):
                return False
            relay = relay.strip()
            if relay:
                match = re.fullmatch(r"(\[[0-9a-fA-F:]+\]|[^:\s]+):([0-9]+)", relay)
                if not match or not 1 <= int(match.group(2)) <= 65535:
                    return False
                item["tcp-fallback-relay"] = relay
            else:
                item.pop("tcp-fallback-relay", None)
        if "remote-trace-target" in item:
            target = item.get("remote-trace-target")
            if not isinstance(target, str):
                return False
            target = target.strip()
            if target:
                if not _valid_zt_address(target):
                    return False
                item["remote-trace-target"] = target
            else:
                item.pop("remote-trace-target", None)
        if "remote-trace-level" in item:
            if not ensure_integer(item, "remote-trace-level") or not 0 <= item["remote-trace-level"] <= 30:
                return False
        if "state-dir" in item:
            if not _is_safe_relative_path(item.get("state-dir")):
                return False
        if not _verify_ip_stack(item):
            return False
        for field in ("udp", "remote-dns-resolve", "low-bandwidth", "encrypted-hello"):
            if not ensure_bool(item, field):
                return False
        if "dns" in item:
            dns = item.get("dns")
            if not isinstance(dns, list) or not all(isinstance(part, str) and part.strip() for part in dns):
                return False
            item["dns"] = [part.strip() for part in dns]
        if "primary-port" in item:
            if not ensure_integer(item, "primary-port") or not 0 <= item["primary-port"] <= 65535:
                return False
        if "secondary-port" in item:
            if not ensure_integer(item, "secondary-port") or not -1 <= item["secondary-port"] <= 65535:
                return False
        if item.get("primary-port", 0) != 0 and item.get("primary-port") == item.get("secondary-port"):
            return False
        return True

    def auth_field(self, item: dict[str, object]) -> str | None:
        return None

    def duplicate_key(self, item: dict[str, object]) -> tuple[str, object]:
        return (self.type_name, item.get("network", ""), item.get("identity-secret", ""))
