# -*- coding: utf-8 -*-

from __future__ import annotations

import os
import re

from .base import OutboundVerifier, VerifyContext
from .common import ensure_bool, ensure_integer, wrap
from .vpn import _verify_ip_stack


class EasyTierVerifier(OutboundVerifier):
    type_name = "easytier"
    mihomo_only = True
    require_server = False
    require_port = False

    def verify_fields(self, item: dict[str, object], ctx: VerifyContext) -> bool:
        if "network-name" in item and not isinstance(item.get("network-name"), str):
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
        return bool(peers or listeners)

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
        if "advertise-tags" in item:
            tags = item.get("advertise-tags")
            if not isinstance(tags, list) or not all(
                isinstance(tag, str) and re.fullmatch(r"tag:[A-Za-z0-9][A-Za-z0-9-]*", tag.strip())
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
        item["network"] = network.lower()
        if "identity-secret" in item:
            secret = item.get("identity-secret")
            if not isinstance(secret, str) or not re.fullmatch(r"[0-9a-fA-F]{128}", secret.strip()):
                return False
            item["identity-secret"] = secret.strip()
        if "mtu" in item:
            if not ensure_integer(item, "mtu") or (item["mtu"] != 0 and not 1280 <= item["mtu"] <= 65535):
                return False
        if "physical-mtu" in item:
            if not ensure_integer(item, "physical-mtu") or (
                item["physical-mtu"] != 0 and not 576 <= item["physical-mtu"] <= 65535
            ):
                return False
        if "planet" in item:
            planet = item.get("planet")
            if not isinstance(planet, str):
                return False
            planet = planet.strip()
            if planet:
                if not os.path.isfile(planet) or os.path.getsize(planet) <= 0:
                    return False
                item["planet"] = planet
            else:
                item.pop("planet", None)
        if "orbit" in item:
            orbit = item.get("orbit")
            if not isinstance(orbit, list):
                return False
            normalized = []
            for entry in orbit:
                if type(entry) != dict:
                    return False
                world = entry.get("world")
                seed = entry.get("seed")
                if not isinstance(world, str) or not re.fullmatch(r"[0-9a-fA-F]{16}", world.strip()):
                    return False
                if not isinstance(seed, str) or not re.fullmatch(r"[0-9a-fA-F]{10}", seed.strip()):
                    return False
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
        if "remote-trace-target" in item:
            target = item.get("remote-trace-target")
            if not isinstance(target, str):
                return False
            target = target.strip()
            if target:
                if not re.fullmatch(r"[0-9]{10}", target):
                    return False
                item["remote-trace-target"] = target
            else:
                item.pop("remote-trace-target", None)
        if "remote-trace-level" in item:
            if not ensure_integer(item, "remote-trace-level") or not 0 <= item["remote-trace-level"] <= 4:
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
        for field in ("primary-port", "secondary-port"):
            if field in item:
                if not ensure_integer(item, field) or not 0 <= item[field] <= 65535:
                    return False
        return True

    def auth_field(self, item: dict[str, object]) -> str | None:
        return None

    def duplicate_key(self, item: dict[str, object]) -> tuple[str, object]:
        return (self.type_name, item.get("network", ""), item.get("identity-secret", ""))
