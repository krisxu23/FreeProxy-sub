# -*- coding: utf-8 -*-

from .anytls import AnyTLSVerifier
from .base import proxy_exists, register, verify
from .builtin import DirectVerifier, DnsVerifier, RejectVerifier, RematchVerifier
from .common import QuotedStr, endpoint_key, quoted_scalar
from .hysteria import Hysteria2Verifier, HysteriaVerifier
from .http import HttpVerifier, Socks5Verifier
from .mieru import MieruVerifier
from .overlay import EasyTierVerifier, TailscaleVerifier, ZeroTierVerifier
from .quic import ShadowQuicVerifier, TuicVerifier
from .shadowsocks import ShadowsocksRVerifier, ShadowsocksVerifier
from .snell import SnellVerifier
from .ssh import SshVerifier
from .sudoku import SudokuVerifier
from .trojan import TrojanVerifier
from .tunnel import GostRelayVerifier, TrustTunnelVerifier
from .vless import VlessVerifier
from .vmess import VmessVerifier
from .vpn import MasqueVerifier, OpenVPNVerifier, WireGuardVerifier

register(
    ShadowsocksVerifier(),
    ShadowsocksRVerifier(),
    SnellVerifier(),
    VmessVerifier(),
    VlessVerifier(),
    TrojanVerifier(),
    HttpVerifier(),
    Socks5Verifier(),
    AnyTLSVerifier(),
    HysteriaVerifier(),
    Hysteria2Verifier(),
    TuicVerifier(),
    ShadowQuicVerifier(),
    SshVerifier(),
    MieruVerifier(),
    SudokuVerifier(),
    TrustTunnelVerifier(),
    GostRelayVerifier(),
    WireGuardVerifier(),
    OpenVPNVerifier(),
    MasqueVerifier(),
    EasyTierVerifier(),
    TailscaleVerifier(),
    ZeroTierVerifier(),
    DirectVerifier(),
    DnsVerifier(),
    RejectVerifier(),
    RematchVerifier(),
)

__all__ = ["QuotedStr", "endpoint_key", "proxy_exists", "quoted_scalar", "verify"]
