import ipaddress
import re
import socket
import threading
import urllib.parse

IP_MIDDLE_OCTET = r"(?:\.(?:1?\d{1,2}|2[0-4]\d|25[0-5]))"
IP_LAST_OCTET = r"(?:\.(?:0|[1-9]\d?|1\d\d|2[0-4]\d|25[0-5]))"

# copy from https://github.com/python-validators/validators/blob/master/validators/url.py

REGEX = re.compile(  # noqa: W605
    r"^"
    # protocol identifier
    r"(?:(?:https?|ftp)://)"
    # user:pass authentication
    r"(?:[-a-z\u00a1-\uffff0-9._~%!$&'()*+,;=:]+" r"(?::[-a-z0-9._~%!$&'()*+,;=:]*)?@)?" r"(?:" r"(?P<private_ip>"
    # IP address exclusion
    # private & local networks
    r"(?:(?:10|127)" + IP_MIDDLE_OCTET + r"{2}" + IP_LAST_OCTET + r")|"
    r"(?:(?:169\.254|192\.168)" + IP_MIDDLE_OCTET + IP_LAST_OCTET + r")|"
    r"(?:172\.(?:1[6-9]|2\d|3[0-1])" + IP_MIDDLE_OCTET + IP_LAST_OCTET + r"))"
    r"|"
    # private & local hosts
    r"(?P<private_host>" r"(?:localhost))" r"|"
    # IP address dotted notation octets
    # excludes loopback network 0.0.0.0
    # excludes reserved space >= 224.0.0.0
    # excludes network & broadcast addresses
    # (first & last IP address of each class)
    r"(?P<public_ip>"
    r"(?:[1-9]\d?|1\d\d|2[01]\d|22[0-3])"
    r"" + IP_MIDDLE_OCTET + r"{2}"
    r"" + IP_LAST_OCTET + r")"
    r"|"
    # IPv6 RegEx from https://stackoverflow.com/a/17871737
    r"\[("
    # 1:2:3:4:5:6:7:8
    r"([0-9a-fA-F]{1,4}:){7,7}[0-9a-fA-F]{1,4}|"
    # 1::                              1:2:3:4:5:6:7::
    r"([0-9a-fA-F]{1,4}:){1,7}:|"
    # 1::8             1:2:3:4:5:6::8  1:2:3:4:5:6::8
    r"([0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|"
    # 1::7:8           1:2:3:4:5::7:8  1:2:3:4:5::8
    r"([0-9a-fA-F]{1,4}:){1,5}(:[0-9a-fA-F]{1,4}){1,2}|"
    # 1::6:7:8         1:2:3:4::6:7:8  1:2:3:4::8
    r"([0-9a-fA-F]{1,4}:){1,4}(:[0-9a-fA-F]{1,4}){1,3}|"
    # 1::5:6:7:8       1:2:3::5:6:7:8  1:2:3::8
    r"([0-9a-fA-F]{1,4}:){1,3}(:[0-9a-fA-F]{1,4}){1,4}|"
    # 1::4:5:6:7:8     1:2::4:5:6:7:8  1:2::8
    r"([0-9a-fA-F]{1,4}:){1,2}(:[0-9a-fA-F]{1,4}){1,5}|"
    # 1::3:4:5:6:7:8   1::3:4:5:6:7:8  1::8
    r"[0-9a-fA-F]{1,4}:((:[0-9a-fA-F]{1,4}){1,6})|"
    # ::2:3:4:5:6:7:8  ::2:3:4:5:6:7:8 ::8       ::
    r":((:[0-9a-fA-F]{1,4}){1,7}|:)|"
    # fe80::7:8%eth0   fe80::7:8%1
    # (link-local IPv6 addresses with zone index)
    r"fe80:(:[0-9a-fA-F]{0,4}){0,4}%[0-9a-zA-Z]{1,}|"
    r"::(ffff(:0{1,4}){0,1}:){0,1}"
    r"((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3,3}"
    # ::255.255.255.255   ::ffff:255.255.255.255  ::ffff:0:255.255.255.255
    # (IPv4-mapped IPv6 addresses and IPv4-translated addresses)
    r"(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])|"
    r"([0-9a-fA-F]{1,4}:){1,4}:"
    r"((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3,3}"
    # 2001:db8:3:4::192.0.2.33  64:ff9b::192.0.2.33
    # (IPv4-Embedded IPv6 Address)
    r"(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])" r")\]|"
    # host name
    r"(?:(?:(?:xn--[-]{0,2})|[a-z\u00a1-\uffff\U00010000-\U0010ffff0-9]-?)*"
    r"[a-z\u00a1-\uffff\U00010000-\U0010ffff0-9]+)"
    # domain name
    r"(?:\.(?:(?:xn--[-]{0,2})|[a-z\u00a1-\uffff\U00010000-\U0010ffff0-9]-?)*"
    r"[a-z\u00a1-\uffff\U00010000-\U0010ffff0-9]+)*"
    # TLD identifier
    r"(?:\.(?:(?:xn--[-]{0,2}[a-z\u00a1-\uffff\U00010000-\U0010ffff0-9]{2,})|"
    r"[a-z\u00a1-\uffff\U00010000-\U0010ffff]{2,}))"
    r")"
    # port number
    r"(?::\d{2,5})?"
    # resource path
    r"(?:/[-a-z\u00a1-\uffff\U00010000-\U0010ffff0-9._~%!$&'()*+,;=:@/]*)?"
    # query string
    r"(?:\?\S*)?"
    # fragment
    r"(?:#\S*)?" r"$",
    re.UNICODE | re.IGNORECASE,
)

PATTERN = REGEX
MAX_URL_LENGTH = 4096
MAX_HOST_LENGTH = 253


def _isurl_impl(url: str, allow_private: bool = False) -> bool:
    if not url or not isinstance(url, str) or len(url) > MAX_URL_LENGTH:
        return False
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError:
        return False
    if parsed.scheme.lower() not in ("http", "https"):
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    host = parsed.hostname or ""
    if not host or len(host) > MAX_HOST_LENGTH:
        return False

    m = PATTERN.match(url)
    if m is None:
        return False
    groups = m.groupdict()
    if not allow_private and (groups.get("private_ip") or groups.get("private_host")):
        return False
    # R5: 正则把 CGNAT/基准网段等归入 public_ip, 这里用统一判定再校验一次
    if groups.get("public_ip"):
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            return False
        return _is_public_ip_obj(ip)
    # 正则未命名 IPv6 分支: 私网/回环 IPv6 字面量不得当作合法 URL
    if ":" in host:
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            return False
        if not allow_private and not _is_public_ip_obj(ip):
            return False
    return True


def isurl(url: str) -> bool:
    return _isurl_impl(url, allow_private=False)


_BENCHMARK_NET_V4 = ipaddress.ip_network("198.18.0.0/15")
_CGNAT_NET_V4 = ipaddress.ip_network("100.64.0.0/10")
_MULTICAST_NET_V4 = ipaddress.ip_network("224.0.0.0/4")
_MULTICAST_NET_V6 = ipaddress.ip_network("ff00::/8")


def _is_public_ip_obj(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if isinstance(ip, ipaddress.IPv4Address) and (
        ip in _BENCHMARK_NET_V4 or ip in _CGNAT_NET_V4 or ip in _MULTICAST_NET_V4
    ):
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip in _MULTICAST_NET_V6:
        return False
    return not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
    )


DNS_TIMEOUT = 5.0
SAFE_PORTS = frozenset(range(1, 65536))
_LOCAL_CONTROLLER_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_RESOLVE_LOCAL = threading.local()


def _cache_resolved_addresses(url: str, addresses: list[str]) -> None:
    cache = getattr(_RESOLVE_LOCAL, "cache", None)
    if cache is None:
        cache = {}
        _RESOLVE_LOCAL.cache = cache
    if len(cache) >= 32:
        cache.clear()
    cache[url] = tuple(addresses)


def get_resolved_addresses(url: str) -> list[str] | None:
    cache = getattr(_RESOLVE_LOCAL, "cache", None)
    if not cache:
        return None
    addresses = cache.get(url)
    return list(addresses) if addresses is not None else None


def is_allowed_ip(address: str, allow_local_controller: bool = False) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    if _is_public_ip_obj(ip):
        return True
    return bool(allow_local_controller and ip.is_loopback)


def _resolve_host(host: str, port: int, timeout: float = DNS_TIMEOUT) -> list[str] | None:
    """Resolve host with a bounded wait; return None on failure/timeout (transient DNS error)."""
    result: list[str] = []
    error: list[BaseException] = []

    def _worker() -> None:
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            result.extend(str(info[4][0]) for info in infos)
        except BaseException as exc:  # noqa: BLE001 - propagate to caller via error list
            error.append(exc)

    thread = threading.Thread(target=_worker, daemon=True)
    thread.start()
    thread.join(timeout)
    if thread.is_alive() or error or not result:
        return None
    return result


def resolve_safe_addresses(url: str, allow_local_controller: bool = False) -> tuple[bool, str, list[str]]:
    """Validate URL and return the exact resolved addresses to pin the connection to."""
    if not _isurl_impl(url, allow_private=allow_local_controller):
        return False, "unsafe", []
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() not in ("http", "https") or parsed.username or parsed.password:
        return False, "unsafe", []
    host = (parsed.hostname or "").strip().lower().strip(".")
    if not host:
        return False, "unsafe", []
    try:
        port = parsed.port
    except ValueError:
        return False, "unsafe", []
    if port is None:
        port = 443 if parsed.scheme.lower() == "https" else 80
    if not 1 <= port <= 65535:
        return False, "unsafe", []

    if host in _LOCAL_CONTROLLER_HOSTS:
        if not allow_local_controller:
            return False, "unsafe", []
        addresses = _resolve_host(host, port)
        if addresses is None:
            return False, "dns_error", []
        unique = list(dict.fromkeys(addresses))
        _cache_resolved_addresses(url, unique)
        return True, "ok", unique
    if host.endswith((".localhost", ".local", ".internal")):
        return False, "unsafe", []

    try:
        ip = ipaddress.ip_address(host)
        if _is_public_ip_obj(ip) or (allow_local_controller and ip.is_loopback):
            addresses = [str(ip)]
            _cache_resolved_addresses(url, addresses)
            return True, "ok", addresses
        return False, "unsafe", []
    except ValueError:
        pass

    addresses = _resolve_host(host, port)
    if addresses is None:
        return False, "dns_error", []
    unique = list(dict.fromkeys(addresses))
    for address in unique:
        if not is_allowed_ip(address, allow_local_controller=allow_local_controller):
            return False, "unsafe", []
    _cache_resolved_addresses(url, unique)
    return True, "ok", unique


def check_url_safety(url: str, allow_local_controller: bool = False) -> tuple[bool, str]:
    """Return (allowed, reason) where reason is 'ok', 'unsafe', or 'dns_error'.

    DNS resolution failures are reported separately from unsafe targets so callers can treat them as
    transient network errors instead of permanently pruning subscriptions.
    """
    allowed, reason, _ = resolve_safe_addresses(url, allow_local_controller=allow_local_controller)
    return allowed, reason


def is_safe_public_url(url: str, allow_local_controller: bool = False) -> bool:
    """Syntax check plus SSRF guard (literal IPs + bounded DNS resolution check + public IP only).

    DNS resolution failures return False for compatibility; use check_url_safety() to distinguish
    transient DNS errors from unsafe targets.
    """
    return check_url_safety(url, allow_local_controller=allow_local_controller)[0]
