"""
Connector egress policy: which addresses a connector may reach.

A globally routable address is always allowed. A non-public address is allowed only when the hostname of that
connection (the URL host of that hop, redirects included) is in ``PRO_CONNECTORS_ALLOWED_PRIVATE_HOSTS``, or the
address is inside a network of ``PRO_CONNECTORS_ALLOWED_PRIVATE_NETWORKS``. Loopback, link-local, unspecified,
multicast and the cloud metadata addresses are refused whatever either list holds. An IPv6 address that carries an
IPv4 address (IPv4-mapped, IPv4-compatible, NAT64 ``64:ff9b::/96`` and ``64:ff9b:1::/48`` read as /96, 6to4 and the
Teredo client) is checked as both: the IPv4 address is refused when it is never permitted, and when it is non-public
unless a listed network contains it. Both lists are parsed here, at call time, so a malformed entry fails the
connector operation with a message that names it and never stops Django from starting.

- ``check_url(url, policy)``: the pre-flight check of a location; raises ``dojo.utils_ssrf.SSRFError``.
- ``session(policy)``: a ``requests.Session`` whose connections resolve once, check every address and connect to
  the checked one, so a DNS answer that changes between the check and the connect cannot redirect it.
- ``enforce(policy)``: for the duration of the block, every ``HTTPAdapter`` created (and so every
  ``requests.Session``, including those the OSS clients build) is pinned the same way. Process-wide while active:
  use it in Celery tasks only, never in a web request.

Through an HTTP(S) proxy the target is resolved and checked here and the proxy is sent the checked address, so the
proxy never resolves the name itself: a CONNECT tunnel names ``<checked-ip>:port`` while TLS (SNI and the
certificate check) keeps the hostname; a plain-HTTP request is sent as ``http://<checked-ip>/...`` with the original
``Host`` header. A proxy that follows RFC 9112 forwards Host as the IP, so a name-based virtual host behind a
plain-HTTP proxy may answer for the wrong site; use https. HTTPS forwarded without a tunnel and SOCKS proxies (the
proxy would resolve the name, and requests here has no SOCKS support) are refused. The proxy address itself is the
operator's choice and is not checked.
"""
import contextlib
import functools
import ipaddress
import re
import socket
import threading
from dataclasses import dataclass
from urllib.parse import urlparse

import requests
import urllib3.connection
import urllib3.connectionpool
from django.conf import settings
from requests.adapters import DEFAULT_POOLSIZE, HTTPAdapter
from urllib3.util import parse_url

from dojo.utils_ssrf import SSRFError

HOSTS_SETTING = "PRO_CONNECTORS_ALLOWED_PRIVATE_HOSTS"
NETWORKS_SETTING = "PRO_CONNECTORS_ALLOWED_PRIVATE_NETWORKS"

# Not link-local, so a listed network such as 100.64.0.0/10 or fd00::/8 would otherwise admit them
METADATA_ADDRESSES = frozenset(ipaddress.ip_address(a) for a in (
    "169.254.169.254", "fd00:ec2::254", "100.100.100.200", "192.0.0.192"))

_ALLOWED_SCHEMES = frozenset({"http", "https"})
_LABEL = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")


class EgressConfigError(ValueError):

    """A malformed allowlist entry; the message names the setting and the entry."""


def _normalize_host(host: str) -> str:
    return (host or "").strip().strip("[]").lower().rstrip(".")


def _normalize_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address):
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


_IPV4_COMPATIBLE = ipaddress.ip_network("::/96")
_NAT64 = (ipaddress.ip_network("64:ff9b::/96"), ipaddress.ip_network("64:ff9b:1::/48"))


def _embedded_ipv4(address) -> ipaddress.IPv4Address | None:
    """The IPv4 address an IPv6 address carries: 6to4, Teredo (the client), NAT64 or IPv4-compatible; else None."""
    if address.version != 6:
        return None
    if address.sixtofour is not None:
        return address.sixtofour
    if address.teredo is not None:
        return address.teredo[1]
    # 64:ff9b:1::/48 may use any RFC 6052 prefix length; only the /96 form (the last 32 bits) is decoded
    if address in _IPV4_COMPATIBLE or any(address in network for network in _NAT64):
        return ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)
    return None


def _never_permitted(address) -> bool:
    return (address in METADATA_ADDRESSES or address.is_loopback or address.is_link_local
            or address.is_unspecified or address.is_multicast)


def _is_ip_literal(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def _parse_host(entry: str) -> tuple[str, bool]:
    """Return (name, is_wildcard) for one host entry, or raise EgressConfigError naming it."""
    name = _normalize_host(entry)
    wildcard = name.startswith("*.")
    if wildcard:
        name = name[2:]
    if _is_ip_literal(name):
        msg = (f"{HOSTS_SETTING} entry {entry!r} is an IP address; list addresses as networks in "
               f"{NETWORKS_SETTING}.")
        raise EgressConfigError(msg)
    labels = name.split(".") if name else []
    if not labels or len(name) > 253 or not all(_LABEL.match(label) for label in labels):
        msg = (f"{HOSTS_SETTING} entry {entry!r} is not a host name or a *.suffix wildcard "
               f"(for example sonar.corp.example or *.corp.example).")
        raise EgressConfigError(msg)
    return name, wildcard


def _parse_network(entry: str):
    try:
        return ipaddress.ip_network(entry.strip(), strict=True)
    except ValueError as exc:
        msg = f"{NETWORKS_SETTING} entry {entry!r} is not a network in CIDR notation: {exc}"
        raise EgressConfigError(msg) from exc


@dataclass(frozen=True)
class EgressPolicy:
    hosts: frozenset[str] = frozenset()
    suffixes: frozenset[str] = frozenset()
    networks: tuple = ()

    @classmethod
    def from_lists(cls, hosts=(), networks=()) -> "EgressPolicy":
        exact, suffixes = set(), set()
        for entry in hosts or ():
            if not str(entry).strip():
                continue
            name, wildcard = _parse_host(str(entry))
            (suffixes if wildcard else exact).add(name)
        parsed = tuple(_parse_network(str(entry)) for entry in networks or () if str(entry).strip())
        return cls(hosts=frozenset(exact), suffixes=frozenset(suffixes), networks=parsed)

    @classmethod
    def from_settings(cls) -> "EgressPolicy":
        return cls.from_lists(getattr(settings, HOSTS_SETTING, None) or (),
                              getattr(settings, NETWORKS_SETTING, None) or ())

    @property
    def host_entries(self) -> list[str]:
        return sorted(self.hosts) + sorted(f"*.{suffix}" for suffix in self.suffixes)

    @property
    def network_entries(self) -> list[str]:
        return [str(network) for network in self.networks]

    def host_listed(self, host: str) -> bool:
        name = _normalize_host(host)
        if not name or _is_ip_literal(name):
            return False
        return name in self.hosts or any(name.endswith(f".{suffix}") for suffix in self.suffixes)

    def refusal(self, host: str, ip: str) -> str | None:
        """None when ``host`` may be reached at ``ip``, else the reason it may not."""
        try:
            address = _normalize_ip(ipaddress.ip_address(ip))
        except ValueError:
            return f"Cannot parse IP address: {ip!r}"
        if _never_permitted(address):
            return (f"Blocked: URL resolved to {address}, a loopback, link-local, unspecified, multicast or cloud "
                    "metadata address, which is never permitted.")
        embedded = _embedded_ipv4(address)
        if embedded is not None:
            if _never_permitted(embedded):
                return (f"Blocked: URL resolved to {address}, which carries {embedded}, a loopback, link-local, "
                        "unspecified, multicast or cloud metadata address, which is never permitted.")
            if not embedded.is_global and not self.network_listed(embedded):
                return (f"Blocked: URL resolved to {address}, which carries non-public address {embedded}. "
                        "An embedded private address is permitted only inside a listed network.")
        if address.is_global:
            return None
        if self.host_listed(host) or self.network_listed(address):
            return None
        return (f"Blocked: URL resolved to non-public address {address}. "
                "Requests to private, loopback, link-local, or reserved "
                "addresses are not permitted.")

    def network_listed(self, address) -> bool:
        return any(address in network for network in self.networks if network.version == address.version)

    def allows(self, host: str, ip: str) -> bool:
        return self.refusal(host, ip) is None


def resolve_and_check(host: str, port: int, policy: EgressPolicy) -> str:
    """Resolve ``host``, require ``policy`` to allow every address it returns, and return the first one."""
    try:
        addr_infos = socket.getaddrinfo(host, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except socket.gaierror as exc:
        msg = f"Unable to resolve hostname {host!r}: {exc}"
        raise SSRFError(msg) from exc
    if not addr_infos:
        msg = f"No addresses returned for hostname {host!r}"
        raise SSRFError(msg)
    for _family, _type, _proto, _canon, sockaddr in addr_infos:
        reason = policy.refusal(host, sockaddr[0])
        if reason:
            raise SSRFError(reason)
    return addr_infos[0][4][0]


def check_url(url: str, policy: EgressPolicy) -> None:
    """Pre-flight check of a URL: scheme http or https, and every address of its host allowed by ``policy``."""
    try:
        parsed = urlparse(url)
        port = parsed.port
    except ValueError as exc:
        msg = f"Malformed URL: {url!r}"
        raise SSRFError(msg) from exc
    if parsed.scheme not in _ALLOWED_SCHEMES:
        msg = f"URL scheme {parsed.scheme!r} is not permitted. Only 'http' and 'https' are allowed."
        raise SSRFError(msg)
    if not parsed.hostname:
        msg = f"URL has no hostname: {url!r}"
        raise SSRFError(msg)
    resolve_and_check(parsed.hostname, port or (443 if parsed.scheme == "https" else 80), policy)


# --------------------------------------------------------------------------------------------------
# Pinned connections. The hostname is resolved once, every address is checked, and the socket is opened
# against the checked address, so urllib3 never resolves the name a second time.
# --------------------------------------------------------------------------------------------------

class _PinnedConnection:
    egress_policy: EgressPolicy

    def _new_conn(self):
        hostname = self._dns_host
        checked_address = resolve_and_check(hostname, self.port, self.egress_policy)
        self._dns_host = checked_address
        try:
            return super()._new_conn()
        finally:
            # urllib3 reads the hostname for the Host header, TLS SNI and certificate checks after this returns
            self._dns_host = hostname


def _url_host(ip: str) -> str:
    return f"[{ip}]" if ":" in ip else ip


class _PinnedTunnel:

    """A connection through a CONNECT proxy: CONNECT names the checked address; TLS keeps the hostname."""

    egress_policy: EgressPolicy
    _pro_tunnel_ip: str | None = None

    def _new_conn(self):
        # Checked before the socket to the proxy opens, so a refused target never reaches it
        if self._tunnel_host:
            self._pro_tunnel_ip = resolve_and_check(_normalize_host(self._tunnel_host), self._tunnel_port,
                                                    self.egress_policy)
        return super()._new_conn()

    def _tunnel(self):
        hostname, headers, checked = self._tunnel_host, self._tunnel_headers, self._pro_tunnel_ip
        if checked is None:
            msg = f"The proxy tunnel to {hostname!r} was not checked by the connector egress policy."
            raise SSRFError(msg)
        self._tunnel_host = checked
        self._tunnel_headers = {name: value for name, value in headers.items() if name.lower() != "host"}
        self._tunnel_headers["Host"] = f"{_url_host(checked)}:{self._tunnel_port}"
        try:
            return super()._tunnel()
        finally:
            # HTTPSConnection.connect takes server_hostname (SNI and the certificate check) from _tunnel_host after this
            self._tunnel_host, self._tunnel_headers = hostname, headers


class _CheckedTarget:

    """
    A proxied pool. A tunnelled request (a relative URL here) is pinned by its connection's CONNECT; an absolute URL
    is forwarded by the proxy, so it is rewritten to the checked address with the original Host header.
    """

    egress_policy: EgressPolicy

    def urlopen(self, method, url, body=None, headers=None, *args, **kwargs):
        parsed = parse_url(url)
        if parsed.host is None:
            return super().urlopen(method, url, body, headers, *args, **kwargs)
        if parsed.scheme == "https":
            msg = ("HTTPS forwarded through a proxy without a CONNECT tunnel is not permitted by the connector egress "
                   "policy: the proxy would resolve and verify the host itself.")
            raise SSRFError(msg)
        checked = resolve_and_check(_normalize_host(parsed.host), parsed.port or 80, self.egress_policy)
        pinned = {name: value for name, value in (self.headers if headers is None else headers).items()
                  if name.lower() != "host"}
        pinned["Host"] = parsed.netloc
        url = parsed._replace(host=_url_host(checked)).url
        return super().urlopen(method, url, body, pinned, *args, **kwargs)


@functools.cache
def _pool_classes(policy: EgressPolicy) -> dict:
    classes = {}
    for scheme, pool_cls, conn_cls in (
            ("http", urllib3.connectionpool.HTTPConnectionPool, urllib3.connection.HTTPConnection),
            ("https", urllib3.connectionpool.HTTPSConnectionPool, urllib3.connection.HTTPSConnection)):
        pinned_conn = type(f"EgressPinned{conn_cls.__name__}", (_PinnedConnection, conn_cls),
                           {"egress_policy": policy})
        classes[scheme] = type(f"EgressPinned{pool_cls.__name__}", (pool_cls,), {"ConnectionCls": pinned_conn})
    return classes


@functools.cache
def _checked_pool_class(policy: EgressPolicy, base: type) -> type:
    conn_cls = type(f"EgressTunnel{base.ConnectionCls.__name__}", (_PinnedTunnel, base.ConnectionCls),
                    {"egress_policy": policy})
    return type(f"EgressChecked{base.__name__}", (_CheckedTarget, base),
                {"egress_policy": policy, "ConnectionCls": conn_cls})


def _pin_adapter(adapter: HTTPAdapter, policy: EgressPolicy) -> None:
    adapter._pro_egress_policy = policy
    adapter.poolmanager.pool_classes_by_scheme = _pool_classes(policy)


def _refuse_socks(adapter: HTTPAdapter, proxy: str) -> None:
    if getattr(adapter, "_pro_egress_policy", None) is not None and proxy.lower().startswith("socks"):
        msg = (f"SOCKS proxy {proxy.split('://', 1)[0]}:// is not permitted by the connector egress policy: "
               "use an HTTP(S) proxy, which egress can pin to the checked address.")
        raise SSRFError(msg)


def _pin_proxy_manager(adapter: HTTPAdapter, manager):
    policy = getattr(adapter, "_pro_egress_policy", None)
    if policy is not None and not getattr(manager, "_pro_egress_checked", False):
        manager.pool_classes_by_scheme = {scheme: _checked_pool_class(policy, base)
                                          for scheme, base in manager.pool_classes_by_scheme.items()}
        manager._pro_egress_checked = True
    return manager


class _PinnedAdapter(HTTPAdapter):
    def __init__(self, policy: EgressPolicy, **kwargs):
        # HTTPAdapter.__init__ calls init_poolmanager, which needs the policy
        self._pro_egress_policy = policy
        super().__init__(**kwargs)

    def init_poolmanager(self, *args, **kwargs):
        super().init_poolmanager(*args, **kwargs)
        _pin_adapter(self, self._pro_egress_policy)

    def proxy_manager_for(self, proxy, **proxy_kwargs):
        _refuse_socks(self, proxy)
        return _pin_proxy_manager(self, super().proxy_manager_for(proxy, **proxy_kwargs))


def session(policy: EgressPolicy) -> requests.Session:
    """A requests.Session whose every connection is checked against ``policy`` and pinned to the checked address."""
    s = requests.Session()
    adapter = _PinnedAdapter(policy, pool_maxsize=DEFAULT_POOLSIZE)
    s.mount("http://", adapter)
    s.mount("https://", adapter)
    return s


# --------------------------------------------------------------------------------------------------
# enforce(policy): pin every HTTPAdapter created while a block is active
# --------------------------------------------------------------------------------------------------

class _Enforcement:
    def __init__(self):
        self.lock = threading.Lock()
        self.depth = 0
        self.policy = None
        self.originals = None


_state = _Enforcement()


def _enforced_init_poolmanager(self, *args, **kwargs):
    _state.originals[0](self, *args, **kwargs)
    policy = _state.policy
    if policy is not None:
        _pin_adapter(self, policy)


def _enforced_proxy_manager_for(self, proxy, **proxy_kwargs):
    _refuse_socks(self, proxy)
    return _pin_proxy_manager(self, _state.originals[1](self, proxy, **proxy_kwargs))


@contextlib.contextmanager
def enforce(policy: EgressPolicy):
    """
    Pin every HTTPAdapter created inside the block to ``policy``; restore HTTPAdapter on leaving the last block.

    HTTPAdapter.__init__ calls init_poolmanager, so only sessions created inside the block are pinned. Blocks may
    nest or overlap across threads; the original methods come back only when the last one exits, and the
    outermost block's policy applies throughout.
    """
    with _state.lock:
        if _state.depth == 0:
            _state.originals = (HTTPAdapter.init_poolmanager, HTTPAdapter.proxy_manager_for)
            _state.policy = policy
            HTTPAdapter.init_poolmanager = _enforced_init_poolmanager
            HTTPAdapter.proxy_manager_for = _enforced_proxy_manager_for
        _state.depth += 1
    try:
        yield policy
    finally:
        with _state.lock:
            _state.depth -= 1
            if _state.depth == 0:
                HTTPAdapter.init_poolmanager, HTTPAdapter.proxy_manager_for = _state.originals
                _state.originals = None
                _state.policy = None
