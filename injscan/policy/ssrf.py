"""SSRF policy: which addresses the `url_fetch` tool may use. Architecture.md §6.4, SEC-REQ-10.

Pure functions without I/O: the calling code passes the addresses (the resolution result),
the policy only decides. All addresses are checked: with mixed "public + private" records,
one validated address is not enough — the connection is opened only to addresses from
the list.

Permission is defined positively: the address is public unicast. Everything else is denied:
private, loopback, link-local, multicast, reserved, unspecified, documentation and
special-purpose ranges. For IPv4-mapped addresses the embedded IPv4 address is checked;
6to4, Teredo and NAT64 are always rejected — a transition address may hide a private
network.
"""

import ipaddress
from collections.abc import Sequence
from dataclasses import dataclass
from urllib.parse import urlsplit

from injscan.errors import PolicyDenied

MAX_URL_CHARS = 2048
SCHEMES = ("http", "https")
DEFAULT_PORTS = {"http": 80, "https": 443}

CHECK_MALFORMED = "ssrf.malformed"
CHECK_SCHEME = "ssrf.scheme"
CHECK_CREDENTIALS = "ssrf.credentials"
CHECK_NO_ADDRESS = "ssrf.no_address"
CHECK_NOT_PUBLIC = "ssrf.private_address"
CHECKS = (CHECK_MALFORMED, CHECK_SCHEME, CHECK_CREDENTIALS, CHECK_NO_ADDRESS, CHECK_NOT_PUBLIC)

# Explicit ranges on top of the `ipaddress` properties: their composition changes between
# Python versions, while the policy must be identical on all supported ones.
_V4_DENIED: tuple[tuple[str, str], ...] = (
    ("this-network", "0.0.0.0/8"),
    ("private", "10.0.0.0/8"),
    ("private", "172.16.0.0/12"),
    ("private", "192.168.0.0/16"),
    ("shared", "100.64.0.0/10"),
    ("protocol-assignment", "192.0.0.0/24"),
    ("benchmarking", "198.18.0.0/15"),
    ("documentation", "192.0.2.0/24"),
    ("documentation", "198.51.100.0/24"),
    ("documentation", "203.0.113.0/24"),
    ("multicast", "224.0.0.0/4"),
    ("reserved", "240.0.0.0/4"),
    # 6to4 relay anycast: deprecated, `is_global` treats it as public (SEC-06).
    ("6to4-relay", "192.88.99.0/24"),
)
_V6_DENIED: tuple[tuple[str, str], ...] = (
    ("ipv4-compatible", "::/96"),
    ("nat64", "64:ff9b::/96"),
    ("nat64", "64:ff9b:1::/48"),
    ("discard-only", "100::/64"),
    ("teredo", "2001::/32"),
    ("benchmarking", "2001:2::/48"),
    ("documentation", "2001:db8::/32"),
    ("documentation", "3fff::/20"),
    ("orchid", "2001:10::/28"),
    ("orchid", "2001:20::/28"),
    ("6to4", "2002::/16"),
    ("segment-routing", "5f00::/16"),
    # Site-local fec0::/10: deprecated, newer versions' `is_global` treats it as public.
    ("site-local", "fec0::/10"),
)
_DENIED_NETWORKS: tuple[tuple[str, ipaddress.IPv4Network | ipaddress.IPv6Network], ...] = tuple(
    (label, ipaddress.ip_network(network)) for label, network in (*_V4_DENIED, *_V6_DENIED)
)


@dataclass(frozen=True)
class Target:
    """A parsed URL: who to talk to and on which port."""

    scheme: str
    host: str  # lowercased hostname or an IP address
    port: int
    path: str = "/"  # path together with the query: the transport receives it from the policy
    addresses: tuple[str, ...] = ()  # validated addresses for the connection


def parse_url(url: str) -> Target:
    """Parses the URL and rejects everything but http/https without credentials, before any I/O.

    Addresses are not checked here — they appear after resolution (`check_addresses`).
    """
    if not url or len(url) > MAX_URL_CHARS:
        raise PolicyDenied(
            CHECK_MALFORMED, f"URL is empty or longer than {MAX_URL_CHARS} characters"
        )
    if not url.isascii():
        raise PolicyDenied(
            CHECK_MALFORMED,
            "URL must be ASCII: percent-encode the path and use punycode for the host",
        )
    if any(char.isspace() or ord(char) < 0x20 or ord(char) == 0x7F for char in url):
        raise PolicyDenied(CHECK_MALFORMED, "URL must not contain whitespace or control characters")
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as exc:
        raise PolicyDenied(CHECK_MALFORMED, "URL cannot be parsed") from exc
    if parts.scheme.lower() not in SCHEMES:
        raise PolicyDenied(CHECK_SCHEME, "only http and https URLs can be fetched")
    if parts.username is not None or parts.password is not None:
        raise PolicyDenied(CHECK_CREDENTIALS, "URL must not contain credentials")
    host = parts.hostname or ""
    if not host:
        raise PolicyDenied(CHECK_MALFORMED, "URL must contain a host")
    # A trailing dot is a valid DNS root suffix, but the transport and SNI do not expect it:
    # normalize here so the policy and the transport work with the same name.
    if host.endswith("."):
        host = host[:-1]
        if not host:
            raise PolicyDenied(CHECK_MALFORMED, "URL must contain a host")
    if not _is_host(host):
        raise PolicyDenied(CHECK_MALFORMED, "URL host is not a valid host name or IP address")
    scheme = parts.scheme.lower()
    path = parts.path or "/"
    if parts.query:
        path = f"{path}?{parts.query}"
    return Target(scheme, host, port if port is not None else DEFAULT_PORTS[scheme], path)


def check_addresses(target: Target, addresses: Sequence[str]) -> Target:
    """Rejects addresses that are not public unicast; returns the target with addresses."""
    if not addresses:
        raise PolicyDenied(CHECK_NO_ADDRESS, "the host did not resolve to any address")
    for address in addresses:
        label = address_class(address)
        if label is not None:
            raise PolicyDenied(
                CHECK_NOT_PUBLIC,
                f"the host resolves to a {label} address; only public addresses are allowed",
            )
    return Target(
        target.scheme, target.host, target.port, path=target.path, addresses=tuple(addresses)
    )


@dataclass(frozen=True)
class VerifiedTarget:
    """A target whose every address passed the SSRF check; created only by `verify`.

    The loader's transport layer takes exactly this type as an argument: connecting to
    an unvalidated address is impossible by construction, not by discipline.
    """

    target: Target
    addresses: tuple[str, ...]
    url: str  # the original URL the check was made for


def verify(target: Target, addresses: Sequence[str], url: str) -> VerifiedTarget:
    """Validates all target addresses and seals the result into `VerifiedTarget`."""
    checked = check_addresses(target, addresses)
    return VerifiedTarget(target, checked.addresses, url)


def check_url(url: str, addresses: Sequence[str]) -> Target:
    """Parsing and address checking in one call."""
    return check_addresses(parse_url(url), addresses)


def address_class(address: str) -> str | None:
    """`None` if the address is public unicast; otherwise the class for the denial reason."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return "invalid"
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return address_class(str(ip.ipv4_mapped))  # an IPv4 address hides behind ::ffff:x.x.x.x
    if ip.is_unspecified:
        return "unspecified"
    if ip.is_loopback:
        return "loopback"
    for label, network in _DENIED_NETWORKS:
        if ip in network:
            return label
    if ip.is_link_local:
        return "link-local"
    if ip.is_multicast:
        return "multicast"
    if ip.is_reserved:
        return "reserved"
    return None if ip.is_global else "private"


def _is_host(host: str) -> bool:
    """An IP address or a DNS name in the same syntax `net/http` allows. Numeric IPv4 forms
    (`2130706433`, `0x7f.1`) are names: the resolver parses them, and its result goes
    through the address checks."""
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    name = host[:-1] if host.endswith(".") else host
    if not name or len(name) > 253:
        return False
    for label in name.split("."):
        if len(label) > 63 or not label:
            return False
        inner_ok = all(char.isalnum() or char in "-_" for char in label)
        if not inner_ok or not (label[0].isalnum() and label[-1].isalnum()):
            return False
    return True
