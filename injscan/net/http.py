"""The package's only module allowed to do network I/O. Architecture.md §6.1.

Rules:
- http/https only; http exclusively with `allow_http`;
- URLs without credentials; the hostname is validated before connecting;
- redirects are not followed: the caller receives the status and the Location header;
- the whole request — connection, sending, headers and body — fits into the single
  `timeout` deadline: a server dribbling out one byte at a time cannot stretch header
  reading for hours;
- the body is read no longer than `max_bytes`;
- with `connect_addresses`, the connection is opened to an address from the list,
  while the Host header and SNI come from the URL (protection against DNS rebinding);
- proxies are not supported: `http.client` directly, proxy environment variables are not read.

The resolver and the connection factory are parameters: tests substitute network-free fakes.
"""

import contextlib
import http.client
import ipaddress
import re
import socket
import ssl
import threading
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Protocol
from urllib.parse import urlsplit

from injscan import __version__
from injscan.errors import HttpError, ResponseTooLarge

_READ_CHUNK = 65536
_MAX_CONNECT_ATTEMPTS = 3
_HOSTNAME_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.\-_]*[A-Za-z0-9])?")
_HEADER_NAME_RE = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")


@dataclass(frozen=True)
class HttpUrl:
    scheme: str
    host: str  # hostname in ASCII or an IP address
    port: int
    target: str  # path together with the query

    @property
    def is_tls(self) -> bool:
        return self.scheme == "https"

    @property
    def host_header(self) -> str:
        if (self.scheme == "http" and self.port == 80) or (
            self.scheme == "https" and self.port == 443
        ):
            return self.host
        return f"[{self.host}]:{self.port}" if ":" in self.host else f"{self.host}:{self.port}"


@dataclass(frozen=True)
class HttpResponse:
    status: int
    headers: tuple[tuple[str, str], ...]
    body: bytes
    peer: str | None = None

    def header(self, name: str) -> str | None:
        for key, value in self.headers:
            if key.lower() == name.lower():
                return value
        return None


class HttpReply(Protocol):
    status: int

    def getheaders(self) -> list[tuple[str, str]]: ...

    def read1(self, n: int) -> bytes: ...


class Connection(Protocol):
    sock: socket.socket | None

    def request(
        self, method: str, url: str, body: bytes | None, headers: dict[str, str]
    ) -> None: ...

    def getresponse(self) -> HttpReply: ...

    def close(self) -> None: ...


ConnectionFactory = Callable[[str, int, float, bool, str], Connection]


def parse_url(url: str, *, allow_http: bool = False) -> HttpUrl:
    """Parses and validates the URL before any connection."""
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as exc:
        raise HttpError(f"malformed URL: {exc}") from exc
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise HttpError(f"unsupported URL scheme {scheme!r}; only http and https are allowed")
    if scheme == "http" and not allow_http:
        raise HttpError("http is not allowed for this endpoint (https is required)")
    if parts.username is not None or parts.password is not None:
        raise HttpError("URL must not contain credentials")
    hostname = parts.hostname
    if not hostname:
        raise HttpError("URL must contain a host")
    target = parts.path or "/"
    if parts.query:
        target = f"{target}?{parts.query}"
    return HttpUrl(
        scheme=scheme,
        host=_normalize_host(hostname),
        port=port if port is not None else (443 if scheme == "https" else 80),
        target=target,
    )


def _normalize_host(hostname: str) -> str:
    try:
        return str(ipaddress.ip_address(hostname))
    except ValueError:
        pass
    host = hostname
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise HttpError("invalid hostname") from exc
    if len(host) > 253 or not _HOSTNAME_RE.fullmatch(host):
        raise HttpError("invalid hostname")
    return host


def resolve(host: str, port: int) -> list[str]:
    """All host addresses via getaddrinfo, in resolver order, without duplicates."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, OSError, UnicodeError) as exc:
        raise HttpError(f"dns resolution failed for {host}: {type(exc).__name__}") from exc
    addresses: list[str] = []
    for info in infos:
        sockaddr = info[4]
        raw = sockaddr[0] if isinstance(sockaddr, tuple) else sockaddr
        address = str(raw).split("%", 1)[0]  # the zone id of link-local IPv6 is dropped
        if address not in addresses:
            addresses.append(address)
    return addresses


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection with a pre-validated address.

    The socket is opened to `connect_host` (a validated IP), while the certificate is
    checked and SNI is set for the real hostname `tls_name`.
    """

    def __init__(self, connect_host: str, port: int, timeout: float, tls_name: str) -> None:
        self._tls_name = tls_name
        self._tls_context = ssl.create_default_context()
        super().__init__(connect_host, port=port, timeout=timeout, context=self._tls_context)

    def connect(self) -> None:
        self.sock = socket.create_connection((self.host, self.port), self.timeout)
        self.sock = self._tls_context.wrap_socket(self.sock, server_hostname=self._tls_name)


def default_factory(
    connect_host: str, port: int, timeout: float, is_tls: bool, tls_name: str
) -> Connection:
    if is_tls:
        return _PinnedHTTPSConnection(connect_host, port, timeout, tls_name or connect_host)
    return http.client.HTTPConnection(connect_host, port, timeout=timeout)


def _validate_header(name: str, value: str) -> None:
    if not _HEADER_NAME_RE.fullmatch(name):
        raise HttpError("invalid header name")
    try:
        encoded = value.encode("latin-1")
    except UnicodeEncodeError as exc:
        raise HttpError(f"header {name!r} is not latin-1 encodable") from exc
    if b"\r" in encoded or b"\n" in encoded or b"\x00" in encoded:
        raise HttpError(f"header {name!r} contains a control character")


def _read_body(reply: HttpReply, max_bytes: int, deadline: float, conn: Connection) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise HttpError("response read timed out")
        sock = conn.sock
        if sock is not None:
            with contextlib.suppress(OSError):
                sock.settimeout(remaining)
        chunk = reply.read1(_READ_CHUNK)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ResponseTooLarge(f"response body exceeds {max_bytes} bytes")
        chunks.append(chunk)
    return b"".join(chunks)


def _describe(exc: BaseException) -> str:
    return f"{type(exc).__name__}: {str(exc)[:200]}"


def _shutdown(conn: Connection) -> None:
    sock = conn.sock
    if sock is not None:
        with contextlib.suppress(OSError):
            sock.shutdown(socket.SHUT_RDWR)


@contextlib.contextmanager
def _abort_at(conn: Connection, deadline: float) -> Iterator[None]:
    """Closes the connection's socket at the deadline, whatever the main thread is doing.

    The socket timeout applies to each operation separately, so a server serving one byte
    less often than the timeout (or an endless series of `100 Continue`) could hold header
    reading indefinitely. A timer thread interrupts the read with an error; on leaving
    the block it is cancelled. Connection fakes have no socket — they need no timer.
    """
    if not isinstance(conn, http.client.HTTPConnection):
        yield
        return
    timer = threading.Timer(max(0.0, deadline - time.monotonic()), _shutdown, args=(conn,))
    timer.daemon = True
    timer.start()
    try:
        yield
    finally:
        timer.cancel()


def send(
    method: str,
    url: str,
    *,
    parsed: HttpUrl | None = None,
    body: bytes | None = None,
    headers: Mapping[str, str] | None = None,
    timeout: float = 10.0,
    max_bytes: int = 2_000_000,
    allow_http: bool = False,
    connect_addresses: Sequence[str] | None = None,
    factory: ConnectionFactory | None = None,
) -> HttpResponse:
    """One HTTP request without following redirects. Returns status, headers, body.

    `parsed` — an already parsed and validated `HttpUrl` (for the untrusted URL loader,
    where parsing is done by the SSRF policy): then the `url` string is used only by
    the caller, while the connection and headers are built from the object.
    """
    parsed_url = parsed if parsed is not None else parse_url(url, allow_http=allow_http)
    make = factory or default_factory
    hosts = list(connect_addresses) if connect_addresses else [parsed_url.host]
    if not hosts:
        raise HttpError("no address to connect to")
    safe_headers: dict[str, str] = {
        "User-Agent": f"injscan/{__version__}",
        "Accept-Encoding": "identity",
    }
    for name, value in (headers or {}).items():
        _validate_header(name, value)
        safe_headers[name] = value
    if connect_addresses:
        safe_headers["Host"] = parsed_url.host_header
    # One deadline for all connection attempts, sending, headers and body. The first
    # attempt gets exactly `timeout` — the value callers verify; afterwards, the remainder.
    deadline = time.monotonic() + timeout
    last_error: HttpError | None = None
    for attempt, connect_host in enumerate(hosts[:_MAX_CONNECT_ATTEMPTS]):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        conn = make(
            connect_host,
            parsed_url.port,
            timeout if attempt == 0 else remaining,
            parsed_url.is_tls,
            parsed_url.host,
        )
        try:
            with _abort_at(conn, deadline):
                conn.request(method, parsed_url.target, body=body, headers=safe_headers)
                reply = conn.getresponse()
                data = _read_body(reply, max_bytes, deadline, conn)
            return HttpResponse(reply.status, tuple(reply.getheaders()), data, peer=connect_host)
        except (OSError, http.client.HTTPException) as exc:
            last_error = HttpError(_describe(exc))
        finally:
            conn.close()
    raise last_error or HttpError("request timed out")
