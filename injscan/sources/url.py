"""The "URL" source: the `url_fetch` tool. Architecture.md §3, §6.1, §9; SEC-REQ-10, SEC-REQ-11.

Consent (`policy/consent`) is checked by the pipeline before the loader is invoked. Here
comes the technical protection:
- the address of every hop (including redirects) is resolved and checked by the SSRF policy
  before connecting;
- the connection is opened only to a validated address, with no re-resolution (DNS rebinding);
- redirects are handled manually and no more than `max_redirects` times; every address is
  checked anew;
- the body is no longer than `max_fetch_bytes`; the timeout is at most `fetch_timeout_s`
  and the deadline remainder;
- the content type must be textual; HTML is converted to text with hidden fragments.

Proxies are not supported: proxy environment variables are not read. The response never
reaches the audit log; the address in events carries no query or fragment (queries can
contain signatures and tokens).
"""

from collections.abc import Callable
from typing import Any, Protocol
from urllib.parse import urljoin, urlsplit

from injscan.config import Limits
from injscan.errors import BudgetExceeded, HttpError, InputError, PolicyDenied, ResponseTooLarge
from injscan.model import HiddenFragment, InputDoc
from injscan.net.http import HttpResponse, HttpUrl, resolve, send
from injscan.policy.ssrf import VerifiedTarget, parse_url, verify
from injscan.redact import safe_text, scrub
from injscan.sources.htmltext import extract_html
from injscan.sources.text import KIND_URL, decode_bytes, make_doc

TOOL_NAME = "url_fetch"
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
OK_STATUS = 200
HTML_TYPES = frozenset({"text/html", "application/xhtml+xml"})
LOG_URL_MAX_CHARS = 300
MEDIA_MAX_CHARS = 60
MIN_TIMEOUT_S = 0.1


class AuditSink(Protocol):
    """Audit log (implementation — injscan.audit.AuditLog); the source knows only the protocol."""

    def emit(self, event: str, **fields: Any) -> None: ...


Resolver = Callable[[str, int], list[str]]
Transport = Callable[..., HttpResponse]
UrlLoader = Callable[[str], InputDoc]


def make_url_loader(
    *,
    limits: Limits,
    reserve: Callable[[], None],
    remaining: Callable[[], float],
    audit: AuditSink | None = None,
    resolver: Resolver | None = None,
    transport: Transport | None = None,
) -> UrlLoader:
    """A loader with bound limits and budget — the pipeline calls it."""

    def load(url: str) -> InputDoc:
        return fetch_url(
            url,
            limits=limits,
            reserve=reserve,
            remaining=remaining,
            audit=audit,
            resolver=resolver,
            transport=transport,
        )

    return load


def fetch_url(
    url: str,
    *,
    limits: Limits,
    reserve: Callable[[], None],
    remaining: Callable[[], float],
    audit: AuditSink | None = None,
    resolver: Resolver | None = None,
    transport: Transport | None = None,
) -> InputDoc:
    """One fetch: a request and at most `max_redirects` hops.

    Denials: `PolicyDenied` — the SSRF policy; `InputError` — transport, size, content
    type, redirect limit, budget. The resolver and transport are parameters: tests replace
    them with network-free fakes.
    """
    try:
        return _fetch(
            url,
            limits=limits,
            reserve=reserve,
            remaining=remaining,
            audit=audit,
            resolver=resolver or resolve,
            transport=transport or send,
        )
    except PolicyDenied:
        raise  # the pipeline records a policy denial (policy.denied)
    except InputError as exc:
        _emit(audit, "tool.denied", tool=TOOL_NAME, reason=str(exc))
        raise


def loggable_url(url: str) -> str:
    """The address for the audit log: without the query and the fragment."""
    parts = urlsplit(url)
    return scrub(f"{parts.scheme}://{parts.netloc}{parts.path}")[:LOG_URL_MAX_CHARS]


def _fetch(
    url: str,
    *,
    limits: Limits,
    reserve: Callable[[], None],
    remaining: Callable[[], float],
    audit: AuditSink | None,
    resolver: Resolver,
    transport: Transport,
) -> InputDoc:
    try:
        reserve()  # one fetch per call: the hops are included in it
    except BudgetExceeded as exc:
        raise InputError(
            f"URL fetch budget exceeded ({exc}); max_fetches is {limits.max_fetches}"
        ) from exc
    current = url
    # The first request plus at most `max_redirects` hops; the loop is bounded (invariant A6).
    for hop in range(max(limits.max_redirects, 0) + 1):
        target = parse_url(current)
        try:
            addresses = resolver(target.host, target.port)
        except HttpError as exc:
            raise InputError(f"the host could not be resolved ({exc})") from exc
        # The check precedes the connection: on denial the transport is not called. The
        # result is a VerifiedTarget: the transport accepts only a validated target
        # (reviewer's note).
        checked = verify(target, addresses, current)
        timeout = max(MIN_TIMEOUT_S, min(limits.fetch_timeout_s, remaining()))
        _emit(audit, "tool.call", tool=TOOL_NAME, url=loggable_url(current), hop=hop)
        response = _request(transport, checked, timeout, limits)
        if response.status in REDIRECT_STATUSES:
            location = response.header("Location")
            if not location:
                raise InputError(f"HTTP {response.status} without a Location header")
            if hop >= limits.max_redirects:
                raise InputError(
                    f"more than {limits.max_redirects} redirect(s); the fetch was stopped"
                )
            current = urljoin(current, location)
            continue
        if response.status != OK_STATUS:
            raise InputError(f"the URL returned HTTP {response.status}")
        return _to_doc(current, response, limits, audit)
    raise InputError("URL fetch did not complete")


def _request(
    transport: Transport, checked: VerifiedTarget, timeout: float, limits: Limits
) -> HttpResponse:
    """Calls the transport only with a validated target; the URL is parsed once — in the policy."""
    target = checked.target
    parsed = HttpUrl(scheme=target.scheme, host=target.host, port=target.port, target=target.path)
    try:
        return transport(
            "GET",
            checked.url,
            parsed=parsed,
            timeout=timeout,
            max_bytes=limits.max_fetch_bytes,
            allow_http=True,  # both http and https are allowed for input
            connect_addresses=list(checked.addresses),
        )
    except ResponseTooLarge as exc:
        raise InputError(
            f"the response is larger than max_fetch_bytes ({limits.max_fetch_bytes})"
        ) from exc
    except HttpError as exc:
        raise InputError(f"request failed: {exc}") from exc


def _to_doc(url: str, response: HttpResponse, limits: Limits, audit: AuditSink | None) -> InputDoc:
    media, charset = content_type(response.header("Content-Type") or "")
    if not media.startswith("text/") and media not in HTML_TYPES:
        found = safe_text(media or "none", MEDIA_MAX_CHARS)
        raise InputError(
            f"the URL returned a non-text content type ({found}); "
            "only text/* and application/xhtml+xml are accepted"
        )
    data = response.body
    if len(data) > limits.max_fetch_bytes:
        raise InputError(f"the response is larger than max_fetch_bytes ({limits.max_fetch_bytes})")
    hidden: tuple[HiddenFragment, ...] = ()
    text = decode_bytes(data, charset)
    if media in HTML_TYPES:
        text, hidden = extract_html(text)
    _emit(
        audit,
        "tool.result",
        tool=TOOL_NAME,
        status=response.status,
        bytes=len(data),
        content_type=media[:MEDIA_MAX_CHARS],
    )
    return make_doc(KIND_URL, url, text, data=data, hidden=hidden)


def content_type(value: str) -> tuple[str, str]:
    """Content type -> (lowercased media type, charset). The value is untrusted."""
    media, _, parameters = value.partition(";")
    charset = ""
    for parameter in parameters.split(";"):
        name, separator, raw = parameter.partition("=")
        if separator and name.strip().lower() == "charset":
            charset = raw.strip().strip("\"'")
    return media.strip().lower(), charset


def _emit(audit: AuditSink | None, event: str, **fields: Any) -> None:
    if audit is not None:
        audit.emit(event, **fields)
