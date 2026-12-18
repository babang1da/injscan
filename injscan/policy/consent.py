"""Consent for fetching a URL (Human-in-the-Loop). Architecture.md §6.4, SEC-REQ-11.

A pure function without I/O: the user's answer arrives through the `ask` callable that
the CLI passes. The CLI calls `ask` only when stdin is a terminal; otherwise it passes
`None`.

Consent is bound to the exact URL: a flag with a different URL means denial without
a question, not an attempt to ask again. An affirmative answer is `y` only: an empty
string and any other value are denials.
"""

from collections.abc import Callable

from injscan.errors import PolicyDenied

CHECK = "url.consent"


def check_consent(
    url: str, *, allowed: str | None = None, ask: Callable[[str], str] | None = None
) -> None:
    """Allows fetching the URL or raises `PolicyDenied("url.consent")`.

    `allowed` — the value of `--allow-url`; `ask` — the question function receiving
    the URL and returning the answer, or `None` when there is nobody to ask (no terminal).
    """
    if allowed is not None:
        if allowed == url:
            return
        raise PolicyDenied(CHECK, "--allow-url must repeat the target URL exactly")
    if ask is None:
        raise PolicyDenied(
            CHECK,
            "fetching a URL requires explicit consent: pass --allow-url with the same URL, "
            "or run in a terminal and confirm the request",
        )
    if ask(url).strip().lower() != "y":
        raise PolicyDenied(CHECK, "the request was not confirmed")
