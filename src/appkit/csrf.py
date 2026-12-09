"""Cross-site request forgery defences: an origin check and a form token."""

from __future__ import annotations

import hmac
import re
import secrets
from collections.abc import Awaitable, Callable
from urllib.parse import urlsplit

from fastapi import FastAPI, Request, Response
from fastapi.responses import PlainTextResponse

COOKIE_NAME = "__Host-csrf"
FIELD = "csrf_token"
# Long-lived: it is a random value, not a credential.
COOKIE_MAX_AGE_SECONDS = 30 * 24 * 3600

UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
# `none` is a navigation the user started, so carries no forged intent.
TRUSTED_SITES = frozenset({"same-origin", "none"})

# A cookie that doesn't look minted is replaced, so junk is never echoed into a page.
_TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
_FIELD_TAG = re.compile(rf"""<input\b[^>]*\bname=["']{FIELD}["'][^>]*>""")
_VALUE = re.compile(r"""\bvalue=["']([^"']*)["']""")
_DEFAULT_PORTS = {"http": "80", "https": "443"}

_NEW = "csrf_new_token"


def cross_site(request: Request) -> bool:
    """Whether a browser sent this request from another origin."""
    site = request.headers.get("sec-fetch-site")
    if site is not None:
        return site.lower() not in TRUSTED_SITES
    origin = request.headers.get("origin")
    if origin is None:
        return False
    # "null" is an opaque origin: a sandboxed frame, a data: URL, a file.
    if origin == "null":
        return True
    parts = urlsplit(origin)
    return _host(parts.netloc, parts.scheme) != _host(request.headers.get("host", ""), parts.scheme)


def _host(netloc: str, scheme: str) -> str:
    """`netloc` lowercased, without the scheme's default port, which a proxy
    may or may not have spelled out in `Host`."""
    netloc = netloc.lower()
    default = _DEFAULT_PORTS.get(scheme.lower())
    if default and netloc.endswith(f":{default}"):
        return netloc[: -len(default) - 1]
    return netloc


def token(request: Request) -> str:
    """The form token for this browser: its cookie's, or a new one set on this response."""
    minted: str | None = getattr(request.state, _NEW, None)
    if minted is not None:
        return minted
    existing = request.cookies.get(COOKIE_NAME, "")
    if _TOKEN.fullmatch(existing):
        return existing
    minted = secrets.token_urlsafe(32)
    setattr(request.state, _NEW, minted)
    return minted


def valid(request: Request, presented: str) -> bool:
    """Whether the form's `csrf_token` matches this browser's cookie."""
    expected = request.cookies.get(COOKIE_NAME, "")
    return bool(expected) and hmac.compare_digest(
        presented.encode("utf-8"), expected.encode("utf-8")
    )


def token_in(html: str) -> str:
    """The `csrf_token` field's value in a rendered page, for an app's tests,
    which post forms through a test client rather than a browser."""
    tag = _FIELD_TAG.search(html)
    value = _VALUE.search(tag.group(0)) if tag else None
    if value is None:
        raise ValueError(f"no {FIELD} field in the page")
    return value.group(1)


def install(app: FastAPI) -> None:
    """Refuse cross-site unsafe requests. Install it before `headers.install`."""

    @app.middleware("http")
    async def _csrf(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        if request.method in UNSAFE_METHODS and cross_site(request):
            return PlainTextResponse("Cross-site request refused", status_code=403)
        response = await call_next(request)
        minted = getattr(request.state, _NEW, None)
        if minted is not None:
            response.set_cookie(
                COOKIE_NAME,
                minted,
                max_age=COOKIE_MAX_AGE_SECONDS,
                path="/",
                secure=True,
                httponly=True,
                samesite="lax",
            )
        return response
