"""Security headers on every response."""

from __future__ import annotations

import logging
import os
import secrets
from collections.abc import Awaitable, Callable

from fastapi import FastAPI, Request, Response
from fastapi.responses import PlainTextResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from . import sentry

logger = logging.getLogger(__name__)

STATIC_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    # Superseded by CSP `frame-ancestors`, but still the only clickjacking
    # defence an older browser understands.
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cross-Origin-Embedder-Policy": "require-corp",
}

_METHODS = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}


def content_security_policy(nonce: str, form_action: tuple[str, ...] = ()) -> str:
    return "; ".join(
        (
            "default-src 'self'",
            f"script-src 'self' 'nonce-{nonce}'",
            "style-src 'self' 'unsafe-inline'",
            "object-src 'none'",
            "base-uri 'none'",
            " ".join(("form-action 'self'", *form_action)),
            "frame-ancestors 'none'",
        )
    )


def install(app: FastAPI) -> None:
    """Add the headers to every response, including errors and static files."""
    form_action = tuple(os.environ.get("CSP_FORM_ACTION", "").split())
    app.add_middleware(_LateCrashes)

    @app.middleware("http")
    async def _security_headers(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        nonce = secrets.token_urlsafe(16)
        request.state.csp_nonce = nonce
        try:
            response = await call_next(request)
        except Exception:
            # ServerErrorMiddleware sits outside this one, so its 500 would lack the headers.
            method, route = _method(request.scope), _route(request.scope)
            logger.exception(
                "unhandled error on %s %s",
                method,
                route,
                extra={"appkit_route": f"{method} {route}"},
            )
            response = PlainTextResponse("Internal Server Error", status_code=500)
        response.headers.update(STATIC_HEADERS)
        response.headers["Content-Security-Policy"] = content_security_policy(nonce, form_action)
        return response

    app.add_middleware(_SendErrors)


class _LateCrashes:
    """Reports what breaks after the response started, which the handler above never sees.

    Inside that handler, as it ends the response before it lets the exception out.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        started = False

        async def note_start(message: Message) -> None:
            nonlocal started
            started = started or message["type"] == "http.response.start"
            await send(message)

        try:
            await self.app(scope, receive, note_start)
        except Exception as exc:
            if started:
                sentry.crashed(exc, f"{_method(scope)} {_route(scope)}")
            raise


class _SendErrors:
    """Sends a request's errors before its response ends, as Cloud Run then takes the CPU away."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        async def send_errors_first(message: Message) -> None:
            # Before each message, as the client may have the whole response before the last.
            await sentry.sent()
            await send(message)

        try:
            await self.app(scope, receive, send_errors_first)
        except Exception as exc:
            if scope["type"] == "http":
                sentry.crashed(exc, f"{_method(scope)} {_route(scope)}")
            raise


def _method(scope: Scope) -> str:
    return scope["method"] if scope["method"] in _METHODS else "another method"


def _route(scope: Scope) -> str:
    """The matched route's template, as the path itself can hold personal data."""
    # An included router's route has its path without the prefix; FastAPI's context has both.
    included = scope.get("fastapi", {}).get("effective_route_context")
    route = scope.get("route")
    return getattr(included, "path", "") or getattr(route, "path", "") or "(route unknown)"
