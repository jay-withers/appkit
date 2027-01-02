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


class _SendErrors:
    """Sends a request's errors before its response ends, as Cloud Run then takes the CPU away.

    Its timing, if timings are on, goes without the response waiting.

    Also reports what breaks after the response started, which the handler above never sees.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        unsent = sentry.watch()
        page = sentry.page()

        async def send_errors_first(message: Message) -> None:
            # Before each message, as the client may have the whole response before the last.
            if unsent:
                await sentry.sent(unsent)
            if page:
                page.answering(message)
            await send(message)
            if page and page.answered:
                finish()

        def finish() -> None:
            if page:
                page.finish(_method(scope), _template(scope) or _plain_template(scope))

        try:
            await self.app(scope, receive, send_errors_first)
        except Exception as exc:
            sentry.crashed(exc, f"{_method(scope)} {_route(scope)}")
            if page:
                page.broke = True
            raise
        finally:
            finish()


def _method(scope: Scope) -> str:
    return sentry.known_method(scope["method"])


def _route(scope: Scope) -> str:
    return _template(scope) or "(route unknown)"


def _template(scope: Scope) -> str:
    """The matched route's template, or "", as the path itself can hold personal data."""
    # An included router's route has its path without the prefix; FastAPI's context has both.
    included = scope.get("fastapi", {}).get("effective_route_context")
    route = scope.get("route")
    return getattr(included, "path", "") or getattr(route, "path", "")


def _plain_template(scope: Scope) -> str:
    """The same for a Starlette `Route`, such as /mcp's, which FastAPI doesn't name."""
    routes = getattr(scope.get("router"), "routes", ())
    found = (route for route in routes if getattr(route, "endpoint", None) is scope.get("endpoint"))
    return getattr(next(found, None), "path", "") if "endpoint" in scope else ""
