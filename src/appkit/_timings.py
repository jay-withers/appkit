"""How long each page took, sent to Sentry for appkit.sentry.

What leaves is an allowlist, as in appkit.sentry.
"""

from __future__ import annotations

import logging
import math
import re
import sys
import time
import uuid
from collections.abc import Callable, Iterable
from contextvars import ContextVar
from datetime import UTC, datetime
from functools import wraps
from inspect import iscoroutinefunction
from typing import Any

from .sentry import _pick, known_method

# The fields a timing may have, each with the ones inside it. None is a plain value.
_ALLOWED: dict[str, Any] = {
    "event_id": None,
    "type": None,
    "transaction": None,
    "transaction_info": {"source": None},
    "start_timestamp": None,
    "timestamp": None,
    "platform": None,
    "release": None,
    "environment": None,
    "tags": {"service": None, "cloud": None},
    "sdk": {"name": None, "version": None},
    "contexts": {
        "trace": {
            "trace_id": None,
            "span_id": None,
            "op": None,
            "status": None,
            "data": {"http.response.status_code": None, "appkit.calls_not_sent": None},
        }
    },
    "spans": [
        {
            "trace_id": None,
            "span_id": None,
            "parent_span_id": None,
            "op": None,
            "description": None,
            "status": None,
            "start_timestamp": None,
            "timestamp": None,
            "data": {
                "http.request.method": None,
                "server.address": None,
                "http.response.status_code": None,
                "error.type": None,
            },
        }
    ],
}

# Probes, what comes with every page, and sign-in callbacks, whose URLs carry a code.
_UNTIMED = {
    "/health",
    "/healthz",
    "/ready",
    "/readyz",
    "/favicon.ico",
    "/icon.svg",
    "/icons/{name}",
    "/manifest.json",
    "/login/google/callback",
    "/login/microsoft/callback",
}

# The free plan's 5 million spans a month is shared by every app. A page is one, as is each call:
# four apps at this rate all month send 4.5 million.
_WINDOW_SECONDS = 3600
_PER_WINDOW = 1500
_CALLS_PER_PAGE = 50

_HOST = re.compile(r"[\w.-]{1,253}|\[?[\da-fA-F:.]{2,45}\]?")

logger = logging.getLogger(__name__)

_page: ContextVar[Page | None] = ContextVar("appkit_page", default=None)


class Timer:
    """Times pages, and sends each by a client of its own.

    Sharing the errors' client would make an error wait behind the timings queued before it.
    """

    def __init__(self, client: Any, tags: dict[str, str], untimed: Iterable[str]) -> None:
        self._client = client
        self._tags = tags
        # And "", the route of a request that matched none.
        self.untimed = {"", *_UNTIMED, *untimed}
        self.sentry_host = client.parsed_dsn.host
        self._started = -math.inf
        self._spans = 0

    def start(self) -> Page:
        _measure_calls()
        page = Page(self)
        _page.set(page)
        return page

    def trace(self) -> dict[str, str] | None:
        """What ties an error to the page it happened in."""
        page = _page.get()
        return page.trace if page and not page.answered else None

    def send(self, fields: dict[str, Any]) -> None:
        if not self._within_cap(1 + len(fields["spans"])):
            return
        from sentry_sdk.client import SDK_INFO
        from sentry_sdk.envelope import Envelope, Item, PayloadRef

        event = fields | {
            "event_id": uuid.uuid4().hex,
            "type": "transaction",
            "platform": "python",
            "release": self._client.options["release"],
            "environment": self._client.options["environment"],
            "tags": self._tags,
            "sdk": SDK_INFO,
        }
        sent_at = datetime.now(UTC).isoformat()
        envelope = Envelope(headers={"event_id": event["event_id"], "sent_at": sent_at})
        # By hand, as this SDK's capture_event would label it an error.
        envelope.add_item(Item(PayloadRef(json=_pick(event, _ALLOWED)), type="transaction"))
        self._client.transport.capture_envelope(envelope)

    def _within_cap(self, spans: int) -> bool:
        now = time.monotonic()
        if now - self._started >= _WINDOW_SECONDS:
            self._started, self._spans = now, 0
        if self._spans + spans > _PER_WINDOW:
            return False
        self._spans += spans
        return True

    def flush(self, seconds: float) -> None:
        self._client.flush(seconds)


class Page:
    """One request, until the first of its answer's body."""

    def __init__(self, timer: Timer) -> None:
        self._timer = timer
        self.trace = {"trace_id": uuid.uuid4().hex, "span_id": uuid.uuid4().hex[:16]}
        self._status = 0
        self._empty = False
        self.answered = self.broke = False
        self._sent = False
        # The wall clock can jump, so it only places the page in the day.
        self._wall, self._began = time.time(), time.perf_counter()
        self.ended: float | None = None
        self._calls: list[Call] = []
        self._calls_not_sent = 0

    def answering(self, message: Any) -> None:
        """Note what is about to be sent to the caller."""
        if message["type"] == "http.response.start":
            self._status = message["status"]
            nothing = (b"content-length", b"0") in message.get("headers", ())
            self._empty = nothing or self._status in (204, 304)
        elif self.ended is None:
            self.ended = time.perf_counter()
            # Starlette ends a stream that broke with an empty body too, and only then raises.
            self.answered = self._empty or bool(message.get("body"))

    def call(self, method: str, host: str) -> Call | None:
        """Start timing a call the page waits on."""
        if host == self._timer.sentry_host:
            return None
        if len(self._calls) >= _CALLS_PER_PAGE:
            self._calls_not_sent += 1
            return None
        call = Call(self, method, host)
        self._calls.append(call)
        return call

    def finish(self, method: str, route: str) -> None:
        """Send the timing, once. Never raises."""
        if self._sent:
            return
        self._sent = True
        try:
            if route not in self._timer.untimed:
                self._send(f"{method} {route}")
        except Exception as failure:
            logger.warning("a timing was not sent to Sentry: %s", type(failure).__name__)

    def _send(self, name: str) -> None:
        outcome = _outcome(self._status)
        if self.broke and not self.answered:
            outcome = "internal_error"
        elif self.ended is None:
            outcome = "cancelled"
        self.ended = ended = self.ended or time.perf_counter()
        self._timer.send(
            {
                "transaction": name,
                "transaction_info": {"source": "route"},
                "start_timestamp": self._wall,
                "timestamp": self._at(ended),
                "contexts": {
                    "trace": self.trace
                    | {"op": "http.server", "status": outcome}
                    | {
                        "data": _known(
                            {
                                "http.response.status_code": self._status,
                                "appkit.calls_not_sent": self._calls_not_sent,
                            }
                        )
                    }
                },
                "spans": [self._span(call, ended) for call in self._calls],
            }
        )

    def _span(self, call: Call, page_ended: float) -> dict[str, Any]:
        method = call.method if call.method == "CONNECT" else known_method(call.method)
        return {
            "trace_id": self.trace["trace_id"],
            "span_id": uuid.uuid4().hex[:16],
            "parent_span_id": self.trace["span_id"],
            "op": "http.client",
            "description": f"{method} {call.host}",
            "status": "internal_error" if call.error else _outcome(call.status),
            "start_timestamp": self._at(call.began),
            "timestamp": self._at(min(call.ended, page_ended)),
            "data": _known(
                {
                    "http.request.method": method,
                    "server.address": call.host,
                    "http.response.status_code": call.status,
                    "error.type": call.error,
                }
            ),
        }

    def _at(self, moment: float) -> float:
        return self._wall + moment - self._began


class Call:
    """One HTTP request a page waits on."""

    def __init__(self, page: Page, method: str, host: str) -> None:
        self.page = page
        self.method = method
        self.host = host
        self.status = 0
        self.error = ""
        self.began = time.perf_counter()
        self.ended = math.inf

    def answered(self, status: int) -> None:
        self.status, self.error = status, ""
        self.ended = time.perf_counter()

    def failed(self, exc: BaseException) -> None:
        self.error = type(exc).__qualname__
        self.ended = time.perf_counter()


def _begin(method: str, host: str) -> Call | None:
    page = _page.get()
    if page is None or page.ended:
        return None
    # urllib.request leaves a URL's user name and password in front of the host.
    host = host.rpartition("@")[2]
    return page.call(method, host if _HOST.fullmatch(host) else "(host unknown)")


# Where an http.client connection keeps the call it is making, and a response the one it answers.
_CALL = "_appkit_call"


def _connecting(connection: Any) -> Call | None:
    return _making(connection) or _putting(connection, "CONNECT")


def _putting(connection: Any, method: str, *args: Any, **kwargs: Any) -> Call | None:
    call = _making(connection)
    if call and call.method == "CONNECT":
        call.method = method
    else:
        call = connection.__dict__[_CALL] = _begin(method, connection.host)
    return call


def _making(connection: Any, *args: Any) -> Call | None:
    call = connection.__dict__.get(_CALL)
    # A pooled connection can still hold the call of an earlier page.
    return call if call and call.page is _page.get() else None


def _getting(connection: Any) -> Call | None:
    return connection.__dict__.pop(_CALL, None)


def _got(call: Call, response: Any) -> None:
    call.answered(response.status)
    response.__dict__[_CALL] = call


def _reading(response: Any) -> Call | None:
    return response.__dict__.pop(_CALL, None)


def _body(response: Any, *args: Any, **kwargs: Any) -> Call | None:
    # urllib3's response holds http.client's.
    return getattr(response, "_original_response", response).__dict__.get(_CALL)


def _read(call: Call, result: Any) -> None:
    call.ended = time.perf_counter()


def _handling(transport: Any, request: Any) -> Call | None:
    return _begin(request.method, request.url.host)


def _handled(call: Call, response: Any) -> None:
    call.answered(response.status_code)


def _nothing(call: Call, result: Any) -> None: ...


def _around(
    before: Callable[..., Call | None], after: Callable[[Call, Any], None] = _nothing
) -> Callable[[Any], Any]:
    """A wrapper for a method, whose own result and exceptions pass through untouched."""

    def wrap(original: Any) -> Any:
        @wraps(original)
        def measured(*args: Any, **kwargs: Any) -> Any:
            call = _quietly(before, *args, **kwargs)
            try:
                result = original(*args, **kwargs)
            except BaseException as exc:
                if call:
                    call.failed(exc)
                raise
            if call:
                _quietly(after, call, result)
            return result

        @wraps(original)
        async def measured_async(*args: Any, **kwargs: Any) -> Any:
            call = _quietly(before, *args, **kwargs)
            try:
                result = await original(*args, **kwargs)
            except BaseException as exc:
                if call:
                    call.failed(exc)
                raise
            if call:
                _quietly(after, call, result)
            return result

        return measured_async if iscoroutinefunction(original) else measured

    return wrap


def _quietly(hook: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    try:
        return hook(*args, **kwargs)
    except Exception:
        return None


# Every library but httpx ends up in http.client. urllib3 connects by itself, before its request.
_unmeasured = [
    ("http.client", "HTTPConnection", "putrequest", _around(_putting)),
    ("http.client", "HTTPConnection", "send", _around(_making)),
    ("http.client", "HTTPConnection", "getresponse", _around(_getting, _got)),
    # What http.client calls once a body has been read to its end.
    ("http.client", "HTTPResponse", "_close_conn", _around(_reading, _read)),
    *[
        ("http.client", "HTTPResponse", method, _around(_body))
        for method in ("read", "read1", "readinto", "readline", "_safe_read")
    ],
    # urllib3 finds some cut-off bodies itself, and reads the sizes of chunks past http.client.
    ("urllib3.response", "HTTPResponse", "read", _around(_body)),
    ("urllib3.response", "HTTPResponse", "_update_chunk_length", _around(_body)),
    ("urllib3.connection", "HTTPConnection", "connect", _around(_connecting)),
    ("urllib3.connection", "HTTPSConnection", "connect", _around(_connecting)),
    *[
        (module, transport, method, _around(_handling, _handled))
        for module in ("httpx", "httpx2")
        for transport, method in (
            ("HTTPTransport", "handle_request"),
            ("AsyncHTTPTransport", "handle_async_request"),
        )
    ],
]


def _measure_calls() -> None:
    """Wrap each method once its module is in use, which can be long after start-up."""
    for point in _unmeasured[:]:
        module, owner, name, wrap = point
        if found := getattr(sys.modules.get(module), owner, None):
            _unmeasured.remove(point)
            setattr(found, name, wrap(getattr(found, name)))


def _outcome(status: int) -> str:
    """Sentry's word for an HTTP status, 0 being a caller that left before there was one."""
    if not status:
        return "cancelled"
    if status < 400:
        return "ok"
    return "internal_error" if status >= 500 else "invalid_argument"


def _known(fields: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in fields.items() if value}
