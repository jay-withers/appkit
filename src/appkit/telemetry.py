"""Traces and logs, sent straight to an OTLP/HTTP endpoint and flushed before exit.

What leaves is an allowlist, as anything a request carries can be personal or a secret.
"""

from __future__ import annotations

import logging
import os
import re
import threading
import time
import traceback
from collections.abc import Iterable, Mapping, Sequence
from contextlib import suppress
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from fastapi import FastAPI
    from opentelemetry.sdk.logs import LoggerProvider
    from opentelemetry.sdk.trace import ReadableSpan
    from opentelemetry.trace import Span
    from starlette.types import ASGIApp, Receive, Scope, Send

# Probes, and the sign-in callbacks.
_UNTRACED = r"/(?:(?:health|ready)z?|login/[^/]+/callback)/?"

_METHOD = "http.request.method"
_ROUTE = "http.route"
_HOST = "server.address"
_STATUS = "http.response.status_code"

logger = logging.getLogger(__name__)

_providers: tuple[Any, ...] = ()
_requests_traced = False


def configure(
    *,
    service: str,
    version: str,
    cloud: str,
    endpoint: str,
    headers: Mapping[str, str],
    loggers: Iterable[str],
) -> bool:
    """Start exporting; False, with nothing set up, without an endpoint or a header's value.

    `headers` carry the key the endpoint wants. `loggers` are the app's own, each with its
    children. Only the first call that sets it up counts.
    """
    global _providers

    names = set(loggers)
    if names & {"", "root"}:
        raise ValueError("name the app's loggers: the root logger has every library's lines")
    if _providers:
        return True
    sent = {name: value.strip() for name, value in headers.items()}
    # A bare scheme is what f"Basic {key}" makes of an empty key.
    if not endpoint or not sent or {v.lower() for v in sent.values()} & {"", "basic", "bearer"}:
        return False
    # requests would refuse one with an error that quotes it, which the exporter logs.
    if bad := [name for name, value in sent.items() if not re.fullmatch(r"[ -~]+", value)]:
        logger.warning("telemetry is off: unusable value for header %s", ", ".join(bad))
        return False

    from opentelemetry.exporter.otlp.proto.http.log_exporter import OTLPLogExporter
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
    from opentelemetry.sdk.logs import LoggerProvider
    from opentelemetry.sdk.logs.export import BatchLogRecordProcessor
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor, SpanExportResult

    base = endpoint.rstrip("/")
    _ignore_trace_headers()
    os.environ["OTEL_SEMCONV_STABILITY_OPT_IN"] = "http"
    resource = Resource(
        {"service.name": service, "service.version": version, "cloud.provider": cloud}
    )
    traces = TracerProvider(resource=resource, shutdown_on_exit=False)

    class Exporter(OTLPSpanExporter):
        def export(self, spans: Sequence[ReadableSpan]) -> SpanExportResult:
            return super().export([_allowed(span) for span in spans])

    exporter = Exporter(f"{base}/v1/traces", headers=sent)
    traces.add_span_processor(BatchSpanProcessor(exporter))

    logs = LoggerProvider(resource=resource, shutdown_on_exit=False)
    logs.add_log_record_processor(
        BatchLogRecordProcessor(OTLPLogExporter(f"{base}/v1/logs", headers=sent))
    )
    handler = _Handler(logs)
    # All looked up first, which is what links each to its parents.
    for named in [logging.getLogger(name) for name in names]:
        if not _reaches(named, names):
            named.addHandler(handler)

    _providers = (traces, logs)
    return True


def _reaches(child: logging.Logger, names: set[str]) -> bool:
    """Whether `child`'s lines already go up to one of the named loggers."""
    while child.propagate and child.parent:
        child = child.parent
        if child.name in names:
            return True
    return False


def instrument(app: FastAPI) -> None:
    """Trace `app`'s requests and every `requests` call. Call it before the app starts."""
    global _requests_traced

    if not _providers:
        return

    from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
    from opentelemetry.instrumentation.requests import RequestsInstrumentor

    if not RequestsInstrumentor().is_instrumented_by_opentelemetry:
        RequestsInstrumentor().instrument(tracer_provider=_providers[0])
        _requests_traced = True
    elif not _requests_traced:
        logger.warning("outbound calls aren't traced: something else already instrumented requests")
    if getattr(app, "_is_instrumented_by_opentelemetry", False):
        if not any(added.cls is _QuietProbes for added in app.user_middleware):
            logger.warning("requests aren't traced: something else already instrumented the app")
        return
    FastAPIInstrumentor.instrument_app(
        app,
        tracer_provider=_providers[0],
        server_request_hook=_offer_recorder,
        # Anchored past the host, which can be health.example.com.
        excluded_urls=f"^[a-z]+://[^/]*{_UNTRACED}$",
        exclude_spans=["receive", "send"],
    )
    app.add_middleware(_QuietProbes)


def _offer_recorder(span: Span, scope: Scope) -> None:
    # For appkit.headers, which turns an exception into a response before the span sees it.
    def record(exc: Exception) -> None:
        # The SDK reads the exception's text, which can itself raise.
        with suppress(Exception):
            span.record_exception(exc)

    scope["appkit.record_exception"] = record


def flush(timeout_millis: int = 5_000) -> None:
    """Send what is buffered, within `timeout_millis` in total. Never raises."""
    # Threads, as the SDK's own flush ignores its timeout.
    deadline = time.monotonic() + timeout_millis / 1000
    threads = [
        threading.Thread(target=_flush, args=(provider, timeout_millis), daemon=True)
        for provider in _providers
    ]
    # None can start once Python is exiting.
    with suppress(RuntimeError):
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(max(0, deadline - time.monotonic()))


def _flush(provider: Any, timeout_millis: int) -> None:
    try:
        provider.force_flush(timeout_millis)
    except Exception as exc:
        logger.warning("flushing telemetry failed: %s", type(exc).__name__)


class _Handler(logging.Handler):
    """Exports a line's message and level, with none of its `extra` fields."""

    def __init__(self, provider: LoggerProvider) -> None:
        super().__init__()
        self._provider = provider

    def emit(self, record: logging.LogRecord) -> None:
        from opentelemetry.instrumentation.utils import is_instrumentation_enabled
        from opentelemetry.logs import SeverityNumber

        # Off while exporting: a failed export's own lines would need exporting too, for ever.
        if not is_instrumentation_enabled():
            return
        try:
            self._provider.get_logger(record.name).emit(
                timestamp=int(record.created * 1e9),
                # DEBUG, INFO, WARNING, ERROR and CRITICAL are 10 to 50, and 5 to 21 here.
                severity_number=SeverityNumber(min(max(record.levelno // 10, 0), 5) * 4 + 1),
                severity_text=record.levelname,
                body=_cleaned(record.getMessage()),
                attributes=_exception(record),
            )
        except Exception:
            self.handleError(record)


def _cleaned(text: str) -> str:
    """`text` without the query, fragment or login of any URL in it."""
    # Loose, and not only after a host: urllib3 names a URL by its path alone.
    return re.sub(r"""(?<=//)[^/?\#\s"<>]*@|\?[^\s"<>]+|(?<=[^\s(\[])\#[^\s"<>]+""", "", text)


def _exception(record: logging.LogRecord) -> dict[str, str]:
    """The type and stack of the exception logged and of its causes, without their messages."""
    exc = record.exc_info[1] if record.exc_info else None
    if exc is None:
        return {}
    kind, parts, seen = type(exc).__qualname__, [], set()
    while exc is not None and id(exc) not in seen:
        seen.add(id(exc))
        frames = "".join(traceback.format_tb(exc.__traceback__))
        parts.append(f"{type(exc).__qualname__}\n{frames}")
        exc = exc.__cause__ or (None if exc.__suppress_context__ else exc.__context__)
    return {
        "exception.type": kind,
        "exception.stacktrace": _cleaned("\ncaused by ".join(parts)),
    }


class _QuietProbes:
    """Leaves out the calls an untraced request makes: they would be traces of their own."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        from opentelemetry.instrumentation.utils import suppress_http_instrumentation

        if re.fullmatch(_UNTRACED, scope.get("path", "")):
            with suppress_http_instrumentation():
                await self.app(scope, receive, send)
        else:
            await self.app(scope, receive, send)


def _ignore_trace_headers() -> None:
    """Read and send none, for the whole process.

    A caller's could join our traces to theirs or turn sampling off (Cloud Run's front end
    sends some too), and ours are no business of the hosts we call.
    """
    from opentelemetry.context import get_current
    from opentelemetry.propagate import set_global_textmap
    from opentelemetry.propagators.textmap import TextMapPropagator

    class Ignore(TextMapPropagator):
        def extract(self, carrier: Any, context: Any = None, getter: Any = None) -> Any:
            return get_current() if context is None else context

        def inject(self, carrier: Any, context: Any = None, setter: Any = None) -> None:
            pass

        @property
        def fields(self) -> set[str]:
            return set()

    set_global_textmap(Ignore())


def _allowed(span: ReadableSpan) -> ReadableSpan:
    """A new span holding only what may leave: no events, links or status description."""
    from opentelemetry.sdk.trace import ReadableSpan
    from opentelemetry.trace import SpanKind, Status

    # A server span's own address is the caller's Host header.
    target = _HOST if span.kind is SpanKind.CLIENT else _ROUTE
    found = span.attributes or {}
    attributes = {key: found[key] for key in (_METHOD, target, _STATUS) if key in found}
    if span.kind is not SpanKind.CLIENT:
        for event in span.events:
            if kind := (event.attributes or {}).get("exception.type"):
                attributes["error.type"] = kind
    return ReadableSpan(
        # Background tasks have neither.
        name=" ".join(str(attributes[k]) for k in (_METHOD, target) if k in attributes)
        or "background task",
        context=span.context,
        parent=span.parent,
        resource=span.resource,
        attributes=attributes,
        kind=span.kind,
        status=Status(span.status.status_code),
        start_time=span.start_time,
        end_time=span.end_time,
        instrumentation_scope=span.instrumentation_scope,
    )
