"""Errors sent to Sentry and, for a server that asks, how long its pages took.

What leaves is an allowlist, as an exception's message or a log line's arguments can hold anything.
"""

from __future__ import annotations

import atexit
import logging
import math
import sys
import threading
import time
import traceback
from collections import Counter
from collections.abc import Iterable
from contextlib import suppress
from contextvars import ContextVar
from pathlib import PurePath
from types import FrameType, TracebackType
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from sentry_sdk.types import Event, Hint

    from ._timings import Page, Timer

_MAX_EXCEPTIONS = 10
_MAX_FRAMES = 50

# The fields an event may have, each with the ones inside it. None is a plain value.
_ALLOWED: dict[str, Any] = {
    "event_id": None,
    "timestamp": None,
    "platform": None,
    "level": None,
    "logger": None,
    "logentry": {"message": None},
    "transaction": None,
    "release": None,
    "environment": None,
    "tags": {"service": None, "cloud": None, "job": None},
    "sdk": {"name": None, "version": None},
    "contexts": {"trace": {"trace_id": None, "span_id": None}},
    "exception": {
        "values": [
            {
                "type": None,
                "module": None,
                "mechanism": {
                    "type": None,
                    "handled": None,
                    "source": None,
                    "exception_id": None,
                    "parent_id": None,
                    "is_exception_group": None,
                },
                "stacktrace": {
                    "frames": [
                        {
                            "module": None,
                            "function": None,
                            "filename": None,
                            "lineno": None,
                            "in_app": None,
                        }
                    ]
                },
            }
        ]
    },
}

# The free plan's 5,000 a month is shared by every app, and one loop could use it in a night.
_WINDOW_SECONDS = 3600
_PER_WINDOW = 20
_PER_LINE = 10
_PER_KIND = 5

# Being told to stop, or a caller hanging up. Names, as Starlette may not be installed.
_NOT_ERRORS = {"CancelledError", "ClientDisconnect", "KeyboardInterrupt", "SystemExit"}

_METHODS = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}

# When an exception was sent, kept on it. Long enough for it to travel up the stack.
_REPORTED = "_appkit_reported"
_REPORTED_SECONDS = 60

# How long a response waits for its errors to go, and how long none do after one waited in vain.
_WAIT_SECONDS = 2.0
_NO_WAIT_SECONDS = 60

logger = logging.getLogger(__name__)

_reporter: _Reporter | None = None
_unsent: ContextVar[list[bool] | None] = ContextVar("appkit_unsent", default=None)
_no_wait_until = -math.inf
_turn = threading.Lock()


def configure(
    *,
    service: str,
    version: str,
    cloud: str,
    environment: str,
    dsn: str,
    loggers: Iterable[str],
    job: str = "",
    timings: bool = False,
    untimed: Iterable[str] = (),
) -> bool:
    """Start sending errors; False, with nothing set up, without a usable `dsn`. Never raises.

    `loggers` are the app's own, each with its children. `job` names a background job, whose
    errors are sent before it exits. `timings` also sends a server's page timings, but for the
    routes in `untimed`. Only the first call that sets it up counts.
    """
    global _reporter

    if _reporter:
        return True
    if not dsn or not dsn.strip():
        return False
    try:
        names = set(loggers)
        client = _connect(dsn.strip(), f"{service}@{version}", environment)
    except Exception as exc:
        # The type alone, as the text can quote the DSN.
        logger.warning("Sentry is off: %s", type(exc).__name__)
        return False
    if names & {"", "root"}:
        logger.warning(
            "Sentry is off: name the app's loggers, as the root logger has every library's lines"
        )
        return False

    tags = {"service": service, "cloud": cloud} | ({"job": job} if job else {})
    reporter = _Reporter(client, names, tags)
    handler = _Handler(reporter)
    names.add("appkit")
    # All looked up first, which is what links each to its parents.
    for named in [logging.getLogger(name) for name in names]:
        if not _reaches(named, names):
            named.addHandler(handler)
    _hook_uncaught(reporter)
    # A server flushes at the end of its lifespan, and a second wait could outlast its host's.
    if job:
        atexit.register(flush)
    _reporter = reporter
    if timings and not job:
        try:
            from ._timings import Timer

            timed = _connect(dsn.strip(), f"{service}@{version}", environment)
            reporter.timer = Timer(timed, tags, untimed)
        except Exception as exc:
            logger.warning("Sentry timings are off: %s", type(exc).__name__)
    return True


def _connect(dsn: str, release: str, environment: str) -> Any:
    import sentry_sdk

    # Not sentry_sdk.init: this client is ours alone, so nothing else in the process sends by it.
    return sentry_sdk.Client(
        dsn=dsn,
        release=release,
        environment=environment,
        before_send=_allowed,
        default_integrations=False,
        auto_enabling_integrations=False,
        attach_stacktrace=False,
        auto_session_tracking=False,
        send_client_reports=False,
        enable_backpressure_handling=False,
        # Each of these is otherwise read from a SENTRY_ variable.
        debug=False,
        spotlight=False,
    )


def flush(timeout_millis: int = 5_000) -> None:
    """Send what is buffered, errors first, within `timeout_millis`. Never raises."""
    deadline = time.monotonic() + timeout_millis / 1000
    _flush_errors(timeout_millis / 1000)
    if _reporter and _reporter.timer:
        with suppress(Exception):
            _reporter.timer.flush(max(0, deadline - time.monotonic()))


def _flush_errors(seconds: float) -> None:
    if _reporter:
        with suppress(Exception):
            _reporter.client.flush(seconds)


def page() -> Page | None:
    """For appkit.headers: start timing a request, if timings are on."""
    with suppress(Exception):
        return _reporter.timer.start() if _reporter and _reporter.timer else None
    return None


def crashed(exc: Exception, route: str) -> None:
    """For appkit.headers: report what broke a request whose response had already started."""
    if _reporter:
        _reporter.uncaught(exc, "asgi", route)


def known_method(method: str) -> str:
    """`method`, unless the caller made it up."""
    return method if method in _METHODS else "another method"


def watch() -> list[bool]:
    """For appkit.headers: what fills when this request, or what it starts, makes an event."""
    unsent: list[bool] = []
    _unsent.set(unsent)
    return unsent


async def sent(unsent: list[bool]) -> None:
    """For appkit.headers: wait a moment for a request's events to go. Never raises."""
    global _no_wait_until

    unsent.clear()
    if not _reporter or time.monotonic() < _no_wait_until:
        return
    import anyio.to_thread

    # A limiter of its own, as the app's worker threads can all be busy.
    alone = anyio.CapacityLimiter(1)
    with suppress(Exception), anyio.move_on_after(_WAIT_SECONDS) as wait:
        await anyio.to_thread.run_sync(_flush_in_turn, abandon_on_cancel=True, limiter=alone)
    if wait.cancelled_caught:
        _no_wait_until = time.monotonic() + _NO_WAIT_SECONDS


def _flush_in_turn() -> None:
    """Flush, or give up soon after the response that waited has.

    The SDK's flushes queue for its lock whatever their timeouts, which would hold up the one
    at shutdown.
    """
    deadline = time.monotonic() + _WAIT_SECONDS + 0.1
    if _turn.acquire(timeout=_WAIT_SECONDS):
        try:
            _flush_errors(max(0, deadline - time.monotonic()))
        finally:
            _turn.release()


def _hook_uncaught(reporter: _Reporter) -> None:
    """Report what ends the process or a thread, after it is printed as before."""
    print_uncaught, print_in_thread = sys.excepthook, threading.excepthook

    def uncaught(
        kind: type[BaseException], exc: BaseException, trace: TracebackType | None
    ) -> None:
        print_uncaught(kind, exc, trace)
        reporter.uncaught(exc, "excepthook")

    def uncaught_in_thread(args: threading.ExceptHookArgs) -> None:
        print_in_thread(args)
        reporter.uncaught(args.exc_value, "threading")

    sys.excepthook, threading.excepthook = uncaught, uncaught_in_thread


class _Reporter:
    """Builds each event, up to the cap, and hands it to the SDK's own thread."""

    def __init__(self, client: Any, own: set[str], tags: dict[str, str]) -> None:
        self.client = client
        self.timer: Timer | None = None
        # `python -m` runs the app's module under this name.
        self._own = {*own, "__main__"}
        self._tags = tags
        # Reentrant, as a finaliser or signal handler can log an error while this is held.
        self._lock = threading.RLock()
        self._started = -math.inf
        self._sent: Counter[tuple[object, ...]] = Counter()

    def logged(self, record: logging.LogRecord) -> None:
        exc = record.exc_info[1] if record.exc_info else None
        # An object logged as the message is often an exception, whose text stays here.
        message = record.msg if isinstance(record.msg, str) else type(record.msg).__name__
        fields: dict[str, Any] = {
            "level": "fatal" if record.levelno >= logging.CRITICAL else "error",
            "logger": record.name,
            "logentry": {"message": message},
        }
        # Set by appkit.headers.
        if route := getattr(record, "appkit_route", ""):
            fields["transaction"] = route
        self._report(fields, (record.name, message, route), exc, "logging")

    def uncaught(self, exc: BaseException | None, mechanism: str, route: str = "") -> None:
        if exc is not None:
            fields = {"level": "error", "transaction": route} if route else {"level": "fatal"}
            self._report(fields, (mechanism, route), exc, mechanism)

    def _report(
        self,
        fields: dict[str, Any],
        kind: tuple[str, ...],
        exc: BaseException | None,
        mechanism: str,
    ) -> None:
        try:
            cause: tuple[object, ...] = ()
            if exc is not None:
                name = type(exc).__qualname__
                if name in _NOT_ERRORS or _already_reported(exc):
                    return
                root = {"type": mechanism, "handled": mechanism == "logging"}
                values = _exceptions(exc, root, self._own)
                fields["exception"] = {"values": values}
                kind, cause = (*kind, name), _cause(values)
            if not self._within_cap(kind, cause):
                return
            if self.timer and (trace := self.timer.trace()):
                fields["contexts"] = {"trace": trace}
            sent = self.client.capture_event(fields | {"tags": self._tags})
            if sent and (unsent := _unsent.get()) is not None:
                unsent.append(True)
            if sent and exc is not None:
                # A class can refuse new attributes.
                with suppress(Exception):
                    setattr(exc, _REPORTED, time.monotonic())
        except Exception as failure:
            logger.warning("an error was not sent to Sentry: %s", type(failure).__name__)

    def _within_cap(self, kind: tuple[str, ...], cause: tuple[object, ...]) -> bool:
        with self._lock:
            now = time.monotonic()
            if now - self._started >= _WINDOW_SECONDS:
                self._started = now
                self._sent.clear()
            limits = {(): _PER_WINDOW, kind: _PER_LINE, (kind, cause): _PER_KIND}
            if any(self._sent[key] >= limit for key, limit in limits.items()):
                return False
            self._sent.update(limits.keys())
            return True


def _already_reported(exc: BaseException) -> bool:
    """Whether `exc`, or what it was raised from, has just been."""
    link: BaseException | None = exc
    seen: set[int] = set()
    while link is not None and id(link) not in seen:
        seen.add(id(link))
        if time.monotonic() - getattr(link, _REPORTED, -math.inf) < _REPORTED_SECONDS:
            return True
        link = link.__cause__
    return False


def _cause(values: list[dict[str, Any]]) -> tuple[object, ...]:
    """What tells one failure from another logged by the same line.

    The innermost frame is often a library's, shared by every caller, so the app's count too.
    """
    return tuple(
        (
            value["type"],
            frozenset(
                (frame["module"], frame["function"], frame["lineno"])
                for frame in value["stacktrace"]["frames"]
                if frame["in_app"] or frame is value["stacktrace"]["frames"][-1]
            ),
        )
        for value in values
    )


def _reaches(child: logging.Logger, names: set[str]) -> bool:
    """Whether `child`'s lines already go up to one of the named loggers."""
    while child.propagate and child.parent:
        child = child.parent
        if child.name in names:
            return True
    return False


class _Handler(logging.Handler):
    def __init__(self, reporter: _Reporter) -> None:
        super().__init__()
        self.reporter = reporter

    def emit(self, record: logging.LogRecord) -> None:
        # Python prints a line no handler takes, and would stop because this one is here.
        last = logging.lastResort
        if last and record.levelno >= last.level and _unhandled(record.name):
            last.handle(record)
        if record.levelno >= logging.ERROR:
            self.reporter.logged(record)


def _unhandled(name: str) -> bool:
    """Whether no handler but ours takes the lines of the logger called `name`."""
    current: logging.Logger | None = logging.getLogger(name)
    while current:
        if any(not isinstance(handler, _Handler) for handler in current.handlers):
            return False
        current = current.parent if current.propagate else None
    return True


def _exceptions(
    exc: BaseException, mechanism: dict[str, Any], own: set[str]
) -> list[dict[str, Any]]:
    """`exc`, its causes and any group's members, as types and frames without their messages."""
    values: list[dict[str, Any]] = []
    seen: set[int] = set()
    pending = [(exc, mechanism)]
    while pending and len(values) < _MAX_EXCEPTIONS:
        exc, mechanism = pending.pop(0)
        if id(exc) in seen:
            continue
        seen.add(id(exc))
        mechanism["exception_id"] = number = len(values)
        found = [("__cause__", exc.__cause__)]
        if not exc.__suppress_context__:
            found.append(("__context__", exc.__context__))
        if isinstance(exc, BaseExceptionGroup):
            mechanism["is_exception_group"] = True
            found += [(f"exceptions[{i}]", member) for i, member in enumerate(exc.exceptions)]
        pending += [
            (other, {"type": "chained", "source": source, "parent_id": number})
            for source, other in found
            if other is not None
        ]
        frames = [_frame(frame, line, own) for frame, line in traceback.walk_tb(exc.__traceback__)]
        values.append(
            {
                "type": type(exc).__qualname__,
                "module": type(exc).__module__,
                "mechanism": mechanism,
                "stacktrace": {"frames": frames[-_MAX_FRAMES:]},
            }
        )
    # Sentry wants the one that was caught last.
    return values[::-1]


def _frame(frame: FrameType, line: int, own: set[str]) -> dict[str, Any]:
    module = str(frame.f_globals.get("__name__", ""))
    # Jinja puts a template's whole path here.
    if not all(part.isidentifier() for part in module.split(".")):
        module = ""
    path = PurePath(frame.f_code.co_filename)
    # Only the part the module names, as what is above it can be someone's home directory.
    depth = module.count(".") + 1 + (module != "" and path.name == "__init__.py")
    return {
        "module": module or None,
        "function": frame.f_code.co_qualname,
        "filename": "/".join(path.parts[-depth:]),
        "lineno": line,
        "in_app": any(f"{module}.".startswith(f"{name}.") for name in own),
    }


def _allowed(event: Event, hint: Hint) -> Event:
    return _pick(event, _ALLOWED)


def _pick(value: Any, allowed: Any) -> Any:
    """`value` with only its `allowed` fields."""
    if isinstance(allowed, dict):
        return {key: _pick(value[key], inner) for key, inner in allowed.items() if key in value}
    if isinstance(allowed, list):
        return [_pick(item, allowed[0]) for item in value]
    return value if isinstance(value, str | int | float) else None
