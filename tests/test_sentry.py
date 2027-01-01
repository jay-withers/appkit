"""appkit.sentry, with the SDK's real transport stopped just short of the network."""

from __future__ import annotations

import asyncio
import atexit
import gzip
import json
import logging
import subprocess
import sys
import threading
import time
from collections.abc import AsyncIterator, Callable, Iterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import anyio.to_thread
import pytest
import urllib3
from fastapi import BackgroundTasks, FastAPI, HTTPException, Request
from fastapi.responses import StreamingResponse
from fastapi.testclient import TestClient
from sentry_sdk.transport import HttpTransport

from appkit import headers, health, mcp, sentry

NAMES = ("shop", "shop.api", "appkit", "mcp.server.mcpserver")
DSN = "https://0123456789abcdef@o1.ingest.de.sentry.io/42"


class Wire:
    """Every request the SDK would have made, as the bytes it would have sent."""

    def __init__(self) -> None:
        self.bodies: list[bytes] = []
        self.answer: Callable[[], int] = lambda: 200

    def request(
        self, transport: Any, method: str, endpoint: Any, body: bytes, headers: dict[str, str]
    ) -> urllib3.HTTPResponse:
        status = self.answer()
        self.bodies.append(gzip.decompress(body))
        return urllib3.HTTPResponse(body=b"{}", status=status)

    def raw(self) -> str:
        sentry.flush()
        return b"\n".join(self.bodies).decode()

    def items(self) -> list[tuple[dict[str, Any], dict[str, Any]]]:
        """Each envelope item's own header and payload."""
        sentry.flush()
        found = []
        for body in self.bodies:
            lines = [json.loads(line) for line in body.decode().splitlines() if line]
            found += list(zip(lines[1::2], lines[2::2], strict=True))
        return found

    def events(self) -> list[dict[str, Any]]:
        return [payload for header, payload in self.items() if header["type"] == "event"]


@pytest.fixture
def wire(monkeypatch: pytest.MonkeyPatch) -> Wire:
    wire = Wire()
    monkeypatch.setattr(HttpTransport, "_request", lambda *args: wire.request(*args))
    return wire


@pytest.fixture(autouse=True)
def reset(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Undo what configure changes in the process."""
    monkeypatch.setattr(sys, "excepthook", lambda *args: None)
    monkeypatch.setattr(threading, "excepthook", lambda args: None)
    before = {name: list(logging.getLogger(name).handlers) for name in NAMES}
    monkeypatch.setattr(sentry, "_no_wait_until", 0.0, raising=False)
    yield
    for name, handlers in before.items():
        logging.getLogger(name).handlers = handlers
    if sentry._reporter:
        sentry._reporter.client.close(timeout=0)
    sentry._reporter = None


def configure(**changed: Any) -> bool:
    given: dict[str, Any] = {
        "service": "shop",
        "version": "v1.2.3",
        "cloud": "gcp",
        "environment": "production",
        "dsn": DSN,
        "loggers": ["shop"],
    }
    return sentry.configure(**given | changed)


def crash[E: BaseException](exc: E) -> E:
    """`exc` as a handler sees it, with a traceback."""
    try:
        raise exc
    except BaseException:
        return exc


def crash_in_library() -> None:
    raise RuntimeError


@pytest.fixture
def client() -> TestClient:
    app = FastAPI()
    headers.install(app)

    @app.post("/orders/{order}")
    async def order(order: str, request: Request) -> None:
        secret_local = await request.body()
        raise ValueError(f"bad order {order} {secret_local!r}")

    return TestClient(app, client=("203.0.113.9", 5000))


def test_a_crashed_request_is_one_event_with_its_type_stack_and_route_template(
    wire: Wire, client: TestClient
) -> None:
    assert configure()
    response = client.post(
        "/orders/path-value?q=query-value",
        content="body-value",
        headers={"Cookie": "session=cookie-value", "Authorization": "Bearer auth-value"},
    )
    assert response.status_code == 500
    [event] = wire.events()
    [value] = event["exception"]["values"]
    assert value["type"] == "ValueError"
    frame = value["stacktrace"]["frames"][-1]
    assert frame["module"] == "tests.test_sentry"
    assert frame["filename"] == "tests/test_sentry.py"
    assert frame["function"].endswith("order")
    assert frame["lineno"] > 0
    assert event["transaction"] == "POST /orders/{order}"


def test_nothing_a_caller_sent_is_in_a_crashs_envelope(wire: Wire, client: TestClient) -> None:
    configure()
    client.post(
        "/orders/path-value?q=query-value",
        content="body-value",
        headers={
            "Cookie": "session=cookie-value",
            "Authorization": "Bearer auth-value",
            "X-Forwarded-For": "203.0.113.9",
        },
    )
    raw = wire.raw()
    assert "ValueError" in raw
    sent = ("path-value", "query-value", "body-value", "cookie-value", "auth-value", "203.0.113.9")
    assert [value for value in sent if value in raw] == []


def test_an_event_holds_only_the_fields_on_the_allowlist(wire: Wire, client: TestClient) -> None:
    """Exact, so a field a newer SDK adds fails here as well as being dropped."""
    configure()
    client.post("/orders/1")
    [(header, event)] = wire.items()
    assert header.keys() == {"type", "length", "content_type"}
    assert event.keys() == {
        "event_id",
        "timestamp",
        "platform",
        "level",
        "logger",
        "logentry",
        "transaction",
        "release",
        "environment",
        "tags",
        "sdk",
        "exception",
    }
    assert event["sdk"].keys() == {"name", "version"}
    [value] = event["exception"]["values"]
    assert value.keys() == {"type", "module", "mechanism", "stacktrace"}
    assert value["stacktrace"].keys() == {"frames"}
    fields = {"module", "function", "filename", "lineno", "in_app"}
    assert all(frame.keys() == fields for frame in value["stacktrace"]["frames"])
    assert json.loads(wire.bodies[0].splitlines()[0]).keys() == {"event_id", "sent_at"}


def test_an_event_names_its_service_version_environment_and_cloud(wire: Wire) -> None:
    configure()
    logging.getLogger("shop").error("broken")
    [event] = wire.events()
    assert event["release"] == "shop@v1.2.3"
    assert event["environment"] == "production"
    assert event["tags"] == {"service": "shop", "cloud": "gcp"}


def test_a_logged_error_sends_its_template_and_not_its_arguments(wire: Wire) -> None:
    configure()
    logging.getLogger("shop.api").error(
        "write failed: %s", "arg-value", extra={"customer": "extra-value"}, stack_info=True
    )
    [event] = wire.events()
    assert event["logentry"] == {"message": "write failed: %s"}
    assert event["logger"] == "shop.api"
    assert event["level"] == "error"
    assert "arg-value" not in wire.raw()
    assert "extra-value" not in wire.raw()


def test_an_exception_logged_as_the_message_sends_only_its_type(wire: Wire) -> None:
    configure()
    logging.getLogger("shop").error(ValueError("stored-value"))
    [event] = wire.events()
    assert event["logentry"] == {"message": "ValueError"}
    assert "stored-value" not in wire.raw()


def test_a_line_below_error_sends_nothing(wire: Wire) -> None:
    configure()
    logging.getLogger("shop").warning("only a warning")
    assert wire.events() == []


def test_one_exception_logged_twice_and_then_uncaught_is_one_event(wire: Wire) -> None:
    configure()
    log = logging.getLogger("shop")
    exc = crash(ValueError("x"))
    log.error("saving failed", exc_info=exc)
    log.error("job failed", exc_info=exc)
    wrapped = RuntimeError("y")
    wrapped.__cause__ = exc
    sys.excepthook(RuntimeError, wrapped, None)
    assert [event["logentry"]["message"] for event in wire.events()] == ["saving failed"]


def test_an_uncaught_exception_is_printed_and_sent(
    wire: Wire, monkeypatch: pytest.MonkeyPatch
) -> None:
    printed: list[Any] = []
    monkeypatch.setattr(sys, "excepthook", lambda *args: printed.append(args))
    configure()
    exc = crash(ValueError("stored-value"))
    sys.excepthook(type(exc), exc, exc.__traceback__)
    assert printed == [(type(exc), exc, exc.__traceback__)]
    [event] = wire.events()
    [value] = event["exception"]["values"]
    assert value["type"] == "ValueError"
    assert value["mechanism"] == {"type": "excepthook", "handled": False, "exception_id": 0}
    assert event["tags"] == {"service": "shop", "cloud": "gcp"}
    assert "stored-value" not in wire.raw()


def test_an_uncaught_exception_in_a_thread_is_printed_and_sent(
    wire: Wire, monkeypatch: pytest.MonkeyPatch
) -> None:
    printed: list[Any] = []
    monkeypatch.setattr(threading, "excepthook", printed.append)
    configure()
    thread = threading.Thread(target=lambda: 1 / 0, name="thread-name-value")
    thread.start()
    thread.join()
    [event] = wire.events()
    assert event["exception"]["values"][0]["type"] == "ZeroDivisionError"
    assert len(printed) == 1
    assert "thread-name-value" not in wire.raw()


@pytest.mark.parametrize("exc", [KeyboardInterrupt(), SystemExit(1), asyncio.CancelledError()])
def test_being_told_to_stop_is_not_an_error(wire: Wire, exc: BaseException) -> None:
    configure()
    sys.excepthook(type(exc), exc, None)
    logging.getLogger("shop").error("stopping", exc_info=crash(exc))
    assert wire.events() == []


def test_a_looping_error_is_capped_and_leaves_room_for_others(
    wire: Wire, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = [1000.0]
    monkeypatch.setattr(time, "monotonic", lambda: now[0])
    configure()
    log = logging.getLogger("shop")
    for number in range(3000):
        log.error("write failed: %s", number)
    assert len(wire.events()) == 5
    for number in range(3000):
        log.error(f"failure {number}")
    assert len(wire.events()) == 20
    now[0] += 3600
    log.error("write failed: %s", 1)
    assert len(wire.events()) == 21


def test_one_failure_wrapped_like_another_does_not_use_up_its_share(wire: Wire) -> None:
    """The MCP SDK logs every crashed tool with one line and one exception type."""

    def wrapped(cause: Exception) -> RuntimeError:
        tool = RuntimeError()
        tool.__cause__ = crash(cause)
        return tool

    configure()
    log = logging.getLogger("shop")
    for _ in range(10):
        log.error("tool crashed", exc_info=wrapped(KeyError()))
    log.error("tool crashed", exc_info=wrapped(ValueError()))
    causes = [event["exception"]["values"][0]["type"] for event in wire.events()]
    assert causes == ["KeyError"] * 5 + ["ValueError"]


def test_the_same_type_raised_elsewhere_has_its_own_share(wire: Wire) -> None:
    def elsewhere() -> ValueError:
        try:
            raise ValueError
        except ValueError as exc:
            return exc

    configure()
    log = logging.getLogger("shop")
    for _ in range(10):
        log.error("failed", exc_info=crash(ValueError()))
    log.error("failed", exc_info=elsewhere())
    assert len(wire.events()) == 6


def test_groups_with_different_members_have_their_own_shares(wire: Wire) -> None:
    configure()
    log = logging.getLogger("shop")
    for member in [KeyError()] * 10 + [ValueError()]:
        log.error("failed", exc_info=crash(ExceptionGroup("", [crash(member)])))
    assert len(wire.events()) == 6


def test_failures_while_handling_the_same_error_have_their_own_shares(wire: Wire) -> None:
    def second() -> None:
        raise RuntimeError

    def handling(fail: Callable[[], object]) -> Exception:
        try:
            try:
                raise KeyError
            except KeyError:
                fail()
        except RuntimeError as exc:
            return exc
        raise AssertionError

    configure()
    log = logging.getLogger("shop")
    for fail in [lambda: crash_in_library()] * 10 + [second]:
        log.error("failed", exc_info=handling(fail))
    assert len(wire.events()) == 6


def test_two_callers_of_one_library_function_have_their_own_shares(wire: Wire) -> None:
    app: dict[str, Any] = {"__name__": "shop.tools", "library": crash_in_library}
    exec("def one():\n    library()\ndef two():\n    library()\n", app)  # noqa: S102

    def failed(tool: str) -> Exception:
        try:
            app[tool]()
        except RuntimeError as exc:
            return exc
        raise AssertionError

    configure()
    log = logging.getLogger("shop")
    for tool in ["one"] * 10 + ["two"]:
        log.error("failed", exc_info=failed(tool))
    assert len(wire.events()) == 6


def test_one_line_with_many_causes_leaves_room_for_others(wire: Wire) -> None:
    configure()
    log = logging.getLogger("shop")
    for name in "abcdef":
        for _ in range(5):
            wrapper = RuntimeError()
            wrapper.__cause__ = type(name, (Exception,), {})()
            log.error("job failed", exc_info=wrapper)
    assert len(wire.events()) == 10
    log.error("something else")
    assert len(wire.events()) == 11


def test_an_exception_that_is_its_own_cause_is_still_sent(wire: Wire) -> None:
    first, second = crash(ValueError()), crash(KeyError())
    first.__cause__, second.__cause__ = second, first
    configure()
    logging.getLogger("shop").error("failed", exc_info=first)
    assert len(wire.events()) == 1


@pytest.mark.parametrize("dsn", ["", " \n"])
def test_without_a_dsn_nothing_is_set_up(wire: Wire, dsn: str) -> None:
    hooks = sys.excepthook, threading.excepthook
    assert configure(dsn=dsn) is False
    assert (sys.excepthook, threading.excepthook) == hooks
    assert all(not isinstance(h, sentry._Handler) for h in logging.getLogger("shop").handlers)
    sentry.flush()


@pytest.mark.parametrize("dsn", ["key-value", "https://key-value@", "ftp://key-value@host/1"])
def test_an_unusable_dsn_is_a_warning_that_does_not_show_it(
    caplog: pytest.LogCaptureFixture, dsn: str
) -> None:
    assert configure(dsn=dsn) is False
    assert caplog.messages == ["Sentry is off: BadDsn"]
    assert "key-value" not in caplog.text


def test_a_missing_sdk_is_a_warning(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(sys.modules, "sentry_sdk", None)
    assert configure() is False
    assert caplog.messages == ["Sentry is off: ModuleNotFoundError"]


@pytest.mark.parametrize("name", ["", "root"])
def test_the_root_logger_is_refused_as_it_has_every_librarys_lines(
    caplog: pytest.LogCaptureFixture, name: str
) -> None:
    assert configure(loggers=["shop", name]) is False
    assert caplog.messages == [
        "Sentry is off: name the app's loggers, as the root logger has every library's lines"
    ]


def test_configuring_twice_and_naming_a_child_send_each_line_once(wire: Wire) -> None:
    assert configure(loggers=["shop", "shop.api"])
    assert configure(loggers=["shop", "shop.api"])
    logging.getLogger("shop.api").error("broken")
    assert len(wire.events()) == 1


def test_causes_and_group_members_send_their_types_and_no_messages(wire: Wire) -> None:
    configure()
    try:
        try:
            raise KeyError("cause-value")
        except KeyError as cause:
            member = crash(OSError(5, "member-value"))
            group = ExceptionGroup("group-value", [member])
            group.add_note("note-value")
            raise group from cause
    except ExceptionGroup:
        logging.getLogger("shop").exception("batch failed")
    [event] = wire.events()
    values = event["exception"]["values"]
    assert [(v["type"], v["mechanism"].get("source")) for v in values] == [
        ("OSError", "exceptions[0]"),
        ("KeyError", "__cause__"),
        ("ExceptionGroup", None),
    ]
    assert all(value["stacktrace"]["frames"] for value in values)
    assert "-value" not in wire.raw()


def test_an_exception_its_raiser_hid_is_not_sent(wire: Wire) -> None:
    configure()
    try:
        try:
            raise KeyError
        except KeyError:
            raise ValueError from None
    except ValueError:
        logging.getLogger("shop").exception("failed")
    [event] = wire.events()
    assert [value["type"] for value in event["exception"]["values"]] == ["ValueError"]


def test_an_exception_that_cannot_be_printed_or_marked_is_still_sent(wire: Wire) -> None:
    class Awkward(Exception):
        def __str__(self) -> str:
            raise RuntimeError

        def __setattr__(self, name: str, value: Any) -> None:
            raise AttributeError

    configure()
    sys.excepthook(Awkward, Awkward(), None)
    [event] = wire.events()
    assert event["exception"]["values"][0]["type"].endswith("Awkward")


def test_endless_recursion_sends_only_the_last_frames(wire: Wire) -> None:
    def again() -> None:
        again()

    configure()
    try:
        again()
    except RecursionError:
        logging.getLogger("shop").exception("too deep")
    [event] = wire.events()
    assert len(event["exception"]["values"][0]["stacktrace"]["frames"]) == 50


def test_an_event_that_cannot_be_built_is_a_warning(
    wire: Wire, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    configure()

    def broken(*args: Any) -> None:
        raise RuntimeError("secret-value")

    monkeypatch.setattr(sentry, "_exceptions", broken)
    logging.getLogger("shop").error("failed", exc_info=crash(ValueError()))
    assert caplog.messages == ["an error was not sent to Sentry: RuntimeError", "failed"]


def test_only_error_events_are_ever_sent(
    wire: Wire, client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    import sentry_sdk

    monkeypatch.setenv("SENTRY_SPOTLIGHT", "1")
    monkeypatch.setenv("SENTRY_TRACES_SAMPLE_RATE", "1")
    wire.answer = lambda: 500
    configure()
    assert sentry._reporter
    assert sentry._reporter.client.spotlight is None  # a second place events can go
    # What another library in the process might call.
    sentry_sdk.capture_message("library-value")
    with sentry_sdk.start_span(name="library-value"):
        client.post("/orders/1")
    logging.getLogger("shop").error("broken")
    assert [header["type"] for header, _ in wire.items()] == ["event", "event"]
    assert "library-value" not in wire.raw()


def test_a_dead_endpoint_raises_nothing(
    wire: Wire, client: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    def dead() -> int:
        raise OSError("no route to host")

    wire.answer = dead
    configure()
    assert client.post("/orders/1").status_code == 500
    sentry.flush()
    assert caplog.messages == ["unhandled error on POST /orders/{order}"]


async def _get(app: FastAPI, path: str, seen: Callable[[dict[str, Any]], None]) -> None:
    """One request, showing `seen` each message as the server would get it."""

    requests = [{"type": "http.request", "body": b"", "more_body": False}]

    async def receive() -> dict[str, Any]:
        if not requests:
            await asyncio.sleep(30)
        return requests.pop()

    async def send(message: Any) -> None:
        seen(message)

    scope = {"type": "http", "method": "GET", "path": path, "query_string": b"", "headers": []}
    await app(scope, receive, send)


@pytest.mark.parametrize("path", ["/crashed", "/logged", "/empty"])
def test_an_error_is_sent_before_its_response_starts(wire: Wire, path: str) -> None:
    """Cloud Run stops giving an app CPU as soon as it has answered."""
    app = FastAPI()
    headers.install(app)

    @app.get("/crashed")
    def crashed() -> None:
        raise ValueError

    @app.get("/logged")
    def logged() -> dict[str, int]:
        logging.getLogger("shop").error("failed")
        return {"a": 1}

    @app.get("/empty", status_code=204)
    def empty() -> None:
        logging.getLogger("shop").error("failed")

    def slow() -> int:
        time.sleep(0.2)
        return 200

    sent_by: list[int] = []
    wire.answer = slow
    configure()
    asyncio.run(_get(app, path, lambda message: sent_by.append(len(wire.bodies))))
    assert sent_by[0] == 1
    assert len(wire.events()) == 1


def test_a_crashed_tools_error_is_sent_before_its_answer(
    wire: Wire, monkeypatch: pytest.MonkeyPatch
) -> None:
    def lookup() -> str:
        raise ValueError

    manager = mcp.session_manager("demo", instructions="A demo.", tools=[lookup])

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        async with manager.run():
            yield

    app = FastAPI(lifespan=lifespan)
    headers.install(app)
    app.mount("/mcp", mcp.BearerGate(manager.handle_request, lambda: "token"))
    waited: list[int] = []
    wait = sentry.sent

    async def sent(unsent: list[bool]) -> None:
        await wait(unsent)
        waited.append(len(wire.bodies))

    monkeypatch.setattr(sentry, "sent", sent)
    configure(loggers=["shop", "mcp.server.mcpserver"])
    call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "lookup"}}
    with TestClient(app) as client:
        response = client.post(
            "/mcp/",
            json=call,
            headers={"Authorization": "Bearer token", "Accept": "application/json"},
        )
    assert response.status_code == 200, response.text
    assert waited == [1]


def test_a_response_waits_only_for_its_own_errors(wire: Wire) -> None:
    app = FastAPI()
    headers.install(app)

    @app.get("/fine")
    def fine() -> None: ...

    release = threading.Event()
    wire.answer = lambda: 200 if release.wait(30) else 500
    configure()
    logging.getLogger("shop").error("from a thread of the app's own")
    started = time.monotonic()
    assert TestClient(app).get("/fine").status_code == 200
    assert time.monotonic() - started < 1
    release.set()
    assert len(wire.events()) == 1


def test_a_wait_that_cannot_start_does_not_break_the_response(
    wire: Wire, client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def no_thread(*args: Any, **options: Any) -> None:
        raise RuntimeError("can't start new thread")

    configure()
    monkeypatch.setattr(anyio.to_thread, "run_sync", no_thread)
    response = client.post("/orders/1")
    assert response.status_code == 500
    assert "Content-Security-Policy" in response.headers


@pytest.mark.parametrize("busy", [False, True])
def test_errors_at_once_wait_together_and_need_no_free_worker(wire: Wire, busy: bool) -> None:
    app = FastAPI()
    headers.install(app)
    release = threading.Event()

    @app.get("/{number}")
    async def logged(number: int) -> dict[str, int]:
        logging.getLogger("shop").error("failed")
        return {"a": 1}

    async def timed(number: int) -> float:
        await asyncio.sleep(number / 10)
        started = time.monotonic()
        await _get(app, f"/{number}", lambda message: None)
        return time.monotonic() - started

    async def all_at_once() -> tuple[list[float], float]:
        workers = anyio.to_thread.current_default_thread_limiter()
        if busy:
            workers.total_tokens = 1
            await workers.acquire()
        try:
            async with asyncio.timeout(8):
                waits = await asyncio.gather(*[timed(number) for number in range(4)])
            started = time.monotonic()
            sentry.flush(300)
            return waits, time.monotonic() - started
        finally:
            release.set()

    wire.answer = lambda: 200 if release.wait(30) else 500
    configure()
    waits, flush = asyncio.run(all_at_once())
    assert max(waits) < 2.8
    assert flush < 1.5
    assert len(wire.events()) == 4


def test_a_hanging_endpoint_delays_one_response_and_a_flush_only_to_their_limits(
    wire: Wire, client: TestClient
) -> None:
    release = threading.Event()
    wire.answer = lambda: 200 if release.wait(30) else 500
    configure()
    try:
        started = time.monotonic()
        for _ in range(3):
            assert client.post("/orders/1").status_code == 500
        assert 1.9 < time.monotonic() - started < 3.5
        started = time.monotonic()
        sentry.flush(300)
        assert 0.2 < time.monotonic() - started < 2
    finally:
        release.set()
    assert len(wire.events()) == 3


def test_refusals_and_probes_send_nothing(wire: Wire) -> None:
    app = FastAPI()
    headers.install(app)
    health.install(app, environment="test", ready=lambda: 1 / 0)

    @app.get("/refused/{status}")
    def refused(status: int) -> None:
        raise HTTPException(status)

    configure()
    client = TestClient(app)
    paths = ("/refused/404", "/refused/403", "/refused/x", "/nowhere", "/healthz", "/readyz")
    assert [client.get(path).status_code for path in paths] == [404, 403, 422, 404, 200, 503]
    assert wire.events() == []


async def _hang_up(scope: Any, app: FastAPI, cancel: bool) -> None:
    async def receive() -> dict[str, str]:
        if cancel:
            await asyncio.sleep(30)
        return {"type": "http.disconnect"}

    async def send(message: Any) -> None:
        pass

    task = asyncio.create_task(app(scope, receive, send))
    await asyncio.sleep(0.05)
    if cancel:
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    else:
        await task


@pytest.mark.parametrize("cancel", [True, False])
def test_a_caller_that_goes_away_sends_nothing(wire: Wire, cancel: bool) -> None:
    app = FastAPI()
    headers.install(app)
    started = []

    @app.post("/upload")
    async def upload(request: Request) -> None:
        started.append(True)
        await request.body()

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/upload",
        "query_string": b"",
        "headers": [],
    }
    configure()
    asyncio.run(_hang_up(scope, app, cancel))
    assert started
    assert wire.events() == []


PROCESS = """
import gzip, logging, sys, time, urllib3
from sentry_sdk.transport import HttpTransport
from appkit import sentry

def request(transport, method, endpoint, body, headers):
    time.sleep(0.3)
    with open("wire", "ab") as wire:
        wire.write(gzip.decompress(body))
    return urllib3.HTTPResponse(body=b"", status=200)

HttpTransport._request = request
if STDOUT:
    logging.basicConfig(stream=sys.stdout, format="%(levelname)s %(name)s %(message)s")
sentry.configure(service="shop", version="v1", cloud="gcp", environment="production",
                 dsn="DSN", loggers=["shop"], job="nightly-sync")
log = logging.getLogger("shop")
log.info("quiet")
log.warning("careful: %s", 1)
ENDING
"""


def run(ending: str, dsn: str = DSN, stdout: bool = True) -> subprocess.CompletedProcess[str]:
    code = PROCESS.replace("ENDING", ending).replace("DSN", dsn).replace("STDOUT", str(stdout))
    return subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)  # noqa: S603


@pytest.mark.parametrize(
    ("ending", "level", "code"),
    [
        ('log.error("failed: %s", 1)', "error", 0),
        ('log.error("failed: %s", 1); sys.exit(1)', "error", 1),
        ('raise ValueError("x")', "fatal", 1),
    ],
)
def test_a_jobs_error_is_sent_with_its_name_before_the_process_exits(
    tmp_path: Path, ending: str, level: str, code: int
) -> None:
    assert run(ending).returncode == code
    [_, _, event] = (tmp_path / "wire").read_text().splitlines()
    assert json.loads(event)["level"] == level
    assert json.loads(event)["tags"] == {"service": "shop", "cloud": "gcp", "job": "nightly-sync"}


@pytest.mark.parametrize("job", ["", "nightly-sync"])
def test_only_a_job_waits_for_sentry_as_it_exits(
    wire: Wire, monkeypatch: pytest.MonkeyPatch, job: str
) -> None:
    at_exit: list[Any] = []
    monkeypatch.setattr(atexit, "register", lambda call, *args, **kwargs: at_exit.append(call))
    configure(job=job)
    assert (sentry.flush in at_exit) is bool(job)


@pytest.mark.parametrize("stdout", [True, False])
def test_what_the_process_prints_is_unchanged(tmp_path: Path, stdout: bool) -> None:
    ending = 'log.error("failed: %s", 1); raise ValueError("x")'
    on, off = run(ending, stdout=stdout), run(ending, dsn="", stdout=stdout)
    assert (tmp_path / "wire").exists()
    assert "failed: 1" in off.stdout + off.stderr
    assert (on.stdout, on.stderr) == (off.stdout, off.stderr)


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    now = [1000.0]
    monkeypatch.setattr(time, "monotonic", lambda: now[0])
    return now


def test_an_exception_the_cap_held_back_is_sent_when_it_ends_the_process(wire: Wire) -> None:
    configure()
    log = logging.getLogger("shop")
    for _ in range(5):
        log.error("sync failed", exc_info=crash(ValueError()))
    last = crash(ValueError())
    log.error("sync failed", exc_info=last)
    sys.excepthook(ValueError, last, None)
    assert [event["level"] for event in wire.events()] == ["error"] * 5 + ["fatal"]


def test_a_kept_exception_raised_again_later_is_sent_again(wire: Wire, clock: list[float]) -> None:
    configure()
    log = logging.getLogger("shop")
    kept = crash(ValueError())
    log.error("failed", exc_info=kept)
    clock[0] += 59
    log.error("failed", exc_info=kept)
    assert len(wire.events()) == 1
    clock[0] += 61
    wrapped = RuntimeError()
    wrapped.__cause__ = kept
    log.error("failed", exc_info=wrapped)
    assert len(wire.events()) == 2


def test_an_error_logged_while_another_is_being_counted_does_not_deadlock(
    wire: Wire, monkeypatch: pytest.MonkeyPatch
) -> None:
    configure()
    log = logging.getLogger("shop")
    nested: list[bool] = []

    def interrupted() -> float:
        if not nested:
            nested.append(True)
            log.error("from a finaliser")
        return 1000.0

    with monkeypatch.context() as patch:
        patch.setattr(sentry.time, "monotonic", interrupted)
        thread = threading.Thread(target=log.error, args=("outer",), daemon=True)
        thread.start()
        thread.join(5)
        stuck = thread.is_alive()
    assert not stuck
    sent = {event["logentry"]["message"] for event in wire.events()}
    assert sent == {"outer", "from a finaliser"}


@pytest.mark.parametrize("logged", [True, False])
def test_a_crash_after_the_response_started_is_one_event_with_its_route(
    wire: Wire, caplog: pytest.LogCaptureFixture, logged: bool
) -> None:
    app = FastAPI()
    headers.install(app)

    def task() -> None:
        try:
            raise ValueError("stored-value")
        except ValueError:
            if logged:
                logging.getLogger("shop").exception("task failed")
            raise

    @app.post("/orders/{order}")
    def order(order: str, tasks: BackgroundTasks) -> None:
        tasks.add_task(task)

    configure()
    with pytest.raises(ValueError):
        TestClient(app).post("/orders/path-value")
    [event] = wire.events()
    assert event["exception"]["values"][0]["type"] == "ValueError"
    assert "-value" not in wire.raw()
    if logged:
        assert event["logentry"] == {"message": "task failed"}
    else:
        assert event["transaction"] == "POST /orders/{order}"
    assert caplog.messages == (["task failed"] if logged else [])


def test_a_response_that_breaks_off_is_one_event(wire: Wire) -> None:
    app = FastAPI()
    headers.install(app)

    def body() -> Iterator[bytes]:
        yield b"start"
        raise ValueError

    @app.get("/export")
    def export() -> StreamingResponse:
        return StreamingResponse(body())

    configure()
    with pytest.raises(ValueError):
        TestClient(app).get("/export")
    assert [event["transaction"] for event in wire.events()] == ["GET /export"]


@pytest.mark.parametrize(
    ("name", "file", "module", "filename"),
    [
        ("/home/someone/shop/page.html", "/home/someone/shop/page.html", None, "page.html"),
        ("<template>", "/home/someone/shop/page.html", None, "page.html"),
        ("__main__", "/home/someone/shop/cli.py", "__main__", "cli.py"),
        ("shop.api", "/home/someone/shop/api.py", "shop.api", "shop/api.py"),
        ("shop.api", "/home/someone/shop/api/__init__.py", "shop.api", "shop/api/__init__.py"),
    ],
)
def test_a_frame_names_its_file_without_the_directories_above_its_package(
    wire: Wire, name: str, file: str, module: str | None, filename: str
) -> None:
    configure()
    try:
        exec(compile("(lambda: 1 / 0)()", file, "exec"), {"__name__": name})  # noqa: S102
    except ZeroDivisionError:
        logging.getLogger("shop").exception("failed")
    [event] = wire.events()
    frames = event["exception"]["values"][0]["stacktrace"]["frames"][1:]
    assert [frame["function"] for frame in frames] == ["<module>", "<lambda>"]
    assert [frame["lineno"] for frame in frames] == [1, 1]
    assert {(frame.get("module"), frame["filename"]) for frame in frames} == {(module, filename)}
    assert "someone" not in wire.raw()
