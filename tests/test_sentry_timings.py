"""Page timings, with the SDK's real transport stopped just short of the network."""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import http.client
import json
import logging
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from collections.abc import AsyncIterator, Callable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import httpx2 as httpx
import pytest
import requests
import urllib3
from fastapi import BackgroundTasks, FastAPI, HTTPException, Request
from fastapi.responses import RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.testclient import TestClient
from starlette.background import BackgroundTask
from starlette.responses import PlainTextResponse
from starlette.routing import Route

from appkit import _timings, googlesignin, headers, health, mcp, microsoftsignin, sentry

from . import test_sentry
from .test_sentry import Wire, _hang_up, configure

wire = test_sentry.wire
reset = test_sentry.reset


@pytest.fixture(autouse=True)
def no_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    """A proxy would answer for the servers these tests call."""
    for name in ("http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.upper(), raising=False)


def make_app() -> FastAPI:
    app = FastAPI()
    headers.install(app)
    return app


def timings(wire: Wire) -> list[dict[str, Any]]:
    return [payload for header, payload in wire.items() if header["type"] == "transaction"]


def took(span: dict[str, Any]) -> float:
    return span["timestamp"] - span["start_timestamp"]


def test_a_page_is_sent_with_its_route_template_status_and_time(wire: Wire) -> None:
    app = make_app()

    @app.get("/orders/{order}")
    def order(order: str) -> dict[str, int]:
        time.sleep(0.2)
        return {"a": 1}

    configure(timings=True)
    assert TestClient(app).get("/orders/path-value").status_code == 200
    [page] = timings(wire)
    assert page["transaction"] == "GET /orders/{order}"
    assert page["transaction_info"] == {"source": "route"}
    trace = page["contexts"]["trace"]
    assert (trace["op"], trace["status"]) == ("http.server", "ok")
    assert trace["data"] == {"http.response.status_code": 200}
    assert 0.15 < took(page) < 2


def test_a_timing_holds_only_the_fields_on_the_allowlist(wire: Wire) -> None:
    """Exact, so a field a newer SDK adds fails here as well as being dropped."""
    app = make_app()
    app.get("/")(lambda: None)
    configure(timings=True)
    TestClient(app).get("/")
    [(header, page)] = wire.items()
    assert header.keys() == {"type", "length", "content_type"}
    assert page.keys() == {
        "event_id",
        "type",
        "transaction",
        "transaction_info",
        "start_timestamp",
        "timestamp",
        "platform",
        "release",
        "environment",
        "tags",
        "sdk",
        "contexts",
        "spans",
    }
    assert page["tags"] == {"service": "shop", "cloud": "gcp"}
    assert (page["release"], page["environment"]) == ("shop@v1.2.3", "production")
    assert page["sdk"].keys() == {"name", "version"}
    assert page["contexts"].keys() == {"trace"}
    assert page["contexts"]["trace"].keys() == {"trace_id", "span_id", "op", "status", "data"}
    assert json.loads(wire.bodies[0].splitlines()[0]).keys() == {"event_id", "sent_at"}


@pytest.mark.parametrize(
    "path",
    [
        "/nowhere",
        "/static/a.css",
        "/healthz",
        "/readyz",
        "/health",
        "/ready",
        "/takeover",
        "/favicon.ico",
        "/manifest.json",
        googlesignin.CALLBACK_PATH,
        microsoftsignin.CALLBACK_PATH,
    ],
)
def test_what_is_not_a_page_is_not_timed(wire: Wire, tmp_path: Path, path: str) -> None:
    (tmp_path / "a.css").touch()
    app = make_app()
    health.install(app, environment="test", ready=lambda: None)
    for name in ("/health", "/ready", "/takeover", "/favicon.ico", "/manifest.json"):
        app.get(name)(lambda: None)
    for name in (googlesignin.CALLBACK_PATH, microsoftsignin.CALLBACK_PATH):
        app.get(name)(lambda: None)
    app.mount("/static", StaticFiles(directory=tmp_path))
    configure(timings=True, untimed=["/takeover"])
    assert TestClient(app).get(path).status_code == (404 if path == "/nowhere" else 200)
    assert timings(wire) == []


def test_a_route_that_is_not_fastapis_is_timed(wire: Wire) -> None:
    """The apps add /mcp as Starlette's own kind of route."""
    app = make_app()

    async def endpoint(scope: Any, receive: Any, send: Any) -> None:
        await PlainTextResponse("ok")(scope, receive, send)

    class Gate:
        async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
            await endpoint(scope, receive, send)

    app.router.routes.append(Route("/mcp", Gate()))
    configure(timings=True)
    TestClient(app).post("/mcp")
    assert [page["transaction"] for page in timings(wire)] == ["POST /mcp"]


async def _streamed() -> AsyncIterator[bytes]:
    await asyncio.sleep(0.2)
    yield b"first"
    await asyncio.sleep(0.6)
    yield b"last"


def test_a_streamed_page_is_timed_to_its_first_words(wire: Wire) -> None:
    app = make_app()
    app.get("/chat")(lambda: StreamingResponse(_streamed()))
    configure(timings=True)
    assert TestClient(app).get("/chat").text == "firstlast"
    [page] = timings(wire)
    assert 0.15 < took(page) < 0.5


def test_a_background_task_is_not_part_of_the_page(wire: Wire) -> None:
    app = make_app()
    sent_by_the_task: list[int] = []

    def task() -> None:
        time.sleep(0.3)
        sent_by_the_task.append(len(timings(wire)))

    @app.get("/")
    def home(tasks: BackgroundTasks) -> None:
        tasks.add_task(task)

    configure(timings=True)
    TestClient(app).get("/")
    [page] = timings(wire)
    assert took(page) < 0.25
    assert sent_by_the_task == [1]


@pytest.mark.parametrize(
    ("code", "status"), [(303, "ok"), (404, "invalid_argument"), (503, "internal_error")]
)
def test_a_refusal_is_timed_with_its_status(wire: Wire, code: int, status: str) -> None:
    app = make_app()

    @app.get("/")
    def refused() -> None:
        raise HTTPException(code)

    configure(timings=True)
    TestClient(app).get("/")
    [page] = timings(wire)
    trace = page["contexts"]["trace"]
    assert (trace["status"], trace["data"]) == (status, {"http.response.status_code": code})


def test_a_page_its_caller_gave_up_on_is_timed_without_a_status_code(wire: Wire) -> None:
    app = make_app()

    @app.post("/upload")
    async def upload(request: Request) -> None:
        await request.body()

    scope = {"type": "http", "method": "POST", "path": "/upload", "query_string": b""}
    configure(timings=True)
    asyncio.run(_hang_up(scope | {"headers": []}, app, cancel=True))
    [page] = timings(wire)
    assert page["transaction"] == "POST /upload"
    assert page["contexts"]["trace"]["status"] == "cancelled"
    assert page["contexts"]["trace"]["data"] == {}


def test_a_timing_that_cannot_be_made_does_not_break_the_page(
    wire: Wire, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def broken(*args: Any) -> None:
        raise RuntimeError("secret-value")

    app = make_app()
    app.get("/")(lambda: {"a": 1})
    configure(timings=True)
    monkeypatch.setattr(_timings.Timer, "send", broken)
    assert TestClient(app).get("/").json() == {"a": 1}
    monkeypatch.setattr(_timings.Page, "__init__", broken)
    assert TestClient(app).get("/").json() == {"a": 1}
    assert "secret-value" not in caplog.text


class Upstream(BaseHTTPRequestHandler):
    """What the pages call: /slow/ waits, and /body/ sends its headers and then waits."""

    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:
        if "slow" in self.path:
            time.sleep(0.2)
        self.send_response(404 if "missing" in self.path else 200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.flush()
        if "body" in self.path:
            time.sleep(0.2)
        self.wfile.write(b"ok")

    def do_POST(self) -> None:
        self.rfile.read(int(self.headers["Content-Length"]))
        self.do_GET()

    def log_message(self, *args: Any) -> None: ...


@pytest.fixture
def upstream() -> Iterator[str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    server.server_close()


def spans(wire: Wire, call: Callable[[], object]) -> list[dict[str, Any]]:
    """What a page that makes `call` sends about it."""
    app = make_app()
    app.get("/")(lambda: call() and None)
    configure(timings=True)
    assert TestClient(app).get("/").status_code == 200
    [page] = timings(wire)
    assert all(span["trace_id"] == page["contexts"]["trace"]["trace_id"] for span in page["spans"])
    assert all(
        page["start_timestamp"] <= span["start_timestamp"] <= span["timestamp"] <= page["timestamp"]
        for span in page["spans"]
    )
    return page["spans"]


def open_url(url: str) -> bytes:
    try:
        with urllib.request.urlopen(url) as response:  # noqa: S310
            return response.read()
    except urllib.error.HTTPError as refused:
        with refused:
            return refused.read()


def test_a_call_is_a_span_with_its_method_host_status_and_time(wire: Wire, upstream: str) -> None:
    [span] = spans(wire, lambda: open_url(f"{upstream}/slow/path-value?q=query-value"))
    assert span["op"] == "http.client"
    assert span["description"] == "GET 127.0.0.1"
    assert span["status"] == "ok"
    assert span["data"] == {
        "http.request.method": "GET",
        "server.address": "127.0.0.1",
        "http.response.status_code": 200,
    }
    assert 0.15 < took(span) < 1
    assert "-value" not in wire.raw()


def test_a_call_lasts_until_its_body_has_been_read(wire: Wire, upstream: str) -> None:
    [span] = spans(wire, lambda: open_url(f"{upstream}/body/"))
    assert 0.15 < took(span) < 1


def test_requests_calls_are_counted_through_to_the_body(wire: Wire, upstream: str) -> None:
    [missing, body] = spans(
        wire,
        lambda: (
            requests.get(f"{upstream}/missing", timeout=5),
            requests.get(f"{upstream}/body/", timeout=5),
        ),
    )
    assert (missing["status"], missing["data"]["http.response.status_code"]) == (
        "invalid_argument",
        404,
    )
    assert 0.15 < took(body) < 1


@pytest.mark.parametrize("fetch", [open_url, requests.get, httpx.get])
def test_a_call_that_fails_is_a_span_with_its_errors_type(
    wire: Wire, fetch: Callable[[str], object]
) -> None:
    with socket.socket() as unused:
        unused.bind(("127.0.0.1", 0))
        url = f"http://127.0.0.1:{unused.getsockname()[1]}/path-value"

        def fails() -> None:
            with pytest.raises((OSError, httpx.ConnectError)):
                fetch(url)

        [span] = spans(wire, fails)
    assert span["status"] == "internal_error"
    assert span["data"].keys() == {"http.request.method", "server.address", "error.type"}
    assert span["data"]["error.type"] in {
        "ConnectionRefusedError",
        "NewConnectionError",
        "ConnectError",
    }
    assert "-value" not in wire.raw()


def test_a_connection_that_never_opens_is_counted(wire: Wire) -> None:
    """requests connects before it sends anything, and that can be the whole wait."""

    def times_out() -> None:
        with pytest.raises(requests.ConnectionError):
            requests.get("https://127.0.0.1:1/path-value", timeout=5)

    [span] = spans(wire, times_out)
    assert span["description"] == "CONNECT 127.0.0.1"
    assert span["data"]["error.type"] == "NewConnectionError"


def test_httpx_calls_are_counted(wire: Wire, upstream: str) -> None:
    [span] = spans(wire, lambda: httpx.get(f"{upstream}/slow/path-value?q=query-value"))
    assert span["description"] == "GET 127.0.0.1"
    assert span["data"]["http.response.status_code"] == 200
    assert 0.15 < took(span) < 1
    assert "-value" not in wire.raw()


def test_async_httpx_calls_are_counted(wire: Wire, upstream: str) -> None:
    app = make_app()

    @app.get("/")
    async def home() -> None:
        async with httpx.AsyncClient() as client:
            await asyncio.gather(*[client.get(f"{upstream}/slow/{n}") for n in range(3)])

    configure(timings=True)
    TestClient(app).get("/")
    [page] = timings(wire)
    assert [took(span) > 0.15 for span in page["spans"]] == [True] * 3


@pytest.mark.parametrize(
    "url",
    [
        "http://user-value:pass-value@127.0.0.1:{port}/path-value?q=query-value",
        "http://127.0.0.1:{port}/missing/path-value",
    ],
)
def test_nothing_sent_to_a_page_or_by_it_is_in_its_envelope(
    wire: Wire, upstream: str, url: str
) -> None:
    app = make_app()
    target = url.format(port=upstream.rpartition(":")[2])

    def unread(call: Callable[[], object]) -> None:
        with contextlib.suppress(Exception):
            call()

    @app.post("/orders/{order}")
    async def order(order: str, request: Request) -> None:
        sent = {"Authorization": "Bearer out-value", "Cookie": "a=out-value"}
        await request.body()
        unread(lambda: open_url(target))
        unread(lambda: requests.post(target, data="out-value", headers=sent, timeout=5))
        unread(lambda: httpx.post(target, content="out-value", headers=sent))
        unread(lambda: requests.request("MADE-VALUE", target, timeout=5))

    configure(timings=True)
    TestClient(app, client=("203.0.113.9", 5000)).post(
        "/orders/path-value?q=query-value",
        content="body-value",
        headers={
            "Cookie": "session=cookie-value",
            "Authorization": "Bearer auth-value",
            "X-Forwarded-For": "203.0.113.9",
            "User-Agent": "agent-value",
        },
    )
    [page] = timings(wire)
    assert page["transaction"] == "POST /orders/{order}"
    assert len(page["spans"]) >= 3
    raw = wire.raw().lower()
    assert [found for found in ("-value", "203.0.113.9", "testclient") if found in raw] == []


def test_what_sentry_itself_sends_is_not_counted(
    upstream: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The page waits for its error to go, over the SDK's real transport."""
    sent: list[dict[str, Any]] = []
    monkeypatch.setattr(_timings.Timer, "send", lambda timer, fields: sent.append(fields))
    app = make_app()

    @app.get("/")
    def home() -> None:
        logging.getLogger("shop").error("failed")
        # As the SDK's own thread could, in a Python whose threads inherit the page.
        open_url(f"{upstream}/api/42/envelope/")
        open_url(f"{upstream.replace('127.0.0.1', 'localhost')}/")

    configure(timings=True, dsn=upstream.replace("//", "//key@") + "/42")
    TestClient(app).get("/")
    [page] = sent
    assert [span["description"] for span in page["spans"]] == ["GET localhost"]


def test_calls_a_page_does_not_wait_on_are_not_counted(wire: Wire, upstream: str) -> None:
    app = make_app()

    @app.get("/")
    def home(tasks: BackgroundTasks) -> None:
        tasks.add_task(open_url, upstream)
        thread = threading.Thread(target=open_url, args=(upstream,))
        thread.start()
        thread.join()

    configure(timings=True)
    TestClient(app).get("/")
    open_url(upstream)
    [page] = timings(wire)
    assert page["spans"] == []


def test_a_call_still_waiting_when_the_page_ends_ends_with_it(wire: Wire, upstream: str) -> None:
    app = make_app()

    @app.get("/")
    async def home() -> None:
        loop = asyncio.get_running_loop()
        context = contextvars.copy_context()
        loop.run_in_executor(None, context.run, open_url, f"{upstream}/slow/")
        await asyncio.sleep(0.05)

    configure(timings=True)
    TestClient(app).get("/")
    time.sleep(0.3)
    [page] = timings(wire)
    [span] = page["spans"]
    assert span["timestamp"] == page["timestamp"]
    assert span["status"] == "cancelled"


def test_a_pages_calls_are_capped_and_the_rest_counted(wire: Wire) -> None:
    def many() -> None:
        for _ in range(60):
            with pytest.raises(OSError):
                http.client.HTTPConnection("127.0.0.1", 1).request("GET", "/")

    app = make_app()
    app.get("/")(many)
    configure(timings=True)
    TestClient(app).get("/")
    [page] = timings(wire)
    assert len(page["spans"]) == 50
    assert page["contexts"]["trace"]["data"]["appkit.calls_not_sent"] == 10


def test_timings_are_capped_each_hour_without_using_up_the_errors_cap(
    wire: Wire, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = [1000.0]
    monkeypatch.setattr(time, "monotonic", lambda: now[0])
    monkeypatch.setattr(_timings, "_PER_WINDOW", 30)
    app = make_app()
    app.get("/")(lambda: None)
    configure(timings=True)
    client = TestClient(app)
    for _ in range(40):
        client.get("/")
        wire.items()
    assert len(timings(wire)) == 30
    for number in range(30):
        logging.getLogger("shop").error(f"failure {number}")
    assert len(wire.events()) == 20
    now[0] += 3600
    client.get("/")
    assert len(timings(wire)) == 31


def test_queued_timings_do_not_hold_up_an_errors_wait(wire: Wire) -> None:
    app = make_app()
    app.get("/")(lambda: None)

    @app.get("/broken")
    def broken() -> None:
        raise ValueError

    def slow() -> int:
        time.sleep(0.2)
        return 200

    wire.answer = slow
    configure(timings=True)
    client = TestClient(app)
    started = time.monotonic()
    for _ in range(15):
        client.get("/")
    assert time.monotonic() - started < 1
    client.get("/broken")
    assert time.monotonic() - started < 2
    assert [b'"ValueError"' in body for body in wire.bodies].count(True) == 1
    assert len(timings(wire)) == 16


@pytest.mark.parametrize("answer", [429, 500, None])
def test_with_sentry_down_pages_and_their_calls_are_the_same(
    wire: Wire, upstream: str, answer: int | None
) -> None:
    release = threading.Event()

    def refuses() -> int:
        if answer:
            return answer
        release.wait(30)
        raise OSError("no route to host")

    wire.answer = refuses
    app = make_app()
    app.get("/")(lambda: {"read": open_url(upstream).decode()})
    configure(timings=True)
    client = TestClient(app)
    started = time.monotonic()
    try:
        for _ in range(40):
            assert client.get("/").json() == {"read": "ok"}
        assert time.monotonic() - started < 2
        started = time.monotonic()
        sentry.flush(300)
        assert time.monotonic() - started < 1
    finally:
        release.set()


def test_an_error_and_its_pages_timing_share_a_trace(wire: Wire) -> None:
    app = make_app()

    @app.get("/")
    def home() -> None:
        raise ValueError

    configure(timings=True)
    TestClient(app).get("/")
    [page], [event] = timings(wire), wire.events()
    trace = page["contexts"]["trace"]
    assert event.get("contexts") == {
        "trace": {"trace_id": trace["trace_id"], "span_id": trace["span_id"]}
    }


@pytest.mark.parametrize("options", ["", "timings=True, job='nightly-sync'"])
def test_unless_a_server_asks_nothing_is_imported_or_wrapped(options: str) -> None:
    probe = f"""
import http.client, sys, threading, httpx2, urllib3.connection
from appkit import headers, sentry
points = [
    (http.client.HTTPConnection, "putrequest"), (http.client.HTTPConnection, "send"),
    (http.client.HTTPConnection, "getresponse"), (http.client.HTTPResponse, "_close_conn"),
    (urllib3.connection.HTTPConnection, "connect"),
    (urllib3.connection.HTTPSConnection, "connect"),
    (httpx2.HTTPTransport, "handle_request"),
    (httpx2.AsyncHTTPTransport, "handle_async_request"),
]
before = [getattr(*point) for point in points]
assert sentry.configure(
    service="s", version="v", cloud="gcp", environment="e", dsn="{test_sentry.DSN}",
    loggers=["s"], {options}
)
assert sentry.page() is None
assert [getattr(*point) for point in points] == before
assert "appkit._timings" not in sys.modules
"""
    result = subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True)  # noqa: S603
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("name", ["__init__", "answered"])
def test_a_fault_in_the_measuring_leaves_a_call_as_it_was(
    wire: Wire, upstream: str, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    def broken(*args: Any) -> None:
        raise RuntimeError

    monkeypatch.setattr(_timings.Call, name, broken)
    read: list[bytes] = []
    spans(wire, lambda: read.append(open_url(upstream)))
    assert read == [b"ok"]


def test_timings_that_cannot_start_leave_errors_on(
    wire: Wire, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def broken(*args: Any) -> None:
        raise RuntimeError("secret-value")

    monkeypatch.setattr(_timings, "Timer", broken)
    assert configure(timings=True)
    assert caplog.messages == ["Sentry timings are off: RuntimeError"]
    logging.getLogger("shop").error("failed")
    assert len(wire.events()) == 1


def test_a_connection_one_page_opened_counts_for_the_page_that_uses_it(
    wire: Wire, upstream: str
) -> None:
    connection = urllib3.connection.HTTPConnection("127.0.0.1", int(upstream.rpartition(":")[2]))
    app = make_app()
    app.get("/opens")(connection.connect)

    @app.get("/uses")
    def uses() -> None:
        connection.request("GET", "/")
        assert connection.getresponse().data == b"ok"

    configure(timings=True)
    client = TestClient(app)
    for path in ("/opens", "/uses"):
        client.get(path)
    connection.close()
    assert [[span["description"] for span in page["spans"]] for page in timings(wire)] == [
        ["CONNECT 127.0.0.1"],
        ["GET 127.0.0.1"],
    ]


def test_a_call_that_ends_after_its_page_is_cut_short(wire: Wire) -> None:
    configure(timings=True)
    page = sentry.page()
    assert page
    call = page.call("GET", "example.com")
    assert call
    page.answering({"type": "http.response.body", "body": b"ok"})
    time.sleep(0.01)
    call.answered(200)
    page.finish("GET", "/")
    [sent] = timings(wire)
    assert sent["spans"][0]["timestamp"] == sent["timestamp"]


def test_a_tools_calls_are_counted(wire: Wire, upstream: str) -> None:
    def lookup() -> str:
        return open_url(upstream).decode()

    manager = mcp.session_manager("demo", instructions="A demo.", tools=[lookup])

    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        async with manager.run():
            yield

    app = FastAPI(lifespan=lifespan)
    headers.install(app)
    gate: Any = mcp.BearerGate(manager.handle_request, lambda: "token")
    app.router.routes.append(Route("/mcp", gate))
    configure(timings=True)
    call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "lookup"}}
    with TestClient(app) as client:
        client.post(
            "/mcp",
            json=call,
            headers={"Authorization": "Bearer token", "Accept": "application/json"},
        )
    [page] = timings(wire)
    assert page["transaction"] == "POST /mcp"
    assert [span["description"] for span in page["spans"]] == ["GET 127.0.0.1"]


def test_a_stream_that_breaks_before_its_first_words_is_an_error(wire: Wire) -> None:
    def body() -> Iterator[bytes]:
        raise ValueError
        yield b"never"

    app = make_app()
    app.get("/chat")(lambda: StreamingResponse(body()))
    configure(timings=True)
    with pytest.raises(ValueError):
        TestClient(app).get("/chat")
    [page], [event] = timings(wire), wire.events()
    trace = page["contexts"]["trace"]
    assert event["contexts"]["trace"]["trace_id"] == trace["trace_id"]
    # The caller did get the 200.
    assert (trace["status"], trace["data"]) == (
        "internal_error",
        {"http.response.status_code": 200},
    )


@pytest.fixture
def broken_off() -> Iterator[Callable[[bytes, bool], str]]:
    """The URL of a server that sends only part of an answer, then stalls or hangs up."""
    with socket.create_server(("127.0.0.1", 0)) as server:

        def serve(answer: bytes, stall: bool) -> str:
            def once() -> None:
                connection, _ = server.accept()
                with connection:
                    connection.recv(65536)
                    connection.sendall(b"HTTP/1.1 200 OK\r\n" + answer)
                    if stall:
                        connection.settimeout(5)
                        connection.recv(1)

            threading.Thread(target=once, daemon=True).start()
            return f"http://127.0.0.1:{server.getsockname()[1]}/"

        yield serve


def read_with_urllib(url: str) -> None:
    with urllib.request.urlopen(url, timeout=0.3) as response:  # noqa: S310
        response.read()


def read_with_requests(url: str) -> None:
    requests.get(url, timeout=0.3)


@pytest.mark.parametrize("read", [read_with_urllib, read_with_requests])
@pytest.mark.parametrize("stall", [True, False])
@pytest.mark.parametrize(
    "answer",
    [
        b"Content-Length: 9\r\n\r\nhalf",
        b"Transfer-Encoding: chunked\r\n\r\n4\r\nhalf\r\n",
        b"Transfer-Encoding: chunked\r\n\r\n9\r\nhalf",
    ],
)
def test_a_call_whose_body_breaks_off_is_an_error(
    wire: Wire,
    broken_off: Callable[[bytes, bool], str],
    read: Callable[[str], None],
    stall: bool,
    answer: bytes,
) -> None:
    seen: list[str] = []

    def call() -> None:
        try:
            read(broken_off(answer, stall))
        except Exception as exc:
            seen.append(type(exc).__name__)

    [span] = spans(wire, call)
    assert len(seen) == 1
    assert span["status"] == "internal_error"
    assert span["data"]["http.response.status_code"] == 200
    assert span["data"]["error.type"]
    assert (took(span) > 0.25) is stall


def test_reading_a_refusals_body_is_not_an_error_of_its_own(wire: Wire, upstream: str) -> None:
    [span] = spans(wire, lambda: open_url(f"{upstream}/missing/"))
    assert span["data"]["http.response.status_code"] == 404
    assert "error.type" not in span["data"]


def test_an_error_after_the_page_has_no_trace(wire: Wire) -> None:
    app = make_app()

    @app.get("/")
    def home(tasks: BackgroundTasks) -> None:
        tasks.add_task(logging.getLogger("shop").error, "failed")

    configure(timings=True)
    TestClient(app).get("/")
    [event] = wire.events()
    assert "contexts" not in event


def test_a_task_that_fails_after_an_empty_answer_leaves_the_page_as_it_was(wire: Wire) -> None:
    def task() -> None:
        raise ValueError

    app = make_app()

    @app.get("/")
    def home() -> RedirectResponse:
        return RedirectResponse("/login", 303, background=BackgroundTask(task))

    configure(timings=True)
    with pytest.raises(ValueError):
        TestClient(app, follow_redirects=False).get("/")
    [page] = timings(wire)
    assert page["contexts"]["trace"]["status"] == "ok"
