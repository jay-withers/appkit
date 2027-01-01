"""appkit.telemetry, exporting to a stub OTLP receiver on localhost."""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest
import requests
from fastapi import APIRouter, BackgroundTasks, FastAPI
from fastapi.testclient import TestClient
from opentelemetry import propagate, trace
from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
from opentelemetry.instrumentation.requests import RequestsInstrumentor
from opentelemetry.proto.collector.logs.v1.logs_service_pb2 import ExportLogsServiceRequest
from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceRequest
from opentelemetry.proto.trace.v1.trace_pb2 import Span, Status

from appkit import googlesignin, headers, microsoftsignin, telemetry

NAMES = ("shop", "shop.api", "shop.api.db", "appkit", "opentelemetry", "urllib3")
KEY = "Basic c2VjcmV0LWtleQ=="


class Receiver:
    """An OTLP receiver that is also the third party the app calls."""

    def __init__(self) -> None:
        self.status = 200
        self.hang = threading.Event()
        self.hang.set()
        self.exports: list[tuple[str, bytes]] = []
        self.headers: list[dict[str, str]] = []
        self.calls: list[dict[str, str]] = []
        receiver = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                body = self.rfile.read(int(self.headers["Content-Length"]))
                receiver.hang.wait(30)
                receiver.exports.append((self.path, body))
                receiver.headers.append({k.lower(): v for k, v in self.headers.items()})
                self._answer(receiver.status)

            def do_GET(self) -> None:
                receiver.calls.append({k.lower(): v for k, v in self.headers.items()})
                self._answer(200)

            def _answer(self, status: int) -> None:
                self.send_response(status)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, format: str, *args: Any) -> None:
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        self.url = f"http://127.0.0.1:{self._server.server_port}"
        threading.Thread(target=self._server.serve_forever, args=(0.01,), daemon=True).start()

    def close(self) -> None:
        self.hang.set()
        self._server.shutdown()
        self._server.server_close()

    def sent(self, path: str) -> list[bytes]:
        return [body for where, body in self.exports if where == f"/otlp/v1/{path}"]

    def spans(self) -> list[Span]:
        telemetry.flush()
        return [
            span
            for body in self.sent("traces")
            for resource in ExportTraceServiceRequest.FromString(body).resource_spans
            for scope in resource.scope_spans
            for span in scope.spans
        ]

    def logs(self) -> list[tuple[str, Any]]:
        telemetry.flush()
        return [
            (scope.scope.name, record)
            for body in self.sent("logs")
            for resource in ExportLogsServiceRequest.FromString(body).resource_logs
            for scope in resource.scope_logs
            for record in scope.log_records
        ]

    def raw(self) -> str:
        """Everything exported, whatever field it is in."""
        telemetry.flush()
        return b"".join(body for _, body in self.exports).decode("utf-8", "replace")


def attributes(item: Any) -> dict[str, Any]:
    return {a.key: getattr(a.value, a.value.WhichOneof("value")) for a in item.attributes}


@pytest.fixture
def receiver(monkeypatch: pytest.MonkeyPatch) -> Iterator[Receiver]:
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    receiver = Receiver()
    yield receiver
    receiver.close()


@pytest.fixture(autouse=True)
def reset(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Undo what configure and instrument change in the process."""
    monkeypatch.setenv("OTEL_SEMCONV_STABILITY_OPT_IN", "")
    # Seconds, so a provider still retrying is quick to shut down.
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_TIMEOUT", "1")
    textmap = propagate.get_global_textmap()
    before = {name: list(logging.getLogger(name).handlers) for name in NAMES}
    yield
    propagate.set_global_textmap(textmap)
    for name, handlers in before.items():
        logging.getLogger(name).handlers = handlers
    if RequestsInstrumentor().is_instrumented_by_opentelemetry:
        RequestsInstrumentor().uninstrument()
    for provider in telemetry._providers:
        provider.shutdown()
    telemetry._providers = ()
    telemetry._requests_traced = False


def configure(url: str, **changed: Any) -> bool:
    given: dict[str, Any] = {
        "service": "shop",
        "version": "v1.2.3",
        "cloud": "gcp",
        "endpoint": f"{url}/otlp",
        "headers": {"Authorization": KEY},
        "loggers": ["shop"],
    }
    return telemetry.configure(**given | changed)


@pytest.fixture
def make_client() -> Iterator[Callable[[FastAPI], TestClient]]:
    apps: list[FastAPI] = []

    def make(app: FastAPI) -> TestClient:
        telemetry.instrument(app)
        apps.append(app)
        return TestClient(app, raise_server_exceptions=False)

    yield make
    for app in apps:
        FastAPIInstrumentor.uninstrument_app(app)


def test_a_request_is_one_span_named_by_its_route_template(
    receiver: Receiver, make_client: Callable[[FastAPI], TestClient]
) -> None:
    app = FastAPI()
    router = APIRouter(prefix="/orders")
    router.add_api_route("/{order}", lambda order: order)
    app.include_router(router)
    assert configure(receiver.url)

    assert make_client(app).get("/orders/17").status_code == 200

    (span,) = receiver.spans()
    assert span.name == "GET /orders/{order}"
    assert span.kind == Span.SPAN_KIND_SERVER
    assert attributes(span) == {
        "http.request.method": "GET",
        "http.route": "/orders/{order}",
        "http.response.status_code": 200,
    }
    assert span.end_time_unix_nano > span.start_time_unix_nano
    (body,) = receiver.sent("traces")
    (resource,) = ExportTraceServiceRequest.FromString(body).resource_spans
    assert attributes(resource.resource) == {
        "service.name": "shop",
        "service.version": "v1.2.3",
        "cloud.provider": "gcp",
    }
    assert receiver.headers[0]["authorization"] == KEY


@pytest.mark.parametrize("path", ["/orders/alice-17", "/alice-17", "/broken/alice-17"])
def test_nothing_a_caller_sent_is_exported(
    receiver: Receiver, make_client: Callable[[FastAPI], TestClient], path: str
) -> None:
    def broken(order: str) -> None:
        raise ValueError(f"cannot read {order}")

    app = FastAPI()
    app.add_api_route("/orders/{order}", lambda order: order)
    app.add_api_route("/broken/{order}", broken)
    configure(receiver.url)
    client = make_client(app)
    client.cookies.set("session", "cookie-secret")

    client.get(
        path,
        params={"q": "query-secret"},
        headers={
            "Authorization": "Bearer bearer-secret",
            "User-Agent": "agent-secret",
            "X-Forwarded-For": "203.0.113.9",
            "Host": "host-secret",
        },
    )
    client.request("method-secret", "/orders/1")

    assert len(receiver.spans()) == 2
    raw = receiver.raw()
    for value in ("alice-17", "secret", "203.0.113.9", "testclient", "cannot read"):
        assert value not in raw


def test_a_failed_request_keeps_the_exception_type(
    receiver: Receiver, make_client: Callable[[FastAPI], TestClient]
) -> None:
    def broken() -> None:
        raise ValueError("no")

    app = FastAPI()
    app.add_api_route("/broken", broken)
    configure(receiver.url)
    make_client(app).get("/broken")

    (span,) = receiver.spans()
    assert attributes(span)["error.type"] == "ValueError"
    assert span.status.code == Status.STATUS_CODE_ERROR
    assert span.status.message == ""
    assert not span.events


def test_an_outbound_call_keeps_only_host_method_and_status(
    receiver: Receiver, make_client: Callable[[FastAPI], TestClient]
) -> None:
    app = FastAPI()
    app.add_api_route(
        "/", lambda: requests.get(f"{receiver.url}/v1/alice?key=call-secret", timeout=5).status_code
    )
    configure(receiver.url)
    assert make_client(app).get("/").json() == 200

    call, server = sorted(receiver.spans(), key=lambda s: s.kind, reverse=True)
    assert call.kind == Span.SPAN_KIND_CLIENT
    assert call.name == "GET 127.0.0.1"
    assert attributes(call) == {
        "http.request.method": "GET",
        "server.address": "127.0.0.1",
        "http.response.status_code": 200,
    }
    assert call.parent_span_id == server.span_id
    assert call.end_time_unix_nano > call.start_time_unix_nano
    assert "alice" not in receiver.raw()
    assert "call-secret" not in receiver.raw()


def test_a_failed_outbound_call_does_not_export_its_url(
    receiver: Receiver, make_client: Callable[[FastAPI], TestClient]
) -> None:
    def broken() -> None:
        requests.get("http://127.0.0.1:1/v1/alice?key=call-secret", timeout=5)

    app = FastAPI()
    app.add_api_route("/", broken)
    configure(receiver.url)
    make_client(app).get("/")

    spans = receiver.spans()
    (call,) = (span for span in spans if span.kind == Span.SPAN_KIND_CLIENT)
    assert attributes(call) == {"http.request.method": "GET", "server.address": "127.0.0.1"}
    assert call.status.code == Status.STATUS_CODE_ERROR
    for value in ("alice", "call-secret", "Max retries"):
        assert value not in receiver.raw()


@pytest.mark.parametrize(
    "path",
    [
        "/healthz",
        "/readyz",
        "/health",
        "/ready",
        "/ready/",
        googlesignin.CALLBACK_PATH,
        microsoftsignin.CALLBACK_PATH,
    ],
)
def test_probes_and_sign_in_callbacks_are_not_traced(
    receiver: Receiver, make_client: Callable[[FastAPI], TestClient], path: str
) -> None:
    def check() -> None:
        requests.get(receiver.url, timeout=5)

    app = FastAPI()
    app.add_api_route(path, check)
    configure(receiver.url)

    assert make_client(app).get(path, params={"code": "code-secret"}).status_code == 200
    assert receiver.calls
    assert receiver.spans() == []


@pytest.mark.parametrize("path", ["/health/weight", "/orders/ready", "/already"])
def test_a_page_named_like_a_probe_is_traced(
    receiver: Receiver, make_client: Callable[[FastAPI], TestClient], path: str
) -> None:
    app = FastAPI()
    app.add_api_route(path, lambda: None)
    configure(receiver.url)
    make_client(app).get(path, headers={"Host": "health.example.com"})
    assert [span.name for span in receiver.spans()] == [f"GET {path}"]


def test_a_callers_trace_headers_are_ignored_and_none_are_sent_on(
    receiver: Receiver, make_client: Callable[[FastAPI], TestClient]
) -> None:
    app = FastAPI()
    app.add_api_route("/", lambda: requests.get(receiver.url, timeout=5).status_code)
    configure(receiver.url)
    stranger = "0af7651916cd43dd8448eb211c80319c"
    make_client(app).get(
        "/",
        headers={
            # Not sampled, which would otherwise drop the span.
            "traceparent": f"00-{stranger}-b7ad6b7169203331-00",
            "tracestate": "vendor=state-secret",
            "baggage": "user=baggage-secret",
        },
    )

    spans = receiver.spans()
    assert len(spans) == 2
    assert stranger not in {span.trace_id.hex() for span in spans}
    assert "secret" not in receiver.raw()
    assert not {"traceparent", "tracestate", "baggage"} & set(receiver.calls[0])


def test_a_background_task_is_traced_without_its_arguments(
    receiver: Receiver, make_client: Callable[[FastAPI], TestClient]
) -> None:
    def page(tasks: BackgroundTasks) -> None:
        tasks.add_task(lambda name: None, "task-secret")

    app = FastAPI()
    app.add_api_route("/", page)
    configure(receiver.url)
    make_client(app).get("/")
    assert {span.name for span in receiver.spans()} == {"GET /", "background task"}
    assert "task-secret" not in receiver.raw()


def test_only_the_named_loggers_lines_are_exported_with_their_trace(
    receiver: Receiver, make_client: Callable[[FastAPI], TestClient]
) -> None:
    def page() -> None:
        logging.getLogger("shop.api").warning("sold %d", 3, extra={"card": "extra-secret"})
        logging.getLogger("shopping").warning("not ours")
        logging.getLogger("other").warning("not ours")

    app = FastAPI()
    app.add_api_route("/", page)
    # Naming a child too must not send its lines twice.
    configure(receiver.url, loggers=["shop", "shop.api"])
    make_client(app).get("/")

    (span,) = receiver.spans()
    ((name, record),) = receiver.logs()
    assert name == "shop.api"
    assert record.body.string_value == "sold 3"
    assert record.severity_text == "WARNING"
    assert record.severity_number == 13
    assert (record.trace_id, record.span_id) == (span.trace_id, span.span_id)
    assert record.time_unix_nano
    assert attributes(record) == {}
    assert "secret" not in receiver.raw()


URL = "https://api.example.com/v1/items?key=url-secret&q=it's-secret"


@pytest.mark.parametrize(
    "line",
    [
        f"GET {URL} failed",
        f"read failed: '{URL}'",
        "Max retries exceeded with url: /v1/items?key=url-secret (Caused by x)",
        "redirected to https://api.example.com/v1/items?url-secret",
        "came back to https://api.example.com/v1/items#access_token=url-secret",
        "GET https://alice:url-secret@api.example.com/v1/items",
    ],
)
def test_a_logged_urls_query_string_is_not_exported(receiver: Receiver, line: str) -> None:
    configure(receiver.url)
    logging.getLogger("shop").warning("%s", line)
    ((_, record),) = receiver.logs()
    assert "/v1/items" in record.body.string_value
    assert "secret" not in receiver.raw()


def test_text_that_only_looks_like_a_url_part_is_kept(receiver: Receiver) -> None:
    line = "really? see #12 (#13), mail bob@example.com"
    configure(receiver.url)
    logging.getLogger("shop").warning(line)
    ((_, record),) = receiver.logs()
    assert record.body.string_value == line


def test_an_exported_exception_has_its_types_and_frames_but_no_messages(
    receiver: Receiver,
) -> None:
    def call() -> None:
        try:
            raise ConnectionError(f"cannot reach {URL}")
        except ConnectionError as exc:
            raise TimeoutError(f"gave up on {URL}") from exc

    def read() -> None:
        try:
            call()
        except TimeoutError:
            raise ValueError(f"while handling {URL}")  # noqa: B904

    configure(receiver.url)
    try:
        read()
    except ValueError:
        logging.getLogger("shop").exception("read failed")

    ((_, record),) = receiver.logs()
    sent = attributes(record)
    assert set(sent) == {"exception.type", "exception.stacktrace"}
    assert record.body.string_value == "read failed"
    assert sent["exception.type"] == "ValueError"
    stack = sent["exception.stacktrace"]
    assert stack.index("ValueError") < stack.index("TimeoutError") < stack.index("ConnectionError")
    assert "in call" in stack and "in read" in stack
    for value in ("url-secret", "it's-secret", "api.example.com"):
        assert value not in receiver.raw()


def test_an_exception_its_raiser_hid_is_not_exported(receiver: Receiver) -> None:
    configure(receiver.url)
    try:
        try:
            raise ConnectionError
        except ConnectionError:
            raise ValueError from None
    except ValueError:
        logging.getLogger("shop").exception("read failed")
    ((_, record),) = receiver.logs()
    assert attributes(record)["exception.stacktrace"].count("Error\n") == 1


def test_a_bad_format_string_does_not_raise(
    receiver: Receiver, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(logging, "raiseExceptions", False)
    configure(receiver.url)
    logging.getLogger("shop").warning("%d", "text")
    assert receiver.logs() == []


@pytest.mark.parametrize(
    "changed",
    [
        {"endpoint": ""},
        {"headers": {}},
        {"headers": {"Authorization": ""}},
        {"headers": {"Authorization": KEY, "api-key": " \n"}},
        {"headers": {"Authorization": "Basic "}},
        {"headers": {"Authorization": "bearer"}},
    ],
)
def test_without_an_endpoint_or_a_key_nothing_is_set_up(
    receiver: Receiver, make_client: Callable[[FastAPI], TestClient], changed: dict[str, Any]
) -> None:
    app = FastAPI()
    app.add_api_route("/", lambda: logging.getLogger("shop").warning("hello"))
    before = app.build_middleware_stack
    assert not configure(receiver.url, **changed)
    telemetry.instrument(app)
    assert app.build_middleware_stack == before
    TestClient(app).get("/")
    telemetry.flush()
    assert receiver.exports == []


def test_configuring_twice_sends_each_line_once(receiver: Receiver) -> None:
    assert configure(receiver.url)
    assert configure("http://127.0.0.1:1")
    logging.getLogger("shop").warning("once")
    assert len(receiver.logs()) == 1


def test_an_app_instrumented_twice_sends_each_request_once(
    receiver: Receiver,
    make_client: Callable[[FastAPI], TestClient],
    caplog: pytest.LogCaptureFixture,
) -> None:
    app = FastAPI()
    app.add_api_route("/", lambda: requests.get(receiver.url, timeout=5).status_code)
    configure(receiver.url)
    telemetry.instrument(app)
    make_client(app).get("/")
    make_client(FastAPI())
    assert len(receiver.spans()) == 2
    assert caplog.text == ""


def test_a_trailing_newline_in_a_header_is_dropped(receiver: Receiver) -> None:
    configure(receiver.url, headers={"api-key": "secret-key\n"})
    logging.getLogger("shop").warning("hello")
    assert len(receiver.logs()) == 1
    assert receiver.headers[0]["api-key"] == "secret-key"


@pytest.mark.parametrize("value", ["secret-key\nX", "secret-k\u00e9y"])
def test_an_unusable_header_is_refused_without_logging_it(
    receiver: Receiver, caplog: pytest.LogCaptureFixture, value: str
) -> None:
    assert not configure(receiver.url, headers={"api-key": value})
    logging.getLogger("shop").warning("hello")
    telemetry.flush()
    assert "api-key" in caplog.text
    assert "secret-k" not in caplog.text


@pytest.mark.parametrize("state", ["dead", "hanging", "refusing"])
def test_a_broken_receiver_never_slows_or_breaks_the_app(
    receiver: Receiver,
    make_client: Callable[[FastAPI], TestClient],
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
    state: str,
) -> None:
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_TIMEOUT", "3")
    if state == "hanging":
        receiver.hang.clear()
    receiver.status = 401
    app = FastAPI()
    app.add_api_route("/", lambda: logging.getLogger("shop").warning("hello"))
    configure("http://127.0.0.1:1" if state == "dead" else receiver.url)
    client = make_client(app)

    started = time.monotonic()
    assert client.get("/").status_code == 200
    telemetry.flush(timeout_millis=300)
    assert client.get("/").status_code == 200
    assert time.monotonic() - started < 2
    assert KEY not in caplog.text
    assert KEY.removeprefix("Basic ") not in caplog.text


def test_a_failed_exports_own_logs_are_not_exported(
    receiver: Receiver, caplog: pytest.LogCaptureFixture
) -> None:
    receiver.status = 401
    caplog.set_level(logging.DEBUG, "urllib3")
    configure(receiver.url, loggers=["shop", "opentelemetry", "urllib3"])
    logging.getLogger("shop").warning("hello")
    telemetry.flush()
    assert "Failed to export" in caplog.text
    telemetry.flush()
    assert [name for name, _ in receiver.logs()] == ["shop"]


def test_a_flush_that_fails_does_not_raise(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    class Broken:
        def force_flush(self, timeout_millis: int) -> None:
            raise RuntimeError("broken")

        def shutdown(self) -> None:
            pass

    monkeypatch.setattr(telemetry, "_providers", (Broken(),))
    telemetry.flush()
    assert "flushing telemetry failed: RuntimeError" in caplog.text


@pytest.mark.parametrize("name", ["", "root"])
def test_the_root_logger_is_refused_as_it_has_every_librarys_lines(name: str) -> None:
    with pytest.raises(ValueError, match="root logger"):
        configure("http://127.0.0.1:1", headers={}, loggers=["shop", name])


def test_flushing_when_no_thread_can_start_does_not_raise(
    receiver: Receiver, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(self: threading.Thread) -> None:
        raise RuntimeError("can't create new thread at interpreter shutdown")

    configure(receiver.url)
    monkeypatch.setattr(threading.Thread, "start", refuse)
    telemetry.flush()


def test_another_librarys_spans_are_not_exported(receiver: Receiver) -> None:
    configure(receiver.url)
    with trace.get_tracer("mcp-python-sdk").start_as_current_span("tools/call"):
        pass
    assert receiver.spans() == []


def test_a_crash_behind_the_security_headers_sends_its_type_and_template(
    receiver: Receiver, make_client: Callable[[FastAPI], TestClient]
) -> None:
    def broken(order: str) -> None:
        raise ValueError(f"cannot read {order}")

    router = APIRouter(prefix="/orders")
    router.add_api_route("/{order}", broken)
    app = FastAPI()
    app.include_router(router, prefix="/v1")
    headers.install(app)
    configure(receiver.url, loggers=["shop", "appkit"])
    assert make_client(app).get("/v1/orders/alice-17").status_code == 500

    (span,) = receiver.spans()
    assert attributes(span)["error.type"] == "ValueError"
    ((_, record),) = receiver.logs()
    assert record.body.string_value == "unhandled error on GET /v1/orders/{order}"
    assert "alice-17" not in receiver.raw()


def test_an_exception_that_cannot_be_printed_still_gets_the_security_headers(
    receiver: Receiver, make_client: Callable[[FastAPI], TestClient]
) -> None:
    class Unprintable(Exception):
        def __str__(self) -> str:
            raise RuntimeError("no text")

    def broken() -> None:
        raise Unprintable

    app = FastAPI()
    app.add_api_route("/broken", broken)
    headers.install(app)
    configure(receiver.url)
    response = make_client(app).get("/broken")
    assert response.status_code == 500
    assert "Content-Security-Policy" in response.headers


def test_a_route_without_a_path_does_not_export_the_one_asked_for(
    receiver: Receiver, make_client: Callable[[FastAPI], TestClient]
) -> None:
    site = FastAPI()
    site.add_api_route("/orders/{order}", lambda order: order)
    app = FastAPI()
    app.host("shop.example.com", site)
    configure(receiver.url)
    client = make_client(app)
    client.get("/orders/alice-17", headers={"Host": "shop.example.com"})
    (span,) = receiver.spans()
    assert span.name == "GET"
    assert "alice-17" not in receiver.raw()


@pytest.mark.parametrize("cut", ["shop.api", "shop.api.db"])
def test_a_named_logger_that_does_not_propagate_is_exported_once(
    receiver: Receiver, monkeypatch: pytest.MonkeyPatch, cut: str
) -> None:
    monkeypatch.setattr(logging.getLogger(cut), "propagate", False)
    configure(receiver.url, loggers=["shop.api.db", "shop"])
    logging.getLogger("shop.api.db").warning("hello")
    logging.getLogger("shop").warning("hello")
    assert sorted(name for name, _ in receiver.logs()) == ["shop", "shop.api.db"]


def test_an_app_something_else_instrumented_is_warned_about(
    receiver: Receiver, caplog: pytest.LogCaptureFixture
) -> None:
    app = FastAPI()
    FastAPIInstrumentor.instrument_app(app)
    configure(receiver.url)
    telemetry.instrument(app)
    FastAPIInstrumentor.uninstrument_app(app)
    assert "already instrumented the app" in caplog.text
    assert "already instrumented requests" not in caplog.text


def test_requests_something_else_instrumented_is_warned_about(
    receiver: Receiver,
    make_client: Callable[[FastAPI], TestClient],
    caplog: pytest.LogCaptureFixture,
) -> None:
    RequestsInstrumentor().instrument()
    configure(receiver.url)
    make_client(FastAPI())
    assert "already instrumented requests" in caplog.text
    assert "already instrumented the app" not in caplog.text
