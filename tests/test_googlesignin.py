"""Google sign-in (googlesignin.py), through a small app and a fake Google on localhost."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, parse_qsl, urlencode, urlsplit

import pytest
from fastapi import Depends, FastAPI, Request
from fastapi.responses import PlainTextResponse, Response
from fastapi.testclient import TestClient

from appkit import googlesignin
from appkit.googlesignin import CALLBACK_PATH, FLOW_COOKIE, GoogleSignIn, Refusal
from appkit.passcode import PASSCODE_SECRET, PasscodeGate
from tests.test_passcode import World

PERSON = "pat@example.com"
CODE = "the-auth-code"
CONFIG: dict[str, Any] = {
    "client_id": "the-client-id",
    "client_secret": "the-client-secret",
    "allowed_emails": [PERSON, "sam@example.com"],
}
SECRETS_AND_NAMES = (PERSON, CODE, CONFIG["client_secret"], "the-access-token")


def id_token(claims: object) -> str:
    body = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
    return f"header.{body}.signature"


class FakeGoogle:
    """The token endpoint, holding the client to what it asked for when it started."""

    def __init__(self) -> None:
        self.asked: dict[str, str] = {}
        self.claims: dict[str, Any] = {}
        self.answer: Callable[[], tuple[int, bytes]] | None = None
        self.calls = 0

    def exchange(self, form: dict[str, str]) -> tuple[int, bytes]:
        self.calls += 1
        if self.answer:
            return self.answer()
        challenge = base64.urlsafe_b64encode(
            hashlib.sha256(form["code_verifier"].encode()).digest()
        )
        expected = {
            "grant_type": "authorization_code",
            "code": CODE,
            "client_id": CONFIG["client_id"],
            "client_secret": CONFIG["client_secret"],
            "redirect_uri": self.asked["redirect_uri"],
        }
        if (
            any(form.get(name) != value for name, value in expected.items())
            or challenge.rstrip(b"=").decode() != self.asked["code_challenge"]
        ):
            return 400, b'{"error": "invalid_grant"}'
        claims = {
            "iss": "https://accounts.google.com",
            "aud": CONFIG["client_id"],
            "exp": int(time.time()) + 3600,
            "nonce": self.asked["nonce"],
            "email": PERSON,
            "email_verified": True,
        } | self.claims
        return 200, json.dumps(
            {"access_token": "the-access-token", "id_token": id_token(claims)}
        ).encode()


@pytest.fixture
def google(monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeGoogle]:
    fake = FakeGoogle()

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            body = self.rfile.read(int(self.headers["Content-Length"])).decode()
            status, answer = fake.exchange(dict(parse_qsl(body)))
            self.send_response(status)
            self.send_header("Content-Length", str(len(answer)))
            self.end_headers()
            self.wfile.write(answer)

        def log_message(self, *args: Any) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
    thread.start()
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    monkeypatch.setattr(
        googlesignin, "TOKEN_URL", f"http://127.0.0.1:{server.server_address[1]}/token"
    )
    yield fake
    server.shutdown()
    thread.join()
    server.server_close()


class GoogleWorld(World):
    """What the app supplies, changeable mid-test as its caches would be."""

    def __init__(self) -> None:
        super().__init__()
        self.base_url = "https://app.example.com"
        self.config: str | None = json.dumps(CONFIG)
        self.unreadable: Exception | None = None

    def configure(self, **changes: Any) -> None:
        self.config = json.dumps(CONFIG | changes)

    def read_config(self) -> str | None:
        if self.unreadable:
            raise self.unreadable
        return self.config


@pytest.fixture
def world() -> GoogleWorld:
    return GoogleWorld()


@pytest.fixture
def gate(world: GoogleWorld) -> PasscodeGate:
    return PasscodeGate("app_session", settings=lambda: world.settings, secret=world.secret)


@pytest.fixture
def sign_in(world: GoogleWorld, gate: PasscodeGate) -> GoogleSignIn:
    return GoogleSignIn(gate, config=world.read_config, base_url=lambda: world.base_url)


@pytest.fixture
def app(gate: PasscodeGate, sign_in: GoogleSignIn) -> FastAPI:
    app = FastAPI()

    @app.get("/login/google")
    def start() -> Response:
        return sign_in.start()

    @app.get(CALLBACK_PATH)
    def callback(request: Request) -> Response:
        return sign_in.finish(
            request, to="/", refused=lambda why: PlainTextResponse(why, status_code=403)
        )

    @app.get("/", dependencies=[Depends(gate.require_session)])
    def home() -> dict[str, str]:
        return {"page": "home"}

    return app


def browser(app: FastAPI) -> TestClient:
    return TestClient(app, base_url="https://app.example.com", follow_redirects=False)


@pytest.fixture
def client(app: FastAPI) -> TestClient:
    return browser(app)


def start(client: TestClient, google: FakeGoogle) -> dict[str, str]:
    """Follow the button to Google, returning what Google sends back to the callback."""
    response = client.get("/login/google")
    assert response.status_code == 303
    google.asked = dict(parse_qsl(urlsplit(response.headers["location"]).query))
    return {"state": google.asked["state"], "code": CODE}


def finish(client: TestClient, answer: dict[str, str]) -> Any:
    return client.get(f"{CALLBACK_PATH}?{urlencode(answer)}")


def complete(client: TestClient, google: FakeGoogle) -> Any:
    return finish(client, start(client, google))


def assert_refused(client: TestClient, response: Any, why: Refusal) -> None:
    assert (response.status_code, response.text) == (403, why)
    assert "app_session" not in response.cookies
    assert client.get("/").status_code == 303


# --- signing in ---------------------------------------------------------------


def test_the_button_asks_google_only_for_an_email_address(client):
    response = client.get("/login/google")
    url = urlsplit(response.headers["location"])
    asked = {name: values[0] for name, values in parse_qs(url.query).items()}
    assert (
        f"{url.scheme}://{url.netloc}{url.path}" == "https://accounts.google.com/o/oauth2/v2/auth"
    )
    assert asked["response_type"] == "code"
    assert asked["scope"] == "openid email"
    assert asked["code_challenge_method"] == "S256"
    assert CONFIG["client_secret"] not in response.headers["location"]


def test_the_redirect_uri_ignores_the_host_header(client, google):
    response = client.get("/login/google", headers={"host": "evil.example"})
    asked = dict(parse_qsl(urlsplit(response.headers["location"]).query))
    assert asked["redirect_uri"] == f"https://app.example.com{CALLBACK_PATH}"


def test_a_trailing_slash_on_the_base_url_is_not_doubled(world, client, google):
    world.base_url = "https://app.example.com/"
    start(client, google)
    assert google.asked["redirect_uri"] == f"https://app.example.com{CALLBACK_PATH}"


def test_a_person_on_the_list_gets_in(client, google):
    response = complete(client, google)
    assert response.status_code == 303
    assert response.headers["location"] == "/"
    assert client.get("/").json() == {"page": "home"}


def test_the_session_cookie_lasts_as_long_as_the_passcodes(world, client, google):
    world.settings = replace(world.settings, cookie_max_age_seconds=1234)
    cookies = complete(client, google).headers.get_list("set-cookie")
    session = next(c for c in cookies if c.startswith("app_session="))
    for attribute in ("Max-Age=1234", "HttpOnly", "Secure", "SameSite=lax", "Path=/"):
        assert attribute in session


def test_a_session_older_than_the_cookie_lifetime_is_refused(client, google, monkeypatch):
    complete(client, google)
    session = client.cookies["app_session"]
    later = time.time() + 3601
    monkeypatch.setattr(time, "time", lambda: later)
    # Sent by hand: the client drops the expired cookie itself.
    client.cookies.clear()
    assert client.get("/", headers={"cookie": f"app_session={session}"}).status_code == 303


@pytest.mark.parametrize(
    ("listed", "claimed"), [("  Pat@Example.COM ", PERSON), (PERSON, "PAT@example.com")]
)
def test_emails_compare_trimmed_and_whatever_their_case(world, client, google, listed, claimed):
    world.configure(allowed_emails=[listed])
    google.claims = {"email": claimed}
    complete(client, google)
    assert client.get("/").status_code == 200


def test_a_lookalike_letter_is_not_folded_into_the_real_one(world, client, google):
    """str.lower turns the Kelvin sign into an ASCII k."""
    world.configure(allowed_emails=["kim@example.com"])
    google.claims = {"email": "\N{KELVIN SIGN}im@example.com"}
    assert_refused(client, complete(client, google), Refusal.NOT_ALLOWED)


# --- people who may not come in -----------------------------------------------


@pytest.mark.parametrize(
    "claims",
    [
        {"email": "stranger@example.com"},
        {"email": ""},
        {"email": None},
        {"email": [PERSON]},
        {"email": "\ud800"},
        {"email_verified": False},
        {"email_verified": None},
        {"email_verified": "true"},
    ],
)
def test_an_unlisted_or_unverified_account_gets_no_session(client, google, claims):
    google.claims = claims
    assert_refused(client, complete(client, google), Refusal.NOT_ALLOWED)


@pytest.mark.parametrize("emails", [[], ["", "  "]])
def test_an_empty_list_allows_nobody(world, client, google, sign_in, emails):
    world.configure(allowed_emails=emails)
    google.claims = {"email": ""}
    assert sign_in.available()
    assert_refused(client, complete(client, google), Refusal.NOT_ALLOWED)


def test_a_person_taken_off_the_list_loses_their_session(world, client, google):
    complete(client, google)
    world.configure(allowed_emails=["sam@example.com"])
    assert client.get("/").status_code == 303


def test_other_people_keep_their_sessions_when_one_is_removed(world, client, google):
    complete(client, google)
    world.configure(allowed_emails=[PERSON])
    assert client.get("/").status_code == 200


@pytest.mark.parametrize("config", [None, "", "not json", '{"allowed_emails": []}'])
def test_a_session_is_refused_once_the_configuration_is_gone(world, client, google, config):
    complete(client, google)
    world.config = config
    assert client.get("/").status_code == 303


# --- the session token --------------------------------------------------------


def test_a_session_token_does_not_carry_the_email_address(gate, sign_in):
    token = gate.issue_for(PERSON)
    assert gate.valid(token)
    assert PERSON not in token
    assert "pat" not in token


def test_a_passcode_session_works_beside_google(gate, sign_in):
    assert gate.valid(gate.issue())


def gate_for(world: GoogleWorld, cookie_name: str = "app_session") -> PasscodeGate:
    return PasscodeGate(cookie_name, settings=lambda: world.settings, secret=world.secret)


def test_a_named_token_is_refused_by_a_gate_without_google(world, gate, sign_in):
    assert not gate_for(world).valid(gate.issue_for(PERSON))
    with pytest.raises(ValueError, match="named sessions"):
        gate_for(world).issue_for(PERSON)


def test_a_named_token_cannot_be_used_to_guess_the_passcode(gate, sign_in):
    """Whoever holds one could try passcodes offline if they alone made the key."""
    _, issued, signature = gate.issue_for(PERSON).split(".")
    key = hashlib.sha256(b"test-passcode").digest()
    for text in (f"person.{issued}.{PERSON}", f"{issued}.{PERSON}", issued):
        assert hmac.new(key, text.encode(), hashlib.sha256).hexdigest() != signature


def test_another_app_sharing_the_google_client_does_not_take_the_token(world, gate, sign_in):
    other = gate_for(world, "other_session")
    GoogleSignIn(other, config=world.read_config, base_url=lambda: world.base_url)
    assert other.valid(other.issue_for(PERSON))
    assert not other.valid(gate.issue_for(PERSON))


@pytest.mark.parametrize("rotated", ["passcode", "cookie secret", "client secret"])
def test_changing_any_of_the_keys_ends_named_sessions(world, gate, sign_in, rotated):
    token = gate.issue_for(PERSON)
    if rotated == "passcode":
        world.secrets[PASSCODE_SECRET] = "a-new-passcode"
    elif rotated == "cookie secret":
        world.settings = replace(world.settings, cookie_secret="a-fixed-key")
    else:
        world.configure(client_secret="a-new-client-secret")
    assert not gate.valid(token)


def test_neither_kind_of_token_can_be_rewritten_as_the_other(world, gate, sign_in):
    issued, signature = gate.issue().split(".")
    kind, named_issued, named_signature = gate.issue_for(PERSON).split(".")
    assert not gate.valid(f"{kind}.{issued}.{signature}")
    assert not gate.valid(f"{named_issued}.{named_signature}")


@pytest.mark.parametrize("rest", ["", ".", "123", "123.forged", "x.y", "123.\xe9", "1.2.3"])
def test_a_forged_named_token_is_refused(gate, sign_in, rest):
    kind = gate.issue_for(PERSON).partition(".")[0]
    assert not gate.valid(f"{kind}.{rest}")


def test_a_google_flow_cookie_is_not_a_session(client, gate, google):
    start(client, google)
    assert not gate.valid(client.cookies[FLOW_COOKIE])


def test_a_google_session_does_not_open_mcp(client, google):
    from appkit.mcp import BearerGate

    complete(client, google)
    session = client.cookies["app_session"]
    gated = TestClient(BearerGate(PlainTextResponse("tools"), lambda: "the-mcp-token"))
    headers = {"authorization": f"Bearer {session}", "cookie": f"app_session={session}"}
    assert gated.post("/mcp", headers=headers).status_code == 401


# --- configuration ------------------------------------------------------------


@pytest.mark.parametrize("config", [None, "", "  \n"])
def test_google_is_unavailable_and_quiet_when_not_set_up(world, sign_in, caplog, config):
    world.config = config
    assert not sign_in.available()
    assert not caplog.records


def test_google_is_available_once_set_up(sign_in):
    assert sign_in.available()


@pytest.mark.parametrize(
    "config",
    [
        "pat@example.com the-client-secret",
        json.dumps([PERSON]),
        json.dumps({**CONFIG, "client_id": ""}),
        json.dumps({**CONFIG, "client_secret": None}),
        json.dumps({**CONFIG, "allowed_emails": PERSON}),
        json.dumps({**CONFIG, "allowed_emails": {PERSON: True}}),
        json.dumps({**CONFIG, "allowed_emails": [PERSON, 7]}),
        json.dumps({"client_id": "x", "client_secret": "the-client-secret"}),
    ],
)
def test_a_malformed_configuration_hides_google_and_warns(world, sign_in, caplog, config):
    world.config = config
    assert not sign_in.available()
    assert [record.levelno for record in caplog.records] == [logging.WARNING]
    assert not any(value in caplog.text for value in SECRETS_AND_NAMES)


def test_a_missing_base_url_hides_google_and_warns(world, sign_in, caplog):
    world.base_url = ""
    assert not sign_in.available()
    assert "base URL" in caplog.text


@pytest.mark.parametrize("breakage", ["unreadable", "malformed"])
def test_broken_configuration_leaves_the_passcode_working(
    world, client, gate, sign_in, caplog, breakage
):
    if breakage == "unreadable":
        world.unreadable = RuntimeError(f"denied {PERSON} the-client-secret")
    else:
        world.config = "{"
    assert not sign_in.available()
    assert not any(value in caplog.text for value in SECRETS_AND_NAMES)
    assert gate.check_passcode("test-passcode")
    client.cookies.set("app_session", gate.issue())
    assert client.get("/").status_code == 200


def test_a_failed_lookup_is_not_repeated_for_a_minute(world, gate, sign_in, monkeypatch):
    """The apps cache a secret but not an exception, and a lookup can take a minute to fail."""
    lookups = 0

    def lookup() -> str | None:
        nonlocal lookups
        lookups += 1
        return world.read_config()

    sign_in = GoogleSignIn(gate, config=lookup, base_url=lambda: world.base_url)
    world.unreadable = RuntimeError("denied")
    now = time.monotonic()
    monkeypatch.setattr(time, "monotonic", lambda: now)
    for _ in range(3):
        assert not sign_in.available()
        assert not gate.valid(f"person.{int(time.time())}.x")
    assert lookups == 1

    world.unreadable = None
    now += 59
    assert not sign_in.available()
    now += 2
    assert sign_in.available()
    assert sign_in.available()
    assert lookups == 3


def test_one_request_retries_a_failed_lookup_while_others_carry_on(gate, monkeypatch):
    now = time.monotonic()
    monkeypatch.setattr(time, "monotonic", lambda: now)
    during: list[bool] = []
    broken = True

    def lookup() -> str | None:
        if broken:
            raise RuntimeError("denied")
        if not during:
            during.append(retrying.available())
        return json.dumps(CONFIG)

    retrying = GoogleSignIn(gate, config=lookup, base_url=lambda: "https://app.example.com")
    assert not retrying.available()
    broken = False
    now += 61
    assert retrying.available()
    assert during == [False]


def test_an_expired_token_does_not_cost_a_lookup(world, gate):
    lookups: list[None] = []
    GoogleSignIn(gate, config=lambda: lookups.append(None), base_url=lambda: world.base_url)
    assert not gate.valid("person.1.x")
    assert not lookups
    assert not gate.valid(f"person.{int(time.time())}.x")
    assert lookups


def test_a_base_url_that_raises_hides_google_and_warns(world, gate, caplog):
    def broken() -> str:
        raise RuntimeError(f"no settings for {PERSON}")

    sign_in = GoogleSignIn(gate, config=world.read_config, base_url=broken)
    assert not sign_in.available()
    assert "RuntimeError" in caplog.text
    assert PERSON not in caplog.text


def test_the_routes_lead_back_to_the_login_page_when_not_set_up(world, client):
    world.config = None
    response = client.get("/login/google")
    assert (response.status_code, response.headers["location"]) == (303, "/login")
    assert "set-cookie" not in response.headers


def test_configuration_removed_mid_flow_is_a_clean_failure(world, client, google):
    answer = start(client, google)
    world.config = None
    assert_refused(client, finish(client, answer), Refusal.FAILED)


def test_a_cookie_secret_signs_google_sessions_without_a_passcode(world, client, google):
    world.settings = replace(world.settings, cookie_secret="a-fixed-key")
    del world.secrets[PASSCODE_SECRET]
    complete(client, google)
    assert client.get("/").status_code == 200


# --- the callback -------------------------------------------------------------


def test_the_flow_cookie_is_short_lived_and_host_only(client):
    cookie = client.get("/login/google").headers["set-cookie"]
    assert cookie.startswith("__Host-")
    for attribute in ("Max-Age=600", "HttpOnly", "Secure", "SameSite=lax", "Path=/"):
        assert attribute in cookie
    assert "Domain" not in cookie


def test_the_flow_cookie_gives_a_stranger_nothing_to_guess_the_passcode_from(world, client):
    """Anyone can ask for one, so a signature keyed by the passcode could be guessed offline."""
    del world.secrets[PASSCODE_SECRET]
    assert FLOW_COOKIE in client.get("/login/google").cookies


@pytest.mark.parametrize("claims", [{}, {"email": "stranger@example.com"}])
def test_the_flow_cookie_is_cleared_either_way(client, google, claims):
    google.claims = claims
    complete(client, google)
    assert FLOW_COOKIE not in client.cookies


@pytest.mark.parametrize("state", [None, "", "wrong", "£"])
def test_a_wrong_or_missing_state_is_refused(client, google, state):
    answer = start(client, google) | {"state": state or ""}
    if state is None:
        del answer["state"]
    assert_refused(client, finish(client, answer), Refusal.EXPIRED)
    assert google.calls == 0


def test_a_callback_replayed_in_another_browser_is_refused(app, client, google):
    answer = start(client, google)
    victim = browser(app)
    assert_refused(victim, finish(victim, answer), Refusal.EXPIRED)
    # Even one part-way through a sign-in of its own.
    victim.get("/login/google")
    assert_refused(victim, finish(victim, answer), Refusal.EXPIRED)
    assert google.calls == 0


def test_a_callback_replayed_in_the_same_browser_is_refused(client, google):
    answer = start(client, google)
    finish(client, answer)
    client.cookies.delete("app_session")
    assert_refused(client, finish(client, answer), Refusal.EXPIRED)


def test_a_flow_left_too_long_is_refused(client, google, monkeypatch):
    answer = start(client, google)
    flow = client.cookies[FLOW_COOKIE]
    later = time.time() + 601
    monkeypatch.setattr(time, "time", lambda: later)
    client.cookies.clear()
    response = client.get(
        f"{CALLBACK_PATH}?{urlencode(answer)}", headers={"cookie": f"{FLOW_COOKIE}={flow}"}
    )
    assert_refused(client, response, Refusal.EXPIRED)


@pytest.mark.parametrize("cookie", ["", "junk", "NOW.s.n.v.forged", "NOW.s.n.v.\xe9"])
def test_a_forged_flow_cookie_is_refused(client, google, cookie):
    cookie = cookie.replace("NOW", str(int(time.time())))
    response = client.get(
        f"{CALLBACK_PATH}?state=s&code={CODE}",
        headers={"cookie": f"{FLOW_COOKIE}={cookie}".encode("latin-1")},
    )
    assert_refused(client, response, Refusal.EXPIRED)
    assert google.calls == 0


@pytest.mark.parametrize(
    ("error", "why"),
    [("access_denied", Refusal.CANCELLED), ("server_error", Refusal.FAILED)],
)
def test_an_error_from_google_is_a_clean_failure(client, google, error, why):
    state = start(client, google)["state"]
    assert_refused(client, finish(client, {"state": state, "error": error}), why)
    assert google.calls == 0


def test_a_callback_without_a_code_is_a_clean_failure(client, google):
    state = start(client, google)["state"]
    assert_refused(client, finish(client, {"state": state}), Refusal.FAILED)
    assert google.calls == 0


@pytest.mark.parametrize(
    ("status", "body"),
    [
        (400, b'{"error": "invalid_grant"}'),
        (500, b"oops"),
        (200, b"not json"),
        (200, b"\xff"),
        (200, b"[]"),
        (200, b"{}"),
        (200, b'{"id_token": 7}'),
        (200, b'{"id_token": "one-part"}'),
        (200, b'{"id_token": "a.!.c"}'),
        (200, json.dumps({"id_token": id_token(["not", "claims"])}).encode()),
    ],
)
def test_a_bad_answer_from_google_is_a_clean_failure(client, google, caplog, status, body):
    google.answer = lambda: (status, body)
    assert_refused(client, complete(client, google), Refusal.FAILED)
    assert "google sign-in" in caplog.text


def test_google_being_unreachable_is_a_clean_failure(client, google, monkeypatch):
    answer = start(client, google)
    # Port 9 (discard) has nothing listening.
    monkeypatch.setattr(googlesignin, "TOKEN_URL", "http://127.0.0.1:9/token")
    assert_refused(client, finish(client, answer), Refusal.FAILED)


def test_google_being_too_slow_is_a_clean_failure(client, google, monkeypatch):
    monkeypatch.setattr(googlesignin, "TIMEOUT_SECONDS", 0.05)

    def slow() -> tuple[int, bytes]:
        time.sleep(0.3)
        return 200, b"{}"

    google.answer = slow
    assert_refused(client, complete(client, google), Refusal.FAILED)


def test_a_flood_of_callbacks_cannot_tie_up_every_thread(app, client, google):
    arrived, release = threading.Semaphore(0), threading.Event()

    def hold() -> tuple[int, bytes]:
        arrived.release()
        release.wait(5)
        return 400, b"{}"

    google.answer = hold
    answer = start(client, google)
    cookie = {"cookie": f"{FLOW_COOKIE}={client.cookies[FLOW_COOKIE]}"}

    def replay() -> None:
        browser(app).get(f"{CALLBACK_PATH}?{urlencode(answer)}", headers=cookie)

    threads = [threading.Thread(target=replay) for _ in range(4)]
    # Lets anything past the limit through, rather than hang on it.
    timer = threading.Timer(3, release.set)
    timer.start()
    try:
        for thread in threads:
            thread.start()
        for _ in threads:
            assert arrived.acquire(timeout=5)
        assert_refused(client, finish(client, answer), Refusal.FAILED)
        assert google.calls == 4
    finally:
        release.set()
        timer.cancel()
        for thread in threads:
            thread.join()

    google.answer = None
    assert complete(client, google).headers["location"] == "/"


@pytest.mark.parametrize("breakage", ["empty", "raises"])
def test_a_session_that_cannot_be_signed_is_a_clean_failure(
    world, client, google, caplog, breakage
):
    answer = start(client, google)
    if breakage == "empty":
        world.secrets[PASSCODE_SECRET] = ""
    else:
        del world.secrets[PASSCODE_SECRET]
    assert_refused(client, finish(client, answer), Refusal.FAILED)
    assert FLOW_COOKIE not in client.cookies
    assert {"empty": "ValueError", "raises": "RuntimeError"}[breakage] in caplog.text
    assert PASSCODE_SECRET not in caplog.text


@pytest.mark.parametrize(
    "claims",
    [
        {"iss": "https://evil.example"},
        {"aud": "another-client"},
        {"aud": None},
        {"exp": 1},
        {"exp": None},
        {"nonce": "another-nonce"},
        {"nonce": None},
    ],
)
def test_an_id_token_meant_for_something_else_is_refused(client, google, claims):
    google.claims = claims
    assert_refused(client, complete(client, google), Refusal.FAILED)


@pytest.mark.parametrize(
    "claims", [{}, {"email": "stranger@example.com"}, {"nonce": "x"}, {"email_verified": False}]
)
def test_nothing_personal_or_secret_is_logged(client, google, caplog, claims):
    caplog.set_level(logging.DEBUG, logger="appkit")
    google.claims = claims
    complete(client, google)
    ours = " ".join(r.getMessage() for r in caplog.records if r.name.startswith("appkit"))
    assert not any(value in ours for value in (*SECRETS_AND_NAMES, "stranger"))
