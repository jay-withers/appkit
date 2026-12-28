"""Microsoft sign-in (microsoftsignin.py), through a small app and a fake Microsoft on localhost."""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit

import pytest
from fastapi import Depends, FastAPI, Request
from fastapi.responses import PlainTextResponse, Response
from fastapi.testclient import TestClient

from appkit import microsoftsignin
from appkit.microsoftsignin import CALLBACK_PATH, FLOW_COOKIE, MicrosoftSignIn, Refusal
from appkit.passcode import PASSCODE_SECRET, PasscodeGate
from tests.test_googlesignin import assert_refused, browser, id_token
from tests.test_passcode import World

TENANT = "11111111-aaaa-4bbb-8ccc-000000000001"
CLIENT = "22222222-aaaa-4bbb-8ccc-000000000002"
PERSON = "33333333-aaaa-4bbb-8ccc-000000000003"
SAM = "44444444-aaaa-4bbb-8ccc-000000000004"
STRANGER = "55555555-aaaa-4bbb-8ccc-000000000005"
KEY = "a-random-signing-key-of-forty-characters"
CODE = "the-auth-code"
ASSERTION = "the-managed-identity-token"
SECRETS_AND_NAMES = (PERSON, SAM, STRANGER, KEY, CODE, ASSERTION, "the-access-token", "Pat Smith")


class FakeMicrosoft:
    """The tenant's token endpoint, holding the client to what it asked for when it started."""

    def __init__(self) -> None:
        self.asked: dict[str, str] = {}
        self.claims: dict[str, Any] = {}
        self.answer: Callable[[], tuple[int, bytes]] | None = None
        self.calls = 0

    def exchange(self, path: str, form: dict[str, str]) -> tuple[int, bytes]:
        self.calls += 1
        if self.answer:
            return self.answer()
        challenge = base64.urlsafe_b64encode(
            hashlib.sha256(form.pop("code_verifier").encode()).digest()
        )
        expected = {
            "grant_type": "authorization_code",
            "code": CODE,
            "client_id": CLIENT,
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "client_assertion": ASSERTION,
            "redirect_uri": self.asked["redirect_uri"],
        }
        if (
            path != f"/{TENANT}/oauth2/v2.0/token"
            or form != expected
            or challenge.rstrip(b"=").decode() != self.asked["code_challenge"]
        ):
            return 400, b'{"error": "invalid_grant"}'
        claims = {
            "iss": f"https://login.microsoftonline.com/{TENANT}/v2.0",
            "tid": TENANT,
            "aud": CLIENT,
            "exp": int(time.time()) + 3600,
            "nonce": self.asked["nonce"],
            "oid": PERSON,
            "name": "Pat Smith",
        } | self.claims
        return 200, json.dumps(
            {"access_token": "the-access-token", "id_token": id_token(claims)}
        ).encode()


@pytest.fixture
def microsoft(monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeMicrosoft]:
    fake = FakeMicrosoft()

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            body = self.rfile.read(int(self.headers["Content-Length"])).decode()
            status, answer = fake.exchange(self.path, dict(parse_qsl(body)))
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
    real = urlsplit(microsoftsignin.TOKEN_URL)
    assert (real.scheme, real.netloc) == ("https", "login.microsoftonline.com")
    monkeypatch.setattr(
        microsoftsignin, "TOKEN_URL", f"http://127.0.0.1:{server.server_address[1]}{real.path}"
    )
    yield fake
    server.shutdown()
    thread.join()
    server.server_close()


@dataclass(frozen=True)
class FakeMicrosoftSettings:
    microsoft_tenant_id: str = TENANT
    microsoft_client_id: str = CLIENT
    microsoft_allowed_object_ids: str = f"{PERSON},{SAM}"


class MicrosoftWorld(World):
    """What the app supplies, changeable mid-test as its caches would be."""

    def __init__(self) -> None:
        super().__init__()
        self.base_url = "https://app.example.com"
        self.microsoft = FakeMicrosoftSettings()
        self.key: str | None = KEY
        self.unreadable: Exception | None = None
        self.key_lookups = 0
        self.identity: Callable[[], str] = lambda: ASSERTION
        self.assertions = 0

    def configure(self, **changes: Any) -> None:
        self.microsoft = replace(self.microsoft, **changes)

    def signing_key(self) -> str | None:
        self.key_lookups += 1
        if self.unreadable:
            raise self.unreadable
        return self.key

    def assertion(self) -> str:
        self.assertions += 1
        return self.identity()


@pytest.fixture
def world() -> MicrosoftWorld:
    return MicrosoftWorld()


@pytest.fixture
def gate(world: MicrosoftWorld) -> PasscodeGate:
    return PasscodeGate("app_session", settings=lambda: world.settings, secret=world.secret)


def sign_in_for(world: MicrosoftWorld, gate: PasscodeGate) -> MicrosoftSignIn:
    return MicrosoftSignIn(
        gate,
        settings=lambda: world.microsoft,
        signing_key=world.signing_key,
        base_url=lambda: world.base_url,
        assertion=world.assertion,
    )


@pytest.fixture
def sign_in(world: MicrosoftWorld, gate: PasscodeGate) -> MicrosoftSignIn:
    return sign_in_for(world, gate)


@pytest.fixture
def app(gate: PasscodeGate, sign_in: MicrosoftSignIn) -> FastAPI:
    app = FastAPI()

    @app.get("/login/microsoft")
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


@pytest.fixture
def client(app: FastAPI) -> TestClient:
    return browser(app)


def start(client: TestClient, microsoft: FakeMicrosoft) -> dict[str, str]:
    """Follow the button to Microsoft, returning what it sends back to the callback."""
    response = client.get("/login/microsoft")
    assert response.status_code == 303
    microsoft.asked = dict(parse_qsl(urlsplit(response.headers["location"]).query))
    return {"state": microsoft.asked["state"], "code": CODE}


def finish(client: TestClient, answer: dict[str, str]) -> Any:
    return client.get(f"{CALLBACK_PATH}?{urlencode(answer)}")


def complete(client: TestClient, microsoft: FakeMicrosoft) -> Any:
    return finish(client, start(client, microsoft))


# --- signing in ---------------------------------------------------------------


def test_the_button_asks_the_tenant_only_for_who_it_is(world, client):
    response = client.get("/login/microsoft")
    url = urlsplit(response.headers["location"])
    asked = dict(parse_qsl(url.query))
    assert f"{url.scheme}://{url.netloc}{url.path}" == (
        f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/authorize"
    )
    assert asked["client_id"] == CLIENT
    assert asked["redirect_uri"] == "https://app.example.com/login/microsoft/callback"
    assert asked["response_type"] == "code"
    assert asked["scope"] == "openid profile"
    assert asked["prompt"] == "select_account"
    assert asked["code_challenge_method"] == "S256"
    assert KEY not in response.headers["location"]


def test_the_managed_identity_is_asked_only_for_a_real_callback(world, client, microsoft):
    answer = start(client, microsoft)
    finish(client, answer | {"state": "wrong"})
    assert world.assertions == 0
    complete(client, microsoft)
    assert world.assertions == 1


def test_a_person_on_the_list_gets_in(client, microsoft):
    response = complete(client, microsoft)
    assert (response.status_code, response.headers["location"]) == (303, "/")
    assert client.get("/").json() == {"page": "home"}


def test_the_session_cookie_lasts_as_long_as_the_passcodes(world, client, microsoft):
    world.settings = replace(world.settings, cookie_max_age_seconds=1234)
    cookies = complete(client, microsoft).headers.get_list("set-cookie")
    session = next(c for c in cookies if c.startswith("app_session="))
    for attribute in ("Max-Age=1234", "HttpOnly", "Secure", "SameSite=lax", "Path=/"):
        assert attribute in session


def test_a_session_older_than_the_cookie_lifetime_is_refused(client, microsoft, monkeypatch):
    complete(client, microsoft)
    session = client.cookies["app_session"]
    later = time.time() + 3601
    monkeypatch.setattr(time, "time", lambda: later)
    # Sent by hand: the client drops the expired cookie itself.
    client.cookies.clear()
    assert client.get("/", headers={"cookie": f"app_session={session}"}).status_code == 303


def test_guids_compare_whatever_their_case(world, client, microsoft):
    world.configure(
        microsoft_tenant_id=f" {TENANT.upper()} ",
        microsoft_client_id=CLIENT.upper(),
        microsoft_allowed_object_ids=f"{SAM.upper()} ,\n {PERSON.upper()},",
    )
    complete(client, microsoft)
    assert client.get("/").status_code == 200


def test_an_upper_case_object_id_from_microsoft_still_matches(client, microsoft):
    microsoft.claims = {"oid": PERSON.upper()}
    complete(client, microsoft)
    assert client.get("/").status_code == 200


# --- people who may not come in -----------------------------------------------


@pytest.mark.parametrize("oid", [STRANGER, "", None, [PERSON], 7, f"{PERSON}x", "\ud800"])
def test_an_unlisted_account_gets_no_session(client, microsoft, oid):
    microsoft.claims = {"oid": oid}
    assert_refused(client, complete(client, microsoft), Refusal.NOT_ALLOWED)


@pytest.mark.parametrize("claim", ["email", "preferred_username", "upn", "sub", "name"])
def test_no_other_claim_can_stand_in_for_the_object_id(client, microsoft, claim):
    """Someone can choose what most of these say."""
    microsoft.claims = {"oid": STRANGER, claim: PERSON}
    assert_refused(client, complete(client, microsoft), Refusal.NOT_ALLOWED)


def test_a_person_taken_off_the_list_loses_their_session(world, client, microsoft):
    complete(client, microsoft)
    world.configure(microsoft_allowed_object_ids=SAM)
    assert client.get("/").status_code == 303


def test_other_people_keep_their_sessions_when_one_is_removed(world, client, microsoft):
    complete(client, microsoft)
    world.configure(microsoft_allowed_object_ids=PERSON)
    assert client.get("/").status_code == 200


# --- the session --------------------------------------------------------------


def test_a_session_token_does_not_carry_the_object_id(gate, sign_in):
    token = gate.issue_for(PERSON)
    assert gate.valid(token)
    assert PERSON not in token


def test_a_passcode_session_works_beside_microsoft(gate, sign_in):
    assert gate.valid(gate.issue())


@pytest.mark.parametrize("rotated", ["passcode", "signing key"])
def test_changing_either_key_ends_named_sessions(world, gate, sign_in, rotated):
    token = gate.issue_for(PERSON)
    if rotated == "passcode":
        world.secrets[PASSCODE_SECRET] = "a-new-passcode"
    else:
        world.key = KEY[::-1]
    assert not gate.valid(token)


def test_a_microsoft_session_does_not_open_mcp(client, microsoft):
    from appkit.mcp import BearerGate

    complete(client, microsoft)
    session = client.cookies["app_session"]
    gated = TestClient(BearerGate(PlainTextResponse("tools"), lambda: "the-mcp-token"))
    headers = {"authorization": f"Bearer {session}", "cookie": f"app_session={session}"}
    assert gated.post("/mcp", headers=headers).status_code == 401


# --- configuration ------------------------------------------------------------


def test_microsoft_is_available_once_set_up(sign_in):
    assert sign_in.available()


@pytest.mark.parametrize("blank", ["", "  "])
def test_microsoft_is_unavailable_and_quiet_when_not_set_up(world, sign_in, caplog, blank):
    world.microsoft = FakeMicrosoftSettings(blank, blank, blank)
    assert not sign_in.available()
    assert not caplog.records
    # An app that never sets it up needn't have the secret, or wait for a lookup.
    assert world.key_lookups == 0


@pytest.mark.parametrize(
    ("setting", "value"),
    [
        (setting, value)
        for setting in (
            "microsoft_tenant_id",
            "microsoft_client_id",
            "microsoft_allowed_object_ids",
        )
        for value in ("", "common", "pat@example.com", f"{SAM}/x", f"{SAM}\n{SAM}x")
    ],
)
def test_a_missing_or_malformed_setting_hides_microsoft_and_names_it(
    world, client, gate, sign_in, caplog, setting, value
):
    world.configure(**{setting: value})
    assert not sign_in.available()
    assert [record.levelno for record in caplog.records] == [logging.WARNING]
    assert setting in caplog.text
    assert not any(each in caplog.text for each in (*SECRETS_AND_NAMES, "pat@example.com"))
    client.cookies.set("app_session", gate.issue())
    assert client.get("/").status_code == 200


@pytest.mark.parametrize("key", [None, "", "k" * 31, " " * 40, f"{'k' * 31} \n"])
def test_a_missing_or_short_signing_key_hides_microsoft_and_warns(world, sign_in, caplog, key):
    world.key = key
    assert not sign_in.available()
    assert "signing key" in caplog.text
    assert "kkk" not in caplog.text


@pytest.mark.parametrize("key", ["k" * 32, "\N{POUND SIGN}" * 32, "\udcff" * 32])
def test_any_signing_key_of_32_characters_will_do(world, client, microsoft, key):
    world.key = key
    complete(client, microsoft)
    assert client.get("/").status_code == 200


@pytest.mark.parametrize("base_url", ["", "app.example.com"])
def test_a_missing_or_malformed_base_url_hides_microsoft_and_warns(
    world, sign_in, caplog, base_url
):
    world.base_url = base_url
    assert not sign_in.available()
    assert "base URL" in caplog.text


def test_an_unreadable_signing_key_leaves_the_passcode_working(
    world, client, gate, sign_in, caplog
):
    world.unreadable = RuntimeError(f"denied {KEY}")
    assert not sign_in.available()
    assert "RuntimeError" in caplog.text
    assert KEY not in caplog.text
    assert gate.check_passcode("test-passcode")
    client.cookies.set("app_session", gate.issue())
    assert client.get("/").status_code == 200


def test_settings_that_raise_hide_microsoft_and_warn(world, gate, caplog):
    def broken() -> FakeMicrosoftSettings:
        raise RuntimeError(f"bad value {PERSON}")

    sign_in = MicrosoftSignIn(
        gate,
        settings=broken,
        signing_key=world.signing_key,
        base_url=lambda: world.base_url,
        assertion=world.assertion,
    )
    assert not sign_in.available()
    assert "RuntimeError" in caplog.text
    assert PERSON not in caplog.text


def test_a_failed_lookup_is_not_repeated_for_a_minute(world, gate, sign_in, monkeypatch):
    world.unreadable = RuntimeError("denied")
    now = time.monotonic()
    monkeypatch.setattr(time, "monotonic", lambda: now)
    for _ in range(3):
        assert not sign_in.available()
        assert not gate.valid(f"person.{int(time.time())}.x")
    assert world.key_lookups == 1
    world.unreadable = None
    now += 61
    assert sign_in.available()


def test_a_session_is_refused_once_the_configuration_is_gone(world, client, microsoft):
    complete(client, microsoft)
    world.microsoft = FakeMicrosoftSettings("", "", "")
    assert client.get("/").status_code == 303


def test_the_routes_lead_back_to_the_login_page_when_not_set_up(world, client):
    world.microsoft = FakeMicrosoftSettings("", "", "")
    response = client.get("/login/microsoft")
    assert (response.status_code, response.headers["location"]) == (303, "/login")
    assert "set-cookie" not in response.headers


def test_configuration_removed_mid_flow_is_a_clean_failure(world, client, microsoft):
    answer = start(client, microsoft)
    world.key = None
    assert_refused(client, finish(client, answer), Refusal.FAILED)


# --- the callback -------------------------------------------------------------


def test_the_flow_cookie_is_short_lived_and_host_only(client):
    cookie = client.get("/login/microsoft").headers["set-cookie"]
    assert cookie.startswith("__Host-microsoft-flow=")
    for attribute in ("Max-Age=600", "HttpOnly", "Secure", "SameSite=lax", "Path=/"):
        assert attribute in cookie
    assert "Domain" not in cookie


def test_the_flow_cookie_gives_a_stranger_nothing_to_guess_the_passcode_from(world, client):
    """Anyone can ask for one, so a signature keyed by the passcode could be guessed offline."""
    del world.secrets[PASSCODE_SECRET]
    assert FLOW_COOKIE in client.get("/login/microsoft").cookies


@pytest.mark.parametrize("claims", [{}, {"oid": STRANGER}])
def test_the_flow_cookie_is_cleared_either_way(client, microsoft, claims):
    microsoft.claims = claims
    complete(client, microsoft)
    assert FLOW_COOKIE not in client.cookies


@pytest.mark.parametrize("state", [None, "", "wrong", "£"])
def test_a_wrong_or_missing_state_is_refused(client, microsoft, state):
    answer = start(client, microsoft) | {"state": state or ""}
    if state is None:
        del answer["state"]
    assert_refused(client, finish(client, answer), Refusal.EXPIRED)
    assert microsoft.calls == 0


def test_a_callback_replayed_in_another_browser_is_refused(app, client, microsoft):
    answer = start(client, microsoft)
    victim = browser(app)
    victim.get("/login/microsoft")
    assert_refused(victim, finish(victim, answer), Refusal.EXPIRED)
    assert microsoft.calls == 0


def test_a_callback_replayed_in_the_same_browser_is_refused(client, microsoft):
    answer = start(client, microsoft)
    finish(client, answer)
    client.cookies.delete("app_session")
    assert_refused(client, finish(client, answer), Refusal.EXPIRED)


def test_a_flow_left_too_long_is_refused(client, microsoft, monkeypatch):
    answer = start(client, microsoft)
    flow = client.cookies[FLOW_COOKIE]
    later = time.time() + 601
    monkeypatch.setattr(time, "time", lambda: later)
    client.cookies.clear()
    response = client.get(
        f"{CALLBACK_PATH}?{urlencode(answer)}", headers={"cookie": f"{FLOW_COOKIE}={flow}"}
    )
    assert_refused(client, response, Refusal.EXPIRED)


@pytest.mark.parametrize(
    ("error", "why"),
    [("access_denied", Refusal.CANCELLED), ("server_error", Refusal.FAILED)],
)
def test_an_error_from_microsoft_is_a_clean_failure(client, microsoft, error, why):
    state = start(client, microsoft)["state"]
    assert_refused(client, finish(client, {"state": state, "error": error}), why)
    assert microsoft.calls == 0


def test_a_callback_without_a_code_is_a_clean_failure(world, client, microsoft):
    state = start(client, microsoft)["state"]
    assert_refused(client, finish(client, {"state": state}), Refusal.FAILED)
    assert world.assertions == 0


@pytest.mark.parametrize(
    ("status", "body"),
    [
        (400, b'{"error": "invalid_client"}'),
        (500, b"oops"),
        (200, b"not json"),
        (200, b"{}"),
        (200, b'{"id_token": "one-part"}'),
    ],
)
def test_a_bad_answer_from_microsoft_is_a_clean_failure(client, microsoft, caplog, status, body):
    microsoft.answer = lambda: (status, body)
    assert_refused(client, complete(client, microsoft), Refusal.FAILED)
    assert "microsoft sign-in" in caplog.text


def test_microsoft_being_unreachable_is_a_clean_failure(client, microsoft, monkeypatch):
    answer = start(client, microsoft)
    # Port 9 (discard) has nothing listening.
    monkeypatch.setattr(microsoftsignin, "TOKEN_URL", "http://127.0.0.1:9/token")
    assert_refused(client, finish(client, answer), Refusal.FAILED)


def test_microsoft_being_too_slow_is_a_clean_failure(client, microsoft, monkeypatch):
    monkeypatch.setattr(microsoftsignin, "TIMEOUT_SECONDS", 0.05)

    def slow() -> tuple[int, bytes]:
        time.sleep(0.3)
        return 200, b"{}"

    microsoft.answer = slow
    assert_refused(client, complete(client, microsoft), Refusal.FAILED)


def test_the_managed_identity_failing_is_a_clean_failure(world, client, microsoft, caplog):
    def broken() -> str:
        raise RuntimeError(f"no identity {ASSERTION}")

    world.identity = broken
    assert_refused(client, complete(client, microsoft), Refusal.FAILED)
    assert microsoft.calls == 0
    assert "RuntimeError" in caplog.text
    assert ASSERTION not in caplog.text


@pytest.mark.parametrize("token", ["", None])
def test_an_empty_managed_identity_token_is_a_clean_failure(world, client, microsoft, token):
    world.identity = lambda: token
    assert_refused(client, complete(client, microsoft), Refusal.FAILED)
    assert microsoft.calls == 0


def test_a_stuck_managed_identity_cannot_tie_up_every_thread(world, app, client, microsoft):
    arrived, release = threading.Semaphore(0), threading.Event()

    def hold() -> str:
        arrived.release()
        release.wait(5)
        return ""

    world.identity = hold
    answer = start(client, microsoft)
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
        assert world.assertions == 4
    finally:
        release.set()
        timer.cancel()
        for thread in threads:
            thread.join()

    world.identity = lambda: ASSERTION
    assert complete(client, microsoft).headers["location"] == "/"


@pytest.mark.parametrize(
    "claims",
    [
        {"iss": "https://login.microsoftonline.com/common/v2.0"},
        {"iss": f"https://login.microsoftonline.com/{STRANGER}/v2.0"},
        {"iss": f"https://sts.windows.net/{TENANT}/"},
        {"tid": STRANGER},
        {"tid": None},
        {"aud": "another-client"},
        {"aud": None},
        {"exp": 1},
        {"exp": None},
        {"nonce": "another-nonce"},
        {"nonce": None},
    ],
)
def test_an_id_token_meant_for_something_else_is_refused(client, microsoft, caplog, claims):
    microsoft.claims = claims
    assert_refused(client, complete(client, microsoft), Refusal.FAILED)
    assert f"wrong {next(iter(claims))} in the ID token" in caplog.text


@pytest.mark.parametrize("claims", [{}, {"oid": STRANGER}, {"nonce": "x"}])
def test_nothing_personal_or_secret_is_logged(client, microsoft, caplog, claims):
    caplog.set_level(logging.DEBUG, logger="appkit")
    microsoft.claims = claims
    complete(client, microsoft)
    ours = " ".join(r.getMessage() for r in caplog.records if r.name.startswith("appkit"))
    assert not any(value in ours for value in SECRETS_AND_NAMES)
