"""What the Google and Microsoft sign-ins share (_signin.py), where the two could be confused."""

from __future__ import annotations

import base64
import io
import json
import time
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit

import pytest
from fastapi import FastAPI, Request
from fastapi.responses import PlainTextResponse, Response
from fastapi.testclient import TestClient

from appkit import googlesignin, microsoftsignin
from appkit._signin import SignIn
from appkit.googlesignin import GoogleSignIn
from appkit.microsoftsignin import MicrosoftSignIn
from appkit.passcode import PasscodeGate
from tests.test_googlesignin import CONFIG, browser
from tests.test_googlesignin import PERSON as EMAIL
from tests.test_microsoftsignin import CLIENT, PERSON, TENANT, FakeMicrosoftSettings
from tests.test_passcode import World

# The same for both, so that only the separation keeps their cookies apart.
SHARED_KEY = "one-secret-given-to-both-providers"


def gate() -> PasscodeGate:
    world = World()
    return PasscodeGate("app_session", settings=lambda: world.settings, secret=world.secret)


@pytest.fixture
def client() -> TestClient:
    google = GoogleSignIn(
        gate(),
        config=lambda: json.dumps(CONFIG | {"client_secret": SHARED_KEY}),
        base_url=lambda: "https://app.example.com",
    )
    microsoft = MicrosoftSignIn(
        gate(),
        settings=FakeMicrosoftSettings,
        signing_key=lambda: SHARED_KEY,
        base_url=lambda: "https://app.example.com",
        assertion=lambda: "an-assertion",
    )
    app = FastAPI()
    for name, sign_in in {"google": google, "microsoft": microsoft}.items():
        add_routes(app, name, sign_in)
    return browser(app)


def add_routes(app: FastAPI, name: str, sign_in: SignIn) -> None:
    @app.get(f"/login/{name}")
    def start() -> Response:
        return sign_in.start()

    @app.get(f"/login/{name}/callback")
    def callback(request: Request) -> Response:
        return sign_in.finish(
            request, to="/", refused=lambda why: PlainTextResponse(why, status_code=403)
        )


@pytest.mark.parametrize(
    ("mine", "other", "claims"),
    [
        (
            "google",
            "microsoft",
            {
                "iss": "https://accounts.google.com",
                "aud": CONFIG["client_id"],
                "email": EMAIL,
                "email_verified": True,
            },
        ),
        (
            "microsoft",
            "google",
            {
                "iss": f"https://login.microsoftonline.com/{TENANT}/v2.0",
                "aud": CLIENT,
                "tid": TENANT,
                "oid": PERSON,
            },
        ),
    ],
)
def test_a_flow_finishes_only_with_the_provider_it_started_with(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    mine: str,
    other: str,
    claims: dict[str, Any],
) -> None:
    """The apps' tests replace each module's `urlopen` like this too, so it must stay there."""
    sent = client.get(f"/login/{mine}")
    asked = dict(parse_qsl(urlsplit(sent.headers["location"]).query))
    cookie = client.cookies[f"__Host-{mine}-flow"]
    posted: list[str] = []

    def urlopen(post: Any, timeout: float) -> io.BytesIO:
        posted.append(post.full_url)
        body = claims | {"nonce": asked["nonce"], "exp": int(time.time()) + 60}
        payload = base64.urlsafe_b64encode(json.dumps(body).encode()).decode()
        return io.BytesIO(json.dumps({"id_token": f"header.{payload}.signature"}).encode())

    for module in (googlesignin, microsoftsignin):
        monkeypatch.setattr(module, "urlopen", urlopen)
    answer = urlencode({"state": asked["state"], "code": "a-code"})
    client.cookies.clear()

    def finish(name: str) -> Any:
        return client.get(
            f"/login/{name}/callback?{answer}", headers={"cookie": f"__Host-{name}-flow={cookie}"}
        )

    crossed = finish(other)
    assert (crossed.status_code, crossed.text) == (403, "expired")
    assert finish(mine).status_code == 303
    assert len(posted) == 1
