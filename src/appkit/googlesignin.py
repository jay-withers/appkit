"""Sign in with Google, for the people on an app's list, beside the passcode gate."""

from __future__ import annotations

import json
import logging
from collections.abc import Callable
from typing import Any
from urllib.request import Request as Post
from urllib.request import urlopen

from appkit._signin import FLOW_SECONDS as FLOW_SECONDS
from appkit._signin import MAX_EXCHANGES as MAX_EXCHANGES
from appkit._signin import RETRY_SECONDS as RETRY_SECONDS
from appkit._signin import TIMEOUT_SECONDS as TIMEOUT_SECONDS
from appkit._signin import Config, SignIn
from appkit._signin import Refusal as Refusal
from appkit.passcode import PasscodeGate

logger = logging.getLogger(__name__)

GOOGLE_SECRET = "GOOGLE-SIGN-IN"  # noqa: S105 - a name, not a value
# Registered with Google by hand as part of the redirect URI, so the same in every app.
CALLBACK_PATH = "/login/google/callback"
FLOW_COOKIE = "__Host-google-flow"

AUTHORIZE_URL = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_URL = "https://oauth2.googleapis.com/token"  # noqa: S105 - an address
ISSUERS = ("https://accounts.google.com", "accounts.google.com")


class GoogleSignIn(SignIn):
    """The start and callback of Google's sign-in, giving out `gate`'s sessions.

    `config` returns the `GOOGLE-SIGN-IN` secret, or None while there is none. It and
    `base_url`, the app's public address, are called on every use. `start`, `finish` and
    `available` can block, so call them from `def` routes, not `async def` ones.
    """

    _provider = "google"
    _scope = "openid email"
    _flow_cookie = FLOW_COOKIE
    _logger = logger
    _unlisted = "unverified, or not on the list"

    def __init__(
        self,
        gate: PasscodeGate,
        *,
        config: Callable[[], str | None],
        base_url: Callable[[], str],
    ) -> None:
        self._read = config
        self._base_url = base_url
        super().__init__(gate)

    def _config(self) -> Config | None:
        found = self._looked_up(GOOGLE_SECRET, self._secret_and_base_url)
        if found is None:
            return None
        raw, base_url = found
        if not base_url:
            logger.warning("%s is set, but the app has no base URL", GOOGLE_SECRET)
            return None
        try:
            return _parse(raw, base_url)
        except ValueError:
            logger.warning(
                "%s is malformed: it must be a JSON object with client_id, client_secret "
                "and a list of allowed_emails",
                GOOGLE_SECRET,
            )
            return None

    def _secret_and_base_url(self) -> tuple[str, str] | None:
        raw = self._read()
        if not raw or not raw.strip():
            return None
        return raw, self._base_url().rstrip("/")

    def _person(self, claims: dict[str, Any]) -> str:
        email = claims.get("email")
        if claims.get("email_verified") is not True or not isinstance(email, str):
            return ""
        return _normal(email)

    def _open(self, post: Post) -> Any:
        return urlopen(post, timeout=TIMEOUT_SECONDS)  # noqa: S310 - a constant


def _parse(raw: str, base_url: str) -> Config:
    match json.loads(raw):
        case {
            "client_id": str(client_id),
            "client_secret": str(client_secret),
            "allowed_emails": [*emails],
        } if client_id and client_secret and all(isinstance(each, str) for each in emails):
            key = client_secret.encode("utf-8")
            return Config(
                client_id=client_id,
                allowed=frozenset(_normal(each) for each in emails) - {""},
                redirect_uri=f"{base_url}{CALLBACK_PATH}",
                authorize_url=AUTHORIZE_URL,
                token_url=TOKEN_URL,
                expected={"iss": ISSUERS, "aud": (client_id,)},
                key=key,
                flow_key=key,
                prove=lambda: {"client_secret": client_secret},
            )
    raise ValueError("not the expected shape")


def _normal(email: str) -> str:
    # As bytes, to fold ASCII only: str.lower makes a k of the Kelvin sign.
    return email.strip().encode("utf-8", "replace").lower().decode("utf-8")
