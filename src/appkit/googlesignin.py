"""Sign in with Google, for the people on an app's list, beside the passcode gate."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from http.client import HTTPException
from threading import BoundedSemaphore
from typing import Any
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request as Post
from urllib.request import urlopen

from fastapi import Request, Response, status
from fastapi.responses import RedirectResponse

from appkit.passcode import CLOCK_SKEW_SECONDS, PasscodeGate, People

logger = logging.getLogger(__name__)

GOOGLE_SECRET = "GOOGLE-SIGN-IN"  # noqa: S105 - a name, not a value
# Registered with Google by hand as part of the redirect URI, so the same in every app.
CALLBACK_PATH = "/login/google/callback"
FLOW_COOKIE = "__Host-google-flow"
FLOW_SECONDS = 600

AUTHORIZE_URL = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_URL = "https://oauth2.googleapis.com/token"  # noqa: S105 - an address
ISSUERS = ("https://accounts.google.com", "accounts.google.com")
TIMEOUT_SECONDS = 10
MAX_EXCHANGES = 4
RETRY_SECONDS = 60


class Refusal(StrEnum):
    """Why nobody was signed in, for the app to put into words."""

    CANCELLED = "cancelled"
    EXPIRED = "expired"
    NOT_ALLOWED = "not-allowed"
    FAILED = "failed"


class _Refused(Exception):
    def __init__(self, why: Refusal) -> None:
        super().__init__(why)
        self.why = why


@dataclass(frozen=True, repr=False)
class _Config:
    client_id: str
    client_secret: str
    allowed: frozenset[str]
    redirect_uri: str


class GoogleSignIn:
    """The start and callback of Google's sign-in, giving out `gate`'s sessions.

    `config` returns the `GOOGLE-SIGN-IN` secret, or None while there is none. It and
    `base_url`, the app's public address, are called on every use. `start`, `finish` and
    `available` can block, so call them from `def` routes, not `async def` ones.
    """

    def __init__(
        self,
        gate: PasscodeGate,
        *,
        config: Callable[[], str | None],
        base_url: Callable[[], str],
    ) -> None:
        self._gate = gate
        self._read = config
        self._base_url = base_url
        self._exchanges = BoundedSemaphore(MAX_EXCHANGES)
        self._retry_at = 0.0
        gate.people = self._people

    def available(self) -> bool:
        """Whether to show the button."""
        return self._config() is not None

    def start(self) -> Response:
        """Send the browser to Google, or back to the login page when that isn't set up."""
        config = self._config()
        if config is None:
            return RedirectResponse(self._gate.login_path, status.HTTP_303_SEE_OTHER)
        state, nonce, verifier = (secrets.token_urlsafe(32) for _ in range(3))
        query = urlencode(
            {
                "client_id": config.client_id,
                "redirect_uri": config.redirect_uri,
                "response_type": "code",
                "scope": "openid email",
                "state": state,
                "nonce": nonce,
                "code_challenge": _base64(hashlib.sha256(verifier.encode("ascii")).digest()),
                "code_challenge_method": "S256",
                # Else a refused person is sent straight back with the same account.
                "prompt": "select_account",
            }
        )
        response = RedirectResponse(f"{AUTHORIZE_URL}?{query}", status.HTTP_303_SEE_OTHER)
        flow = f"{int(time.time())}.{state}.{nonce}.{verifier}"
        response.set_cookie(
            FLOW_COOKIE,
            f"{flow}.{_sign_flow(flow, config)}",
            max_age=FLOW_SECONDS,
            httponly=True,
            secure=True,
            # Not strict: the callback is a navigation from Google's site.
            samesite="lax",
        )
        return response

    def finish(
        self, request: Request, *, to: str, refused: Callable[[Refusal], Response]
    ) -> Response:
        """Answer Google's callback: a session and a redirect to `to`, or the page `refused`
        makes. Pass a fixed path as `to`, never one from the request."""
        try:
            session = self._session(request)
        except _Refused as exc:
            response = refused(exc.why)
        else:
            response = RedirectResponse(to, status.HTTP_303_SEE_OTHER)
            self._gate.set_session(response, session)
        response.delete_cookie(FLOW_COOKIE, httponly=True, secure=True, samesite="lax")
        return response

    def _session(self, request: Request) -> str:
        person = self._person(request)
        try:
            return self._gate.issue_for(person)
        except Exception as exc:
            logger.warning("google sign-in failed: can't sign a session: %s", type(exc).__name__)
            raise _Refused(Refusal.FAILED) from None

    def _person(self, request: Request) -> str:
        query = request.query_params
        config = self._config()
        if config is None:
            raise _Refused(Refusal.FAILED)
        flow = request.cookies.get(FLOW_COOKIE, "")
        nonce, verifier = _open_flow(flow, query.get("state", ""), config)
        if error := query.get("error"):
            raise _Refused(Refusal.CANCELLED if error == "access_denied" else Refusal.FAILED)
        code = query.get("code")
        if not code:
            raise _Refused(Refusal.FAILED)

        # One flow cookie can be replayed with any number of made-up codes.
        if not self._exchanges.acquire(blocking=False):
            logger.warning("google sign-in refused: too many at once")
            raise _Refused(Refusal.FAILED)
        try:
            claims = _exchange(config, code, verifier)
        finally:
            self._exchanges.release()
        _check_meant_for_us(claims, config.client_id, nonce)
        email = claims.get("email")
        person = _normal(email) if isinstance(email, str) else ""
        if claims.get("email_verified") is not True or person not in config.allowed:
            logger.warning("google sign-in refused: unverified, or not on the list")
            raise _Refused(Refusal.NOT_ALLOWED)
        return person

    def _people(self) -> People | None:
        config = self._config()
        return People(config.allowed, config.client_secret.encode("utf-8")) if config else None

    def _config(self) -> _Config | None:
        """The configuration, or None: a broken one must not take the passcode down with it."""
        # A lookup can take a minute to fail, and anyone can cause one.
        if time.monotonic() < self._retry_at:
            return None
        if self._retry_at:
            # This request retries, and the rest don't wait for it.
            self._retry_at = time.monotonic() + RETRY_SECONDS
        try:
            raw = self._read()
            if not raw or not raw.strip():
                self._retry_at = 0.0
                return None
            base_url = self._base_url().rstrip("/")
        except Exception as exc:
            self._retry_at = time.monotonic() + RETRY_SECONDS
            # The type alone: this can't tell what a lookup puts in its message.
            logger.warning("%s can't be read: %s", GOOGLE_SECRET, type(exc).__name__)
            return None
        self._retry_at = 0.0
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


def _parse(raw: str, base_url: str) -> _Config:
    match json.loads(raw):
        case {
            "client_id": str(client_id),
            "client_secret": str(client_secret),
            "allowed_emails": [*emails],
        } if client_id and client_secret and all(isinstance(each, str) for each in emails):
            allowed = frozenset(_normal(each) for each in emails) - {""}
            return _Config(client_id, client_secret, allowed, f"{base_url}{CALLBACK_PATH}")
    raise ValueError("not the expected shape")


def _sign_flow(flow: str, config: _Config) -> str:
    # Not the gate's key: anyone can fetch this cookie, and guess offline at a key made
    # from a passcode.
    return hmac.new(config.client_secret.encode(), flow.encode(), hashlib.sha256).hexdigest()


def _open_flow(cookie: str, state: str, config: _Config) -> tuple[str, str]:
    """The nonce and PKCE verifier this browser started with, if `state` is its own."""
    flow, _, signature = cookie.rpartition(".")
    if not flow or not _same(signature, _sign_flow(flow, config)):
        raise _Refused(Refusal.EXPIRED)
    issued, expected, nonce, verifier = flow.split(".")
    age = time.time() - int(issued)
    if not (_same(state, expected) and -CLOCK_SKEW_SECONDS <= age < FLOW_SECONDS):
        raise _Refused(Refusal.EXPIRED)
    return nonce, verifier


def _exchange(config: _Config, code: str, verifier: str) -> dict[str, Any]:
    """The ID token's claims, for the code Google gave this browser."""
    form = {
        "grant_type": "authorization_code",
        "code": code,
        "client_id": config.client_id,
        "client_secret": config.client_secret,
        "redirect_uri": config.redirect_uri,
        "code_verifier": verifier,
    }
    try:
        post = Post(TOKEN_URL, data=urlencode(form).encode("ascii"))
        with urlopen(post, timeout=TIMEOUT_SECONDS) as answer:  # noqa: S310 - a constant
            token = json.load(answer)["id_token"]
        # Unsigned is fine: it came from Google over TLS, not the browser (OIDC Core 3.1.3.7).
        payload = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        if not isinstance(claims, dict):
            raise TypeError("the claims are not an object")
        return claims
    except HTTPError as exc:
        exc.close()
        logger.warning("google sign-in failed: the token endpoint answered %s", exc.code)
    except (OSError, HTTPException, ValueError, LookupError, TypeError, AttributeError) as exc:
        logger.warning("google sign-in failed: no usable answer: %s", type(exc).__name__)
    raise _Refused(Refusal.FAILED)


def _check_meant_for_us(claims: dict[str, Any], client_id: str, nonce: str) -> None:
    expires = claims.get("exp")
    checks = {
        "iss": claims.get("iss") in ISSUERS,
        "aud": claims.get("aud") == client_id,
        "exp": isinstance(expires, int) and time.time() < expires + CLOCK_SKEW_SECONDS,
        "nonce": claims.get("nonce") == nonce,
    }
    if wrong := [name for name, passed in checks.items() if not passed]:
        logger.warning("google sign-in failed: wrong %s in the ID token", ", ".join(wrong))
        raise _Refused(Refusal.FAILED)


def _normal(email: str) -> str:
    # As bytes, to fold ASCII only: str.lower makes a k of the Kelvin sign.
    return email.strip().encode("utf-8", "replace").lower().decode("utf-8")


def _same(presented: str, expected: str) -> bool:
    return hmac.compare_digest(presented.encode("utf-8"), expected.encode("utf-8"))


def _base64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
