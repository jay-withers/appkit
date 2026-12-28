"""What every provider's sign-in shares: an OpenID Connect redirect, its callback, a session."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import secrets
import time
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from http.client import HTTPException
from threading import BoundedSemaphore
from typing import Any, ClassVar
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request as Post

from fastapi import Request, Response, status
from fastapi.responses import RedirectResponse

from appkit.passcode import CLOCK_SKEW_SECONDS, PasscodeGate, People

FLOW_SECONDS = 600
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
class Config:
    """One provider, as the app has it set up."""

    client_id: str
    allowed: frozenset[str]
    redirect_uri: str
    authorize_url: str
    token_url: str
    # The values each of these ID token claims may have.
    expected: dict[str, tuple[str, ...]]
    # Random, so that nothing signed with it helps to guess the passcode.
    key: bytes
    # Different for each provider, so that one's flow cookie is no good to another.
    flow_key: bytes
    # The token request's fields that show it comes from this app.
    prove: Callable[[], dict[str, str]]


class SignIn(ABC):
    """The start and callback of a provider's sign-in, giving out `gate`'s sessions."""

    _provider: ClassVar[str]
    _scope: ClassVar[str]
    _flow_cookie: ClassVar[str]
    _logger: ClassVar[logging.Logger]
    _unlisted: ClassVar[str] = "not on the list"

    def __init__(self, gate: PasscodeGate) -> None:
        self._gate = gate
        self._exchanges = BoundedSemaphore(MAX_EXCHANGES)
        self._retry_at = 0.0
        gate.people = self._people

    @abstractmethod
    def _config(self) -> Config | None:
        """The configuration, or None: a broken one must not take the passcode down with it."""

    @abstractmethod
    def _person(self, claims: dict[str, Any]) -> str:
        """Who the ID token names, as the list has them, or "" for nobody."""

    @abstractmethod
    def _open(self, post: Post) -> Any:
        """Send `post`. Each module calls its own `urlopen`, which the apps' tests replace."""

    def available(self) -> bool:
        """Whether to show the button."""
        return self._config() is not None

    def start(self) -> Response:
        """Send the browser to the provider, or back to the login page when that isn't set up."""
        config = self._config()
        if config is None:
            return RedirectResponse(self._gate.login_path, status.HTTP_303_SEE_OTHER)
        state, nonce, verifier = (secrets.token_urlsafe(32) for _ in range(3))
        query = urlencode(
            {
                "client_id": config.client_id,
                "redirect_uri": config.redirect_uri,
                "response_type": "code",
                "scope": self._scope,
                "state": state,
                "nonce": nonce,
                "code_challenge": _base64(hashlib.sha256(verifier.encode("ascii")).digest()),
                "code_challenge_method": "S256",
                # Else a refused person is sent straight back with the same account.
                "prompt": "select_account",
            }
        )
        response = RedirectResponse(f"{config.authorize_url}?{query}", status.HTTP_303_SEE_OTHER)
        flow = f"{int(time.time())}.{state}.{nonce}.{verifier}"
        response.set_cookie(
            self._flow_cookie,
            f"{flow}.{_sign_flow(flow, config)}",
            max_age=FLOW_SECONDS,
            httponly=True,
            secure=True,
            # Not strict: the callback is a navigation from the provider's site.
            samesite="lax",
        )
        return response

    def finish(
        self, request: Request, *, to: str, refused: Callable[[Refusal], Response]
    ) -> Response:
        """Answer the provider's callback: a session and a redirect to `to`, or the page `refused`
        makes. Pass a fixed path as `to`, never one from the request."""
        try:
            session = self._session(request)
        except _Refused as exc:
            response = refused(exc.why)
        else:
            response = RedirectResponse(to, status.HTTP_303_SEE_OTHER)
            self._gate.set_session(response, session)
        response.delete_cookie(self._flow_cookie, httponly=True, secure=True, samesite="lax")
        return response

    def _session(self, request: Request) -> str:
        person = self._admitted(request)
        try:
            return self._gate.issue_for(person)
        except Exception as exc:
            raise self._failed(f"can't sign a session: {type(exc).__name__}") from None

    def _admitted(self, request: Request) -> str:
        query = request.query_params
        config = self._config()
        if config is None:
            raise _Refused(Refusal.FAILED)
        flow = request.cookies.get(self._flow_cookie, "")
        nonce, verifier = _open_flow(flow, query.get("state", ""), config)
        if error := query.get("error"):
            raise _Refused(Refusal.CANCELLED if error == "access_denied" else Refusal.FAILED)
        code = query.get("code")
        if not code:
            raise _Refused(Refusal.FAILED)

        # One flow cookie can be replayed with any number of made-up codes.
        if not self._exchanges.acquire(blocking=False):
            self._logger.warning("%s sign-in refused: too many at once", self._provider)
            raise _Refused(Refusal.FAILED)
        try:
            claims = self._exchange(config, code, verifier)
        finally:
            self._exchanges.release()
        self._check_meant_for_us(claims, config, nonce)
        person = self._person(claims)
        if person not in config.allowed:
            self._logger.warning("%s sign-in refused: %s", self._provider, self._unlisted)
            raise _Refused(Refusal.NOT_ALLOWED)
        return person

    def _exchange(self, config: Config, code: str, verifier: str) -> dict[str, Any]:
        """The ID token's claims, for the code the provider gave this browser."""
        try:
            proof = config.prove()
        except Exception as exc:
            raise self._failed(f"can't prove which app this is: {type(exc).__name__}") from None
        form = {
            "grant_type": "authorization_code",
            "code": code,
            "client_id": config.client_id,
            "redirect_uri": config.redirect_uri,
            "code_verifier": verifier,
            **proof,
        }
        try:
            post = Post(config.token_url, data=urlencode(form).encode("ascii"))  # noqa: S310 - a constant
            with self._open(post) as answer:
                token = json.load(answer)["id_token"]
            # Unsigned is fine: it came over TLS, not from the browser (OIDC Core 3.1.3.7).
            payload = token.split(".")[1]
            claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
            if not isinstance(claims, dict):
                raise TypeError("the claims are not an object")
            return claims
        except HTTPError as exc:
            exc.close()
            raise self._failed(f"the token endpoint answered {exc.code}") from None
        except (OSError, HTTPException, ValueError, LookupError, TypeError, AttributeError) as exc:
            raise self._failed(f"no usable answer: {type(exc).__name__}") from None

    def _check_meant_for_us(self, claims: dict[str, Any], config: Config, nonce: str) -> None:
        expires = claims.get("exp")
        checks = {name: claims.get(name) in values for name, values in config.expected.items()} | {
            "exp": isinstance(expires, int) and time.time() < expires + CLOCK_SKEW_SECONDS,
            "nonce": claims.get("nonce") == nonce,
        }
        if wrong := [name for name, passed in checks.items() if not passed]:
            raise self._failed(f"wrong {', '.join(wrong)} in the ID token")

    def _failed(self, why: str) -> _Refused:
        self._logger.warning("%s sign-in failed: %s", self._provider, why)
        return _Refused(Refusal.FAILED)

    def _people(self) -> People | None:
        config = self._config()
        return People(config.allowed, config.key) if config else None

    def _looked_up[T](self, what: str, read: Callable[[], T | None]) -> T | None:
        """What `read` returns, or None if it raised, now or in the last minute."""
        # A lookup can take a minute to fail, and anyone can cause one.
        if time.monotonic() < self._retry_at:
            return None
        if self._retry_at:
            # This request retries, and the rest don't wait for it.
            self._retry_at = time.monotonic() + RETRY_SECONDS
        try:
            found = read()
        except Exception as exc:
            self._retry_at = time.monotonic() + RETRY_SECONDS
            # The type alone: this can't tell what a lookup puts in its message.
            self._logger.warning("%s can't be read: %s", what, type(exc).__name__)
            return None
        self._retry_at = 0.0
        return found


def _sign_flow(flow: str, config: Config) -> str:
    # Not the gate's key: anyone can fetch this cookie, and guess offline at a key made
    # from a passcode.
    return hmac.new(config.flow_key, flow.encode(), hashlib.sha256).hexdigest()


def _open_flow(cookie: str, state: str, config: Config) -> tuple[str, str]:
    """The nonce and PKCE verifier this browser started with, if `state` is its own."""
    flow, _, signature = cookie.rpartition(".")
    if not flow or not _same(signature, _sign_flow(flow, config)):
        raise _Refused(Refusal.EXPIRED)
    issued, expected, nonce, verifier = flow.split(".")
    age = time.time() - int(issued)
    if not (_same(state, expected) and -CLOCK_SKEW_SECONDS <= age < FLOW_SECONDS):
        raise _Refused(Refusal.EXPIRED)
    return nonce, verifier


def _same(presented: str, expected: str) -> bool:
    return hmac.compare_digest(presented.encode("utf-8"), expected.encode("utf-8"))


def _base64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
