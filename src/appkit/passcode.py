"""The shared-passcode gate in front of every app's pages."""

from __future__ import annotations

import hashlib
import hmac
import inspect
import time
from collections.abc import Callable
from typing import Annotated, Protocol

from fastapi import Cookie, HTTPException, status

PASSCODE_SECRET = "APP-PASSCODE"  # noqa: S105 - a name, not a value

CLOCK_SKEW_SECONDS = 300


class PasscodeSettings(Protocol):
    """The fields of an app's `Settings` the gate reads."""

    @property
    def require_passcode(self) -> bool: ...

    @property
    def cookie_secret(self) -> str: ...

    @property
    def cookie_max_age_seconds(self) -> int: ...


class PasscodeGate:
    """Issue and check session cookies, and gate pages behind them."""

    def __init__(
        self,
        cookie_name: str,
        *,
        settings: Callable[[], PasscodeSettings],
        secret: Callable[[str], str],
        login_path: str = "/login",
    ) -> None:
        self.cookie_name = cookie_name
        self.login_path = login_path
        self._settings = settings
        self._secret = secret
        self.require_session = self._dependency()

    def signing_key(self) -> bytes:
        """The key the session cookie is signed with."""
        configured = self._settings().cookie_secret
        if configured:
            return configured.encode("utf-8")
        passcode = self._secret(PASSCODE_SECRET)
        if not passcode:
            # sha256 of nothing is a key anyone can compute. Fail closed.
            raise ValueError(f"{PASSCODE_SECRET} is empty and no cookie secret is set")
        return hashlib.sha256(passcode.encode("utf-8")).digest()

    def issue(self) -> str:
        """A signed session token for a browser that has presented the passcode."""
        issued = str(int(time.time()))
        signature = hmac.new(self.signing_key(), issued.encode("ascii"), hashlib.sha256)
        return f"{issued}.{signature.hexdigest()}"

    def valid(self, token: str | None) -> bool:
        """Whether `token` is one this gate issued and has not expired."""
        if not token or "." not in token:
            return False
        issued, _, signature = token.partition(".")
        # str.isdigit accepts non-ASCII digits, which .encode("ascii") would raise on.
        if not (issued.isascii() and issued.isdigit()):
            return False

        try:
            key = self.signing_key()
        except ValueError:
            return False
        expected = hmac.new(key, issued.encode("ascii"), hashlib.sha256).hexdigest()
        # Constant-time, and as bytes: compare_digest raises on non-ASCII str.
        if not hmac.compare_digest(signature.encode("utf-8"), expected.encode("ascii")):
            return False

        # A token stamped by a fast clock would otherwise outlive its lifetime.
        age = time.time() - int(issued)
        return -CLOCK_SKEW_SECONDS <= age < self._settings().cookie_max_age_seconds

    def check_passcode(self, presented: str) -> bool:
        """Whether `presented` is the configured passcode."""
        expected = self._secret(PASSCODE_SECRET)
        return bool(expected) and hmac.compare_digest(
            presented.encode("utf-8"), expected.encode("utf-8")
        )

    def _dependency(self) -> Callable[..., None]:
        gate = self

        def require_session(session: str | None = None) -> None:
            """Gate a page behind the passcode, redirecting to the login form if not met."""
            if not gate._settings().require_passcode:
                return
            if gate.valid(session):
                return
            raise HTTPException(
                status_code=status.HTTP_303_SEE_OTHER,
                detail="passcode required",
                headers={"Location": gate.login_path},
            )

        # Declared as an object, not an annotation: with postponed annotations
        # FastAPI would read `session` as a query parameter.
        require_session.__signature__ = inspect.Signature(  # type: ignore[attr-defined]
            [
                inspect.Parameter(
                    "session",
                    inspect.Parameter.POSITIONAL_OR_KEYWORD,
                    default=None,
                    annotation=Annotated[str | None, Cookie(alias=gate.cookie_name)],
                )
            ],
            return_annotation=None,
        )
        return require_session
