"""Sign in with Microsoft, for the people on an app's list, beside the passcode gate."""

from __future__ import annotations

import hashlib
import hmac
import logging
import re
from collections.abc import Callable
from typing import Any, Protocol
from urllib.request import Request as Post
from urllib.request import urlopen

from appkit._signin import TIMEOUT_SECONDS as TIMEOUT_SECONDS
from appkit._signin import Config, SignIn
from appkit._signin import Refusal as Refusal
from appkit.passcode import PasscodeGate

logger = logging.getLogger(__name__)

# Registered with Microsoft as part of the redirect URI, so the same in every app.
CALLBACK_PATH = "/login/microsoft/callback"
FLOW_COOKIE = "__Host-microsoft-flow"
# What the managed identity's token must be for.
ASSERTION_SCOPE = "api://AzureADTokenExchange/.default"
MIN_KEY_LENGTH = 32

AUTHORIZE_URL = "https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/authorize"
TOKEN_URL = "https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token"  # noqa: S105 - an address
ISSUER = "https://login.microsoftonline.com/{tenant_id}/v2.0"
ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

_GUID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.ASCII | re.IGNORECASE)


class MicrosoftSettings(Protocol):
    """The fields of an app's `Settings` this reads. None is a secret."""

    @property
    def microsoft_tenant_id(self) -> str: ...

    @property
    def microsoft_client_id(self) -> str: ...

    @property
    def microsoft_allowed_object_ids(self) -> str:
        """Separated by commas or spaces."""


class MicrosoftSignIn(SignIn):
    """The start and callback of Microsoft's sign-in, giving out `gate`'s sessions.

    `signing_key` returns a random secret of at least 32 characters, or None while there is
    none. `assertion` returns the managed identity's token for `ASSERTION_SCOPE`, and is called
    only to finish a sign-in; the rest, `base_url` (the app's public address) included, on every
    use. `start`, `finish` and `available` can block, so call them from `def` routes, not
    `async def` ones.
    """

    _provider = "microsoft"
    _scope = "openid profile"  # Without profile there is no oid.
    _flow_cookie = FLOW_COOKIE
    _logger = logger

    def __init__(
        self,
        gate: PasscodeGate,
        *,
        settings: Callable[[], MicrosoftSettings],
        signing_key: Callable[[], str | None],
        base_url: Callable[[], str],
        assertion: Callable[[], str],
    ) -> None:
        self._settings = settings
        self._signing_key = signing_key
        self._base_url = base_url
        self._assertion = assertion
        super().__init__(gate)

    def _config(self) -> Config | None:
        found = self._looked_up("microsoft sign-in's configuration", self._settings_and_key)
        if found is None:
            return None
        tenant, client, people, key, base_url = found
        tenant_id, client_id = _guid(tenant), _guid(client)
        allowed = frozenset(_guid(each) for each in re.split(r"[\s,]+", people) if each)
        checks = {
            "microsoft_tenant_id": tenant_id,
            "microsoft_client_id": client_id,
            "microsoft_allowed_object_ids": allowed and "" not in allowed,
            f"signing key (at least {MIN_KEY_LENGTH} characters)": len(key) >= MIN_KEY_LENGTH,
            "base URL": base_url.startswith(("https://", "http://")),
        }
        if wrong := [name for name, passed in checks.items() if not passed]:
            logger.warning("microsoft sign-in is off: missing or malformed %s", ", ".join(wrong))
            return None
        key_bytes = key.encode("utf-8", "surrogatepass")
        return Config(
            client_id=client_id,
            allowed=allowed,
            redirect_uri=f"{base_url}{CALLBACK_PATH}",
            authorize_url=AUTHORIZE_URL.format(tenant_id=tenant_id),
            token_url=TOKEN_URL.format(tenant_id=tenant_id),
            expected={
                "iss": (ISSUER.format(tenant_id=tenant_id),),
                "tid": (tenant_id,),
                "aud": (client_id,),
            },
            key=key_bytes,
            flow_key=hmac.new(key_bytes, b"microsoft-flow", hashlib.sha256).digest(),
            prove=self._prove,
        )

    def _settings_and_key(self) -> tuple[str, str, str, str, str] | None:
        cfg = self._settings()
        ids = (
            cfg.microsoft_tenant_id.strip(),
            cfg.microsoft_client_id.strip(),
            cfg.microsoft_allowed_object_ids.strip(),
        )
        if not any(ids):
            return None
        return *ids, (self._signing_key() or "").strip(), self._base_url().rstrip("/")

    def _prove(self) -> dict[str, str]:
        assertion = self._assertion()
        if not assertion:
            raise ValueError("the managed identity gave no token")
        return {"client_assertion_type": ASSERTION_TYPE, "client_assertion": assertion}

    def _person(self, claims: dict[str, Any]) -> str:
        # Never the email, preferred_username or upn: those can change, and be reused.
        return _guid(claims.get("oid"))

    def _open(self, post: Post) -> Any:
        return urlopen(post, timeout=TIMEOUT_SECONDS)  # noqa: S310 - a constant


def _guid(value: object) -> str:
    """`value` in lower case, or "" if it isn't a GUID."""
    return value.lower() if isinstance(value, str) and _GUID.fullmatch(value) else ""
