"""Secret resolution: the environment, then `.env`, then Key Vault."""

from __future__ import annotations

import os
import time
from collections.abc import Callable
from functools import lru_cache
from typing import Any

KEY_VAULT_SCOPE = "https://vault.azure.net/.default"


@lru_cache(maxsize=1)
def dotenv() -> dict[str, str]:
    """`.env` as a plain dict, or empty when there is no such file."""
    from dotenv import dotenv_values

    return {key: value for key, value in dotenv_values(".env").items() if value is not None}


def from_environment(name: str) -> str | None:
    """A secret from the process environment, then `.env`."""
    variable = name.replace("-", "_").upper()
    return os.environ.get(variable) or dotenv().get(variable)


def resolve(name: str, *, key_vault_uri: str, credential: Callable[[], Any]) -> str:
    """Resolve a required secret by its hyphenated Key Vault name."""
    from_env = from_environment(name)
    if from_env:
        return from_env

    if not key_vault_uri:
        raise RuntimeError(
            f"{name} is not set and no KEY_VAULT_URI is configured. "
            f"Set ${name.replace('-', '_').upper()} locally, or "
            f"`az keyvault secret set --name {name}` for a deployed environment."
        )

    from azure.keyvault.secrets import SecretClient

    client = SecretClient(vault_url=key_vault_uri, credential=credential())
    return client.get_secret(name).value or ""


def resolve_optional(name: str, *, key_vault_uri: str, credential: Callable[[], Any]) -> str | None:
    """Resolve a secret that is allowed not to exist, returning None if it does not."""
    from_env = from_environment(name)
    if from_env:
        return from_env

    if not key_vault_uri:
        return None

    from azure.core.exceptions import ResourceNotFoundError
    from azure.keyvault.secrets import SecretClient

    client = SecretClient(vault_url=key_vault_uri, credential=credential())
    try:
        return client.get_secret(name).value or None
    except ResourceNotFoundError:
        return None


class StaticTokenCredential:
    """A credential wrapping one pre-fetched access token."""

    def __init__(self, token: str, scope: str = KEY_VAULT_SCOPE) -> None:
        self._token = token
        self._scope = scope
        # An hour matches the real lifetime; an expired token fails as a 401.
        self._expires_on = int(time.time()) + 3600

    def _check(self, scopes: tuple[str, ...]) -> None:
        """Refuse a scope this token was not issued for."""
        if scopes and self._scope not in scopes:
            raise ValueError(f"this token is scoped to {self._scope}, not {', '.join(scopes)}")

    def get_token(self, *scopes: str, **_kwargs: Any) -> Any:
        from azure.core.credentials import AccessToken

        self._check(scopes)
        return AccessToken(self._token, self._expires_on)

    def get_token_info(self, *scopes: str, **_kwargs: Any) -> Any:
        """The newer protocol; some SDK versions call this instead."""
        from azure.core.credentials import AccessTokenInfo

        self._check(scopes)
        return AccessTokenInfo(self._token, self._expires_on)


def make_credential(*, keyvault_token: str, client_id: str) -> Any:
    """The credential for Key Vault and Blob Storage."""
    if keyvault_token:
        return StaticTokenCredential(keyvault_token)

    if client_id:
        from azure.identity import ManagedIdentityCredential

        return ManagedIdentityCredential(client_id=client_id)

    from azure.identity import DefaultAzureCredential

    return DefaultAzureCredential()
