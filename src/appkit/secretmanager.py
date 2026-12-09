"""Secret resolution: the environment, then `.env`, then Google Secret Manager."""

from __future__ import annotations

from appkit.keyvault import from_environment


def _access(name: str, project: str) -> str:
    from google.cloud import secretmanager

    # No credentials passed: the client calls `google.auth.default()` itself.
    client = secretmanager.SecretManagerServiceClient()
    version = f"projects/{project}/secrets/{name}/versions/latest"
    return client.access_secret_version(name=version).payload.data.decode("utf-8")


def resolve(name: str, *, project: str) -> str:
    """Resolve a required secret by its hyphenated Secret Manager name."""
    from_env = from_environment(name)
    if from_env:
        return from_env

    if not project:
        raise RuntimeError(
            f"{name} is not set and no Google Cloud project is configured. "
            f"Set ${name.replace('-', '_').upper()} locally, or "
            f"`gcloud secrets versions add {name}` for a deployed environment."
        )

    return _access(name, project)


def resolve_optional(name: str, *, project: str) -> str | None:
    """Resolve a secret that is allowed not to exist, returning None if it does not."""
    from_env = from_environment(name)
    if from_env:
        return from_env

    if not project:
        return None

    from google.api_core.exceptions import NotFound

    try:
        return _access(name, project) or None
    except NotFound:
        return None
