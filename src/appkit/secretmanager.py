"""Secret resolution: the environment, then `.env`, then Google Secret Manager.

With secretAccessor granted per secret, Secret Manager answers PermissionDenied,
not NotFound, for a secret that doesn't exist, and that always raises. So every
optional secret's container must exist (the app's Terraform creates them all);
one with no version yet is NotFound, which `resolve_optional` returns as None.
"""

from __future__ import annotations

from appkit.keyvault import from_environment


def _access(name: str, project: str) -> str:
    from google.cloud import secretmanager

    # No credentials passed: the client calls `google.auth.default()` itself.
    version = f"projects/{project}/secrets/{name}/versions/latest"
    with secretmanager.SecretManagerServiceClient() as client:
        payload = client.access_secret_version(name=version).payload.data
    try:
        return payload.decode("utf-8")
    except UnicodeDecodeError:
        raise RuntimeError(f"secret {name} is not UTF-8") from None


def resolve(name: str, *, project: str) -> str:
    """Resolve a required secret by its hyphenated Secret Manager name."""
    from_env = from_environment(name)
    if from_env:
        return from_env

    if not project:
        raise RuntimeError(
            f"{name} is not set and no Google Cloud project is configured. "
            f"Set ${name.replace('-', '_').upper()} locally, or "
            f"`gcloud secrets create {name} --data-file=-` (or `gcloud secrets versions add "
            f"{name} --data-file=-` if it exists) for a deployed environment."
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
