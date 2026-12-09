"""Secret resolution (secretmanager.py): the environment, then `.env`, then Secret Manager."""

from __future__ import annotations

from types import SimpleNamespace
from typing import ClassVar

import google.cloud.secretmanager
import pytest
from google.api_core.exceptions import NotFound, PermissionDenied, ServiceUnavailable
from google.auth.exceptions import DefaultCredentialsError

from appkit.secretmanager import resolve, resolve_optional

PROJECT = "health-dev"


class _FakeSecretManager:
    """The `SecretManagerServiceClient` surface used, plus a record of how it was built."""

    built: ClassVar[list[_FakeSecretManager]] = []
    secrets: ClassVar[dict[str, bytes]] = {}
    raises: ClassVar[Exception | None] = None

    def __init__(self, **kwargs: object) -> None:
        self.kwargs = kwargs
        self.requested: list[str] = []
        _FakeSecretManager.built.append(self)

    def access_secret_version(self, *, name: str) -> SimpleNamespace:
        self.requested.append(name)
        if self.raises is not None:
            raise self.raises
        if name not in self.secrets:
            raise NotFound(f"Secret [{name}] not found or has no versions.")
        return SimpleNamespace(payload=SimpleNamespace(data=self.secrets[name]))


def _version(name: str) -> str:
    return f"projects/{PROJECT}/secrets/{name}/versions/latest"


@pytest.fixture
def manager(monkeypatch):
    monkeypatch.delenv("APP_PASSCODE", raising=False)
    monkeypatch.setattr(
        google.cloud.secretmanager, "SecretManagerServiceClient", _FakeSecretManager
    )
    monkeypatch.setattr(_FakeSecretManager, "built", [])
    monkeypatch.setattr(
        _FakeSecretManager,
        "secrets",
        {_version("APP-PASSCODE"): b"from-secret-manager", _version("EMPTY"): b""},
    )
    monkeypatch.setattr(_FakeSecretManager, "raises", None)
    return _FakeSecretManager.built


def test_a_secret_comes_from_the_environment_first(manager, monkeypatch):
    monkeypatch.setenv("APP_PASSCODE", "from-env")
    assert resolve("APP-PASSCODE", project=PROJECT) == "from-env"
    assert manager == []


def test_an_optional_secret_comes_from_the_environment_first(manager, monkeypatch):
    monkeypatch.setenv("APP_PASSCODE", "from-env")
    assert resolve_optional("APP-PASSCODE", project=PROJECT) == "from-env"
    assert manager == []


def test_a_secret_comes_from_dotenv_when_the_environment_is_silent(manager, tmp_path):
    (tmp_path / ".env").write_text("APP_PASSCODE=from-dotenv\n", encoding="utf-8")
    assert resolve("APP-PASSCODE", project=PROJECT) == "from-dotenv"
    assert manager == []


def test_a_missing_secret_with_no_project_says_what_to_do(manager):
    with pytest.raises(RuntimeError, match=r"\$APP_PASSCODE.*gcloud secrets"):
        resolve("APP-PASSCODE", project="")
    assert manager == []


def test_an_optional_secret_is_allowed_to_be_absent_with_no_project(manager):
    assert resolve_optional("APP-PASSCODE", project="") is None
    assert manager == []


def test_a_secret_falls_through_to_the_latest_version_in_secret_manager(manager):
    assert resolve("APP-PASSCODE", project=PROJECT) == "from-secret-manager"
    assert manager[0].requested == [_version("APP-PASSCODE")]


def test_the_client_finds_its_own_credentials(manager):
    """No credentials passed, so the client uses `google.auth.default()`: the
    metadata server on Cloud Run, Application Default Credentials locally."""
    resolve("APP-PASSCODE", project=PROJECT)
    assert manager[0].kwargs == {}


def test_a_required_secret_held_empty_is_empty(manager):
    assert resolve("EMPTY", project=PROJECT) == ""


def test_a_required_secret_missing_from_secret_manager_raises(manager):
    with pytest.raises(NotFound):
        resolve("NOT-THERE", project=PROJECT)


def test_an_optional_secret_missing_from_secret_manager_is_none(manager):
    assert resolve_optional("NOT-THERE", project=PROJECT) is None
    assert resolve_optional("EMPTY", project=PROJECT) is None


def test_an_optional_secret_in_secret_manager_is_returned(manager):
    assert resolve_optional("APP-PASSCODE", project=PROJECT) == "from-secret-manager"


@pytest.mark.parametrize(
    "fault",
    [
        DefaultCredentialsError("no application default credentials"),
        PermissionDenied("the service account lacks secretAccessor"),
        ServiceUnavailable("secretmanager.googleapis.com unreachable"),
    ],
    ids=["no-credentials", "permission-denied", "unavailable"],
)
def test_an_auth_or_network_fault_is_not_reported_as_an_absent_secret(manager, monkeypatch, fault):
    """ "Not there" returns None; "cannot ask" is a fault and raises."""
    monkeypatch.setattr(_FakeSecretManager, "raises", fault)
    with pytest.raises(type(fault)):
        resolve_optional("APP-PASSCODE", project=PROJECT)
