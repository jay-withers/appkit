"""Fixtures shared by the suite."""

from __future__ import annotations

from collections.abc import Iterator

import pytest

from appkit import keyvault


@pytest.fixture(autouse=True)
def isolated(monkeypatch: pytest.MonkeyPatch, tmp_path) -> Iterator[None]:
    monkeypatch.chdir(tmp_path)
    for name in ("KEY_VAULT_URI", "AZURE_CLIENT_ID", "AZURE_KEYVAULT_TOKEN", "CSP_FORM_ACTION"):
        monkeypatch.delenv(name, raising=False)
    keyvault.dotenv.cache_clear()
    yield
    keyvault.dotenv.cache_clear()
