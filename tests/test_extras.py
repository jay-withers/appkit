"""The core and the non-web extras must import without FastAPI or the MCP SDK installed."""

import subprocess
import sys

# A None entry in sys.modules makes `import fastapi` raise ImportError.
PROBE = """
import sys
sys.modules["fastapi"] = None
sys.modules["starlette"] = None
sys.modules["mcp"] = None
import appkit, appkit.keyvault, appkit.secretmanager
import appkit.backup, appkit.selfcheck, appkit.testing
"""


def run(probe: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True)  # noqa: S603


def test_non_web_modules_import_without_fastapi_or_the_mcp_sdk() -> None:
    result = run(PROBE)
    assert result.returncode == 0, result.stderr


def test_restore_loads_pyrage_only_when_it_runs() -> None:
    result = run('import sys\nsys.modules["pyrage"] = None\nimport appkit.restore\n')
    assert result.returncode == 0, result.stderr


def test_web_modules_do_need_fastapi() -> None:
    """The probe is real: it does break the modules that import FastAPI."""
    result = run(PROBE.replace("appkit.selfcheck", "appkit.selfcheck, appkit.headers"))
    assert result.returncode != 0
    assert "fastapi" in result.stderr


def test_the_mcp_module_does_need_the_mcp_extra() -> None:
    result = run('import sys\nsys.modules["mcp"] = None\nimport appkit.mcp\n')
    assert result.returncode != 0
    assert "No module named 'mcp" in result.stderr


def test_google_sign_in_needs_only_the_web_extra() -> None:
    """career runs on Azure, without Google's SDK."""
    probe = 'import sys\nsys.modules["google"] = None\nsys.modules["mcp"] = None\n'
    result = run(probe + "import appkit.googlesignin\n")
    assert result.returncode == 0, result.stderr


def test_microsoft_sign_in_needs_only_the_web_extra() -> None:
    """The app supplies the managed identity's token, so appkit needs no Azure SDK."""
    probe = 'import sys\nsys.modules["azure"] = None\nsys.modules["mcp"] = None\n'
    result = run(probe + "import appkit.microsoftsignin\n")
    assert result.returncode == 0, result.stderr


def test_telemetry_without_a_key_needs_no_opentelemetry() -> None:
    probe = """
import sys
sys.modules["opentelemetry"] = sys.modules["fastapi"] = None
from appkit import telemetry
on = telemetry.configure(
    service="s", version="v", cloud="gcp", endpoint="https://x", headers={}, loggers=["s"]
)
assert not on
telemetry.instrument(None)
telemetry.flush()
"""
    result = run(probe)
    assert result.returncode == 0, result.stderr


def test_sentry_without_a_dsn_needs_no_sdk() -> None:
    probe = """
import sys
sys.modules["sentry_sdk"] = sys.modules["fastapi"] = None
from appkit import sentry
on = sentry.configure(
    service="s", version="v", cloud="gcp", environment="e", dsn="", loggers=["s"]
)
assert not on
sentry.flush()
"""
    result = run(probe)
    assert result.returncode == 0, result.stderr
