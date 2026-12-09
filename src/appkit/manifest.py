"""The web app manifest that lets a phone install an app to its home screen."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

PNG_ICONS = (
    ("icon-192.png", "192x192", "any"),
    ("icon-512.png", "512x512", "any"),
    ("icon-maskable-512.png", "512x512", "maskable"),
)
"""(filename, sizes, purpose) for each PNG icon, for an app's icon route too."""


def _require_local_path(what: str, value: str) -> None:
    """Refuse anything a browser would resolve off this app's origin or
    relative to the manifest's own URL: an absolute URL, `//host` and
    `/\\host` (which browsers read as `//host`), or a bare relative path."""
    if not value.startswith("/") or value[1:2] in ("/", "\\"):
        raise ValueError(f"{what} must be a path inside the app, not {value!r}")


def png_icons(prefix: str) -> list[dict[str, str]]:
    """The manifest entries for `PNG_ICONS` served under `prefix`, such as
    `/icons` or `/static/icons`."""
    _require_local_path("prefix", prefix)
    base = prefix.rstrip("/")
    return [
        {"src": f"{base}/{name}", "type": "image/png", "sizes": sizes, "purpose": purpose}
        for name, sizes, purpose in PNG_ICONS
    ]


def build(
    *,
    name: str,
    short_name: str,
    colour: str,
    icons: Iterable[dict[str, str]],
    start_url: str = "/",
) -> dict[str, Any]:
    """The manifest as a dict, ready to return from a FastAPI route."""
    _require_local_path("start_url", start_url)
    return {
        "id": "/",
        "name": name,
        "short_name": short_name,
        "start_url": start_url,
        "scope": "/",
        "display": "standalone",
        "background_color": colour,
        "theme_color": colour,
        "icons": [dict(icon) for icon in icons],
    }
