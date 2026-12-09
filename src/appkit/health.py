"""Liveness and readiness: `/healthz` and `/readyz`."""

from __future__ import annotations

import logging
import os
from collections.abc import Callable
from typing import Any

from fastapi import FastAPI, Response, status

logger = logging.getLogger(__name__)


def install(app: FastAPI, *, environment: str, ready: Callable[[], object]) -> None:
    """Add `/healthz` and `/readyz` to `app`, both outside any session gate."""

    @app.get("/healthz", include_in_schema=False)
    def healthz() -> dict[str, str]:
        return {
            "status": "ok",
            "environment": environment,
            "version": os.environ.get("IMAGE_TAG", "unknown"),
        }

    @app.get("/readyz", include_in_schema=False)
    def readyz(response: Response) -> dict[str, Any]:
        try:
            ready()
        except Exception as exc:
            logger.warning("readiness check failed: %s", exc)
            response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
            return {"status": "unavailable", "storage": False}
        return {"status": "ok", "storage": True}
