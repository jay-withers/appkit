"""The estate's shared AI: Gemini on Vertex AI, called in gcp-landingzone's ai project.

An app needs an `ai_callers` entry there, and no API key: it calls as itself.
"""

from __future__ import annotations

import json
import urllib.request
from collections.abc import Sequence
from itertools import dropwhile
from typing import Any

MODEL = "gemini-3.5-flash-lite"
TIMEOUT_SECONDS = 60

# The EU endpoint, so prompts are processed there; `global` would not promise that.
URL = (
    "https://aiplatform.eu.rep.googleapis.com/v1/projects/{project}/locations/eu"
    "/publishers/google/models/{model}:generateContent"
)


def complete(messages: Sequence[dict[str, str]], *, project: str) -> str:
    """Gemini's reply to `messages`, each a `role` (system, user or assistant) and `content`.

    Raises on a blocked, unfinished or empty reply. Errors never quote the prompt or the reply.
    An empty `project` raises before anything is sent, so a local run or a test calls nothing
    unless it is asked to.
    """
    if not project:
        raise RuntimeError("no AI project is configured, so the model was not called")

    system = "\n\n".join(m["content"] for m in messages if m["role"] == "system")
    turns = [m for m in messages if m["role"] != "system"]
    # Gemini wants the user to speak first; a trimmed chat can start mid-exchange.
    turns = list(dropwhile(lambda m: m["role"] == "assistant", turns))
    body: dict[str, Any] = {
        "contents": [
            {
                "role": "model" if m["role"] == "assistant" else "user",
                "parts": [{"text": m["content"]}],
            }
            for m in turns
        ],
        "generationConfig": {"thinkingConfig": {"thinkingLevel": "LOW"}},
    }
    if system:
        body["systemInstruction"] = {"parts": [{"text": system}]}

    # S310: always this https:// host; only the project varies, and the app's own settings give it.
    request = urllib.request.Request(  # noqa: S310
        URL.format(project=project, model=MODEL),
        data=json.dumps(body).encode("utf-8"),
        method="POST",
        headers={"Content-Type": "application/json", **auth_headers()},
    )
    with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:  # noqa: S310
        return _reply_text(json.loads(response.read().decode("utf-8")))


def auth_headers() -> dict[str, str]:
    """Request headers carrying a fresh token from Application Default Credentials."""
    import google.auth
    from google.auth.transport.requests import Request

    credentials, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
    credentials.refresh(Request())
    headers: dict[str, str] = {}
    # Also names the quota project, which Vertex AI requires of a person's credentials.
    credentials.apply(headers)
    return headers


def _reply_text(payload: dict[str, Any]) -> str:
    candidates = payload.get("candidates")
    if not candidates:
        reason = payload.get("promptFeedback", {}).get("blockReason", "no candidates")
        raise RuntimeError(f"Gemini gave no reply: {reason}")

    finish = candidates[0].get("finishReason", "no finish reason")
    if finish != "STOP":
        raise RuntimeError(f"Gemini did not finish its reply: {finish}")

    parts = candidates[0].get("content", {}).get("parts", [])
    text = "".join(p.get("text", "") for p in parts if not p.get("thought")).strip()
    if not text:
        raise RuntimeError("Gemini's reply was empty")
    return text
