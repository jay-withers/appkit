"""The shared AI client (ai.py). `urlopen` and the credentials are always replaced."""

from __future__ import annotations

import json
from typing import Any

import google.auth
import google.auth.transport.requests
import google.oauth2.credentials
import pytest

from appkit import ai


def _reply(*parts: dict[str, object], finish: str = "STOP") -> dict[str, object]:
    return {"candidates": [{"content": {"role": "model", "parts": parts}, "finishReason": finish}]}


def _user(text: str) -> list[dict[str, str]]:
    return [{"role": "user", "content": text}]


class _Gemini:
    def __init__(self) -> None:
        self.reply = _reply({"text": "Solid week."})
        self.requests: list[Any] = []
        self.timeouts: list[float] = []

    def __enter__(self) -> _Gemini:
        return self

    def __exit__(self, *_exc: object) -> None:
        return None

    def read(self) -> bytes:
        return json.dumps(self.reply).encode()

    def urlopen(self, request: Any, timeout: float) -> _Gemini:
        self.requests.append(request)
        self.timeouts.append(timeout)
        return self

    def body(self) -> Any:
        return json.loads(self.requests[-1].data)


@pytest.fixture
def gemini(monkeypatch: pytest.MonkeyPatch) -> _Gemini:
    fake = _Gemini()
    monkeypatch.setattr("urllib.request.urlopen", fake.urlopen)
    monkeypatch.setattr(ai, "auth_headers", lambda: {"authorization": "Bearer tok"})
    return fake


def test_the_model_is_called_in_the_eu_in_the_ai_project(gemini: _Gemini) -> None:
    assert ai.complete(_user("hi"), project="ai-test") == "Solid week."

    (request,) = gemini.requests
    assert request.get_method() == "POST"
    assert request.full_url == (
        "https://aiplatform.eu.rep.googleapis.com/v1/projects/ai-test/locations/eu"
        "/publishers/google/models/gemini-3.5-flash-lite:generateContent"
    )
    assert request.get_header("Authorization") == "Bearer tok"
    assert request.get_header("Content-type") == "application/json"
    assert gemini.timeouts == [60]


def test_no_project_is_refused_before_any_credential_or_network_call(
    gemini: _Gemini, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ai, "auth_headers", lambda: pytest.fail("asked for a token"))

    with pytest.raises(RuntimeError, match="no AI project"):
        ai.complete(_user("hi"), project="")
    assert gemini.requests == []


def test_messages_are_sent_in_geminis_shape(gemini: _Gemini) -> None:
    ai.complete(
        [
            {"role": "system", "content": "Be kind."},
            {"role": "system", "content": "The log."},
            {"role": "user", "content": "How am I doing?"},
            {"role": "assistant", "content": "Well."},
            {"role": "user", "content": "Really?"},
        ],
        project="ai-test",
    )

    assert gemini.body() == {
        "systemInstruction": {"parts": [{"text": "Be kind.\n\nThe log."}]},
        "contents": [
            {"role": "user", "parts": [{"text": "How am I doing?"}]},
            {"role": "model", "parts": [{"text": "Well."}]},
            {"role": "user", "parts": [{"text": "Really?"}]},
        ],
        "generationConfig": {"thinkingConfig": {"thinkingLevel": "LOW"}},
    }


def test_no_system_message_sends_no_system_instruction(gemini: _Gemini) -> None:
    ai.complete(_user("hi"), project="ai-test")
    assert "systemInstruction" not in gemini.body()


def test_leading_assistant_turns_are_dropped(gemini: _Gemini) -> None:
    assistant = {"role": "assistant", "content": "Earlier reply."}

    ai.complete([assistant, assistant, *_user("And now?")], project="ai-test")

    assert gemini.body()["contents"] == [{"role": "user", "parts": [{"text": "And now?"}]}]


def test_the_reply_is_every_text_part_without_the_thinking(gemini: _Gemini) -> None:
    gemini.reply = _reply(
        {"text": "Let me think.", "thought": True},
        {"text": " Solid "},
        {"text": "week.\n", "thoughtSignature": "c2ln"},
    )
    assert ai.complete(_user("hi"), project="ai-test") == "Solid week."


@pytest.mark.parametrize(
    ("reply", "reason"),
    [
        ({"promptFeedback": {"blockReason": "PROHIBITED_CONTENT"}}, "PROHIBITED_CONTENT"),
        ({}, "no candidates"),
        (_reply({"text": "private reply"}, finish="MAX_TOKENS"), "MAX_TOKENS"),
        ({"candidates": [{"finishReason": "SAFETY"}]}, "SAFETY"),
        ({"candidates": [{"content": {"parts": [{"text": "private reply"}]}}]}, "no finish reason"),
        (_reply({"text": " \n"}), "empty"),
        (_reply({"text": "private reply", "thought": True}), "empty"),
        ({"candidates": [{"finishReason": "STOP"}]}, "empty"),
    ],
)
def test_an_unusable_reply_raises_without_quoting_it_or_the_prompt(
    gemini: _Gemini, reply: dict[str, object], reason: str
) -> None:
    gemini.reply = reply

    with pytest.raises(RuntimeError, match=reason) as raised:
        ai.complete(_user("private prompt"), project="ai-test")
    assert "private" not in str(raised.value)


@pytest.mark.parametrize(
    ("quota_project", "extra"), [(None, {}), ("mine", {"x-goog-user-project": "mine"})]
)
def test_the_token_is_fresh_and_names_a_persons_quota_project(
    monkeypatch: pytest.MonkeyPatch, quota_project: str | None, extra: dict[str, str]
) -> None:
    class _Credentials(google.oauth2.credentials.Credentials):
        def refresh(self, request: object) -> None:
            assert isinstance(request, google.auth.transport.requests.Request)
            self.token = "fresh"

    asked: list[list[str]] = []

    def _default(scopes: list[str]) -> tuple[_Credentials, str]:
        asked.append(scopes)
        return _Credentials(token=None, quota_project_id=quota_project), "some-project"

    monkeypatch.setattr(google.auth, "default", _default)

    assert ai.auth_headers() == {"authorization": "Bearer fresh", **extra}
    assert asked == [["https://www.googleapis.com/auth/cloud-platform"]]
