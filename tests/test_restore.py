"""Downloaded backups become the local files again (restore.py), with real age keys."""

from __future__ import annotations

import fnmatch
import getpass
import io
import json
import logging
import os
import pathlib
import stat
import sys
from collections.abc import Callable
from typing import Any

import pyrage
import pytest
from pyrage import x25519

from appkit.restore import LocalFile, Restore

OWNER = x25519.Identity.generate()
DRILL = x25519.Identity.generate()
LOG = b'{"sessions": [1, 2],  "note": "kept as it was"}'
CHAT = b'{"messages": ["hi"]}'
OLD = b"mine"


def _parse_log(raw: bytes) -> dict[str, Any]:
    """Forgives a missing key and drops an unknown one, as the apps' parsers do."""
    stored = json.loads(raw)
    return {"sessions": list(stored.get("sessions", [])), "note": stored.get("note", "")}


def _check_log(log: dict[str, Any]) -> list[str]:
    return ["sessions: 1 is used twice"] if log["sessions"].count(1) > 1 else []


class World:
    """The app around a Restore: a required log, an optional chat, and the downloads."""

    def __init__(self, folder: pathlib.Path) -> None:
        self.folder = folder
        self.log = folder / ".log.json"
        self.chat = folder / ".log.chat.json"
        self.remote = ""
        self.check: Callable[[dict[str, Any]], list[str]] = _check_log

    def restore(self) -> Restore:
        return Restore(
            [
                LocalFile(
                    "log.json",
                    "a training log",
                    "sessions",
                    lambda: self.log,
                    _parse_log,
                    dump=json.dumps,
                    check=self.check,
                ),
                LocalFile(
                    "chat.json",
                    "a chat",
                    "messages",
                    lambda: self.chat,
                    json.loads,
                    required=False,
                ),
            ],
            remote=lambda: self.remote,
        )

    def sealed(self, name: str, raw: bytes) -> str:
        path = self.folder / f"{name}.age"
        path.write_bytes(pyrage.encrypt(raw, [OWNER.to_public(), DRILL.to_public()]))
        return str(path)

    def run(self, log: str, chat: str | None = None, *, force: bool = False) -> int:
        return self.restore().run({"log.json": log, "chat.json": chat}, force=force)

    def local(self) -> dict[str, bytes]:
        """Everything on disk but the downloads, so a stray temporary file shows too."""
        return {p.name: p.read_bytes() for p in self.folder.iterdir() if p.suffix != ".age"}


@pytest.fixture
def world(tmp_path: pathlib.Path) -> World:
    return World(tmp_path)


def _type(monkeypatch: pytest.MonkeyPatch, key: str) -> None:
    monkeypatch.setattr(getpass, "getpass", lambda *_a, **_k: key)


@pytest.fixture(autouse=True)
def typed_key(monkeypatch: pytest.MonkeyPatch) -> None:
    _type(monkeypatch, f"  {OWNER}\n")


def test_the_local_files_are_byte_for_byte_the_backup(world: World) -> None:
    assert world.run(world.sealed("log", LOG), world.sealed("chat", CHAT)) == 0
    assert world.local() == {".log.json": LOG, ".log.chat.json": CHAT}


def test_only_the_owner_can_read_the_restored_files(world: World) -> None:
    world.run(world.sealed("log", LOG), world.sealed("chat", CHAT))
    for path in (world.log, world.chat):
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_a_wrong_key_changes_nothing(
    world: World, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    stranger = str(x25519.Identity.generate())
    _type(monkeypatch, stranger)
    log = world.sealed("log", LOG)
    assert world.run(log) == 1
    assert world.local() == {}
    assert f"this key doesn't open {log}" in caplog.text
    assert stranger not in caplog.text


def test_a_damaged_file_changes_nothing(world: World, caplog: pytest.LogCaptureFixture) -> None:
    log = pathlib.Path(world.sealed("log", LOG))
    log.write_bytes(log.read_bytes()[:-1])
    assert world.run(str(log)) == 1
    assert world.local() == {}
    assert "or the file is damaged" in caplog.text


def test_an_invalid_key_is_refused_and_never_logged(
    world: World, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    _type(monkeypatch, "AGE-SECRET-KEY-1NOPE")
    assert world.run(world.sealed("log", LOG)) == 1
    assert "not an age secret key" in caplog.text
    assert "NOPE" not in caplog.text


def test_an_unreadable_path_is_named_before_the_key_is_asked_for(
    world: World, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(getpass, "getpass", lambda *_a, **_k: pytest.fail("asked for the key"))
    missing = str(world.folder / "nope.age")
    assert world.run(missing) == 1
    assert f"can't read {missing}: No such file" in caplog.text


@pytest.mark.parametrize(
    ("raw", "problem"),
    [
        (CHAT, "is not a training log: it has no sessions"),
        (b'["sessions"]', "is not a training log: it has no sessions"),
        (b"not json", "is not a training log (JSONDecodeError)"),
        (b'{"sessions": 5}', "is not a training log (TypeError)"),
    ],
)
def test_a_file_of_the_wrong_kind_changes_nothing(
    world: World, caplog: pytest.LogCaptureFixture, raw: bytes, problem: str
) -> None:
    assert world.run(world.sealed("log", raw)) == 1
    assert world.local() == {}
    assert problem in caplog.text


def test_a_bad_optional_file_leaves_the_required_one_unwritten(world: World) -> None:
    assert world.run(world.sealed("log", LOG), world.sealed("chat", LOG)) == 1
    assert world.local() == {}


def test_a_tilde_the_shell_left_alone_is_expanded(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """zsh doesn't expand the one in `FILE=~/Downloads/...`."""
    world.sealed("log", LOG)
    monkeypatch.setenv("HOME", str(world.folder))
    assert world.run("~/log.age") == 0
    assert world.log.read_bytes() == LOG


def test_an_unknown_home_is_an_error_not_a_traceback(
    world: World, caplog: pytest.LogCaptureFixture
) -> None:
    assert world.run("~nobody-here/log.age") == 1
    assert "can't read ~nobody-here/log.age" in caplog.text


def test_refuses_when_a_remote_store_is_configured(
    world: World, caplog: pytest.LogCaptureFixture
) -> None:
    world.remote = "STATE_BUCKET"
    assert world.run(world.sealed("log", LOG), force=True) == 1
    assert world.local() == {}
    assert "STATE_BUCKET is set" in caplog.text


def test_an_existing_local_file_needs_force(world: World, caplog: pytest.LogCaptureFixture) -> None:
    world.log.write_bytes(OLD)
    log = world.sealed("log", LOG)
    assert world.run(log) == 1
    assert world.local() == {".log.json": OLD}
    assert "--force would replace log.json" in caplog.text
    assert world.run(log, force=True) == 0
    assert world.local() == {".log.json": LOG}


def test_leaving_out_an_optional_file_deletes_the_old_local_one(
    world: World, caplog: pytest.LogCaptureFixture
) -> None:
    """An old chat would sit beside a log it isn't about."""
    world.chat.write_bytes(OLD)
    log = world.sealed("log", LOG)
    assert world.run(log) == 1
    assert world.local() == {".log.chat.json": OLD}
    assert "--force would delete chat.json (no backup of it was given)" in caplog.text
    assert world.run(log, force=True) == 0
    assert world.local() == {".log.json": LOG}


def _fail_on(monkeypatch: pytest.MonkeyPatch, method: str, name: str) -> None:
    """Make one `pathlib.Path` method fail for the files matching `name`."""
    real = getattr(pathlib.Path, method)

    def full(path: pathlib.Path, *args: Any, **kwargs: Any) -> Any:
        if fnmatch.fnmatch(path.name, name):
            raise OSError(28, "No space left on device")
        return real(path, *args, **kwargs)

    monkeypatch.setattr(pathlib.Path, method, full)


@pytest.mark.parametrize(
    ("method", "name"), [("write_bytes", ".log.chat.json.tmp"), ("replace", ".log.chat.json.tmp")]
)
@pytest.mark.parametrize("before", [{}, {".log.json": OLD, ".log.chat.json": OLD}])
def test_a_failed_write_changes_nothing(
    world: World,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    method: str,
    name: str,
    before: dict[str, bytes],
) -> None:
    log, chat = world.sealed("log", LOG), world.sealed("chat", CHAT)
    for old, raw in before.items():
        (world.folder / old).write_bytes(raw)
    _fail_on(monkeypatch, method, name)
    assert world.run(log, chat, force=True) == 1
    assert world.local() == before
    assert "can't write the local files: No space left on device" in caplog.text


def test_an_old_file_that_cannot_be_deleted_is_named(
    world: World, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    world.log.write_bytes(OLD)
    _fail_on(monkeypatch, "unlink", ".log.json.*.old")
    assert world.run(world.sealed("log", LOG), force=True) == 0
    assert world.log.read_bytes() == LOG
    [kept] = world.folder.glob("*.old")
    assert f"can't delete {kept}" in caplog.text


def test_a_broken_rule_or_an_unknown_field_warns_and_still_restores(
    world: World, caplog: pytest.LogCaptureFixture
) -> None:
    flawed = b'{"sessions": [1, 1], "from_a_newer_release": 1}'
    assert world.run(world.sealed("log", flawed)) == 0
    assert world.log.read_bytes() == flawed
    assert "check log.json: sessions: 1 is used twice" in caplog.text
    assert "log.json: $.from_a_newer_release: dropped" in caplog.text


def test_a_check_that_crashes_does_not_stop_the_restore(
    world: World, caplog: pytest.LogCaptureFixture
) -> None:
    def crash(_log: dict[str, Any]) -> list[str]:
        raise TypeError("sessions[0] is private")

    world.check = crash
    assert world.run(world.sealed("log", LOG)) == 0
    assert "log.json: its check failed (TypeError)" in caplog.text
    assert "private" not in caplog.text


def test_each_restored_file_is_reported(world: World, caplog: pytest.LogCaptureFixture) -> None:
    world.chat.write_bytes(OLD)
    with caplog.at_level(logging.INFO):
        world.run(world.sealed("log", LOG), force=True)
    assert f"restored {world.log}" in caplog.text
    assert f"deleted {world.chat}" in caplog.text


@pytest.mark.parametrize(
    "backups", [{}, {"log.json": None}, {"log.json": "x.age", "typo.json": "y.age"}]
)
def test_a_missing_or_unknown_name_is_the_callers_mistake(
    world: World, backups: dict[str, str | None]
) -> None:
    with pytest.raises(ValueError, match=r"log\.json|typo\.json"):
        world.restore().run(backups)


def test_file_names_must_be_unique() -> None:
    twin = LocalFile("a.json", "a thing", "k", pathlib.Path, json.loads)
    with pytest.raises(ValueError, match="unique"):
        Restore([twin, twin], remote=str)


def test_a_check_needs_a_dump() -> None:
    with pytest.raises(ValueError, match=r"a\.json"):
        LocalFile("a.json", "a thing", "k", pathlib.Path, json.loads, check=lambda _: [])


def test_a_file_the_owner_called_old_is_never_touched(world: World) -> None:
    world.log.write_bytes(OLD)
    (world.folder / ".log.json.old").write_bytes(b"keep")
    assert world.run(world.sealed("log", LOG), force=True) == 0
    assert world.local() == {".log.json": LOG, ".log.json.old": b"keep"}


@pytest.mark.parametrize("call", [1, 2])
def test_ctrl_c_during_the_swap_leaves_the_old_files(
    world: World, monkeypatch: pytest.MonkeyPatch, call: int
) -> None:
    before = {".log.json": OLD, ".log.chat.json": OLD}
    for name, raw in before.items():
        (world.folder / name).write_bytes(raw)
    log, chat = world.sealed("log", LOG), world.sealed("chat", CHAT)
    real, calls = pathlib.Path.replace, 0

    def interrupted(path: pathlib.Path, target: pathlib.Path) -> pathlib.Path:
        nonlocal calls
        calls += 1
        moved = real(path, target)
        assert world.log.exists(), "the local file went missing"
        if calls == call:
            raise KeyboardInterrupt
        return moved

    monkeypatch.setattr(pathlib.Path, "replace", interrupted)
    with pytest.raises(KeyboardInterrupt):
        world.run(log, chat, force=True)
    assert world.local() == before


def test_a_second_ctrl_c_keeps_the_only_copy_of_the_old_file(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    world.log.write_bytes(OLD)
    world.chat.write_bytes(OLD)
    log, chat = world.sealed("log", LOG), world.sealed("chat", CHAT)
    real, calls = pathlib.Path.replace, 0

    def interrupted(path: pathlib.Path, target: pathlib.Path) -> pathlib.Path:
        nonlocal calls
        calls += 1
        if calls == 3:  # the first step of putting things back
            raise KeyboardInterrupt
        moved = real(path, target)
        if calls == 2:
            raise KeyboardInterrupt
        return moved

    monkeypatch.setattr(pathlib.Path, "replace", interrupted)
    with pytest.raises(KeyboardInterrupt):
        world.run(log, chat, force=True)
    kept = sorted(raw for name, raw in world.local().items() if name.endswith(".old"))
    assert kept == [OLD, OLD]


def test_a_file_that_cannot_be_put_back_does_not_stop_the_others(
    world: World, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    world.log.write_bytes(OLD)
    world.chat.write_bytes(OLD)
    log, chat = world.sealed("log", LOG), world.sealed("chat", CHAT)
    real = pathlib.Path.replace

    def failing(path: pathlib.Path, target: pathlib.Path) -> pathlib.Path:
        if fnmatch.fnmatch(path.name, ".log.json.*old"):
            raise OSError(5, "Input/output error")
        moved = real(path, target)
        if path.name == ".log.chat.json.tmp":
            raise OSError(5, "Input/output error")
        return moved

    monkeypatch.setattr(pathlib.Path, "replace", failing)
    assert world.run(log, chat, force=True) == 1
    assert world.chat.read_bytes() == OLD
    [kept] = world.folder.glob("*.old")
    assert kept.read_bytes() == OLD
    assert f"can't put {world.log} back: the old one is at {kept}" in caplog.text


def test_a_local_file_made_while_the_key_was_typed_needs_force(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    def slow(*_args: object) -> str:
        world.log.write_bytes(OLD)
        return str(OWNER)

    monkeypatch.setattr(getpass, "getpass", slow)
    assert world.run(world.sealed("log", LOG)) == 1
    assert world.local() == {".log.json": OLD}


@pytest.mark.filterwarnings("ignore::getpass.GetPassWarning")
def test_a_key_that_would_show_is_never_read(
    world: World, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    typed = io.StringIO(f"{OWNER}\n")
    monkeypatch.setattr(sys, "stdin", typed)
    monkeypatch.setattr(getpass, "getpass", getpass.fallback_getpass)  # type: ignore[attr-defined]
    assert world.run(world.sealed("log", LOG)) == 1
    assert typed.tell() == 0
    assert world.local() == {}
    assert "run this in a real terminal" in caplog.text


@pytest.mark.parametrize("fails", [False, True])
def test_a_disk_without_hard_links_still_restores_or_rolls_back(
    world: World, monkeypatch: pytest.MonkeyPatch, fails: bool
) -> None:
    def unsupported(*_args: object) -> None:
        raise OSError(1, "Operation not permitted")

    monkeypatch.setattr(os, "link", unsupported)
    before = {".log.json": OLD, ".log.chat.json": OLD}
    for name, raw in before.items():
        (world.folder / name).write_bytes(raw)
    log, chat = world.sealed("log", LOG), world.sealed("chat", CHAT)
    if fails:
        _fail_on(monkeypatch, "replace", ".log.chat.json.tmp")
    assert world.run(log, chat, force=True) == int(fails)
    assert world.local() == (before if fails else {".log.json": LOG, ".log.chat.json": CHAT})
