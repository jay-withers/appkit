"""Turn age-encrypted backups downloaded from R2 into an app's local files.

For when the cloud is gone: it needs only the files and the owner's key. The key
is typed at a prompt, so it reaches no command line, file or log.
"""

from __future__ import annotations

import getpass
import json
import logging
import os
import pathlib
import secrets
import warnings
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from . import integrity

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class LocalFile:
    """One backed-up document, and the local file it becomes again."""

    name: str
    # What the messages call it: "a training log".
    what: str
    # A top-level JSON key it always has. Parsers forgive missing keys, so without
    # this the wrong file would restore as an empty one.
    key: str
    path: Callable[[], pathlib.Path]
    parse: Callable[[bytes], Any]
    # With `dump`, a restore warns of what `appkit.integrity.problems` finds.
    dump: Callable[[Any], str | bytes] | None = None
    check: Callable[[Any], list[str]] | None = None
    # Leaving out an optional file deletes the old local one, as it belonged with
    # the data being replaced.
    required: bool = True

    def __post_init__(self) -> None:
        if self.check and not self.dump:
            raise ValueError(f"{self.name}: `check` only runs with `dump`")


class Restore:
    """One app's restore: its local files, and whether it uses a remote store."""

    def __init__(self, files: Sequence[LocalFile], *, remote: Callable[[], str]) -> None:
        self.files = tuple(files)
        names = [file.name for file in self.files]
        if len(names) != len(set(names)):
            raise ValueError(f"file names must be unique, got {names}")
        # The variable naming the app's remote store when one is set, else "".
        self._remote = remote

    def run(self, backups: Mapping[str, str | None], *, force: bool = False) -> int:
        """Decrypt and check every backup (a path for each file's name), then write
        them all or none. 0 when restored, else 1."""
        unknown = set(backups) - {file.name for file in self.files}
        missing = [f.name for f in self.files if f.required and backups.get(f.name) is None]
        if unknown or missing:
            raise ValueError(f"unknown files {sorted(unknown)}, missing files {missing}")

        remote = self._remote()
        if remote:
            logger.error("refusing to restore: %s is set, and this only writes local files", remote)
            return 1

        if not force and self._refuse_existing(backups):
            return 1

        try:
            opened = self._open(backups)
        except ValueError as exc:
            logger.error("restore: %s", exc)
            return 1
        # Still restored: a flawed document beats none. "dropped" means the backup is
        # from a newer release, and the app's next save would lose that field.
        for file in self.files:
            for problem in _problems(file, opened.get(file.name)):
                logger.warning("restore: check %s: %s", file.name, problem)

        # One may have been made while the key prompt was open.
        if not force and self._refuse_existing(backups):
            return 1
        try:
            _write_all({file.path(): opened.get(file.name) for file in self.files})
        except OSError as exc:
            logger.error("restore: can't write the local files: %s", exc.strerror)
            return 1
        return 0

    def _refuse_existing(self, backups: Mapping[str, str | None]) -> bool:
        """Whether local files are in the way, logging what `--force` would do to each."""
        would = [
            f"replace {file.name}"
            if backups.get(file.name) is not None
            else f"delete {file.name} (no backup of it was given)"
            for file in self.files
            if file.path().exists()
        ]
        if would:
            logger.error(
                "refusing to restore over existing local files: --force would %s",
                " and ".join(would),
            )
        return bool(would)

    def _open(self, backups: Mapping[str, str | None]) -> dict[str, bytes]:
        """Each backup decrypted. Raises ValueError, without the key, if any is no good."""
        import pyrage
        from pyrage import x25519

        sealed = {
            file: (path, _read(path))
            for file in self.files
            if (path := backups.get(file.name)) is not None
        }
        try:
            with warnings.catch_warnings():
                # It warns, then reads the key with echo on.
                warnings.simplefilter("error", getpass.GetPassWarning)
                typed = getpass.getpass("age secret key (not shown): ")
            key = x25519.Identity.from_str(typed.strip())
        except getpass.GetPassWarning:
            raise ValueError("can't hide the key here: run this in a real terminal") from None
        except Exception:
            raise ValueError("that is not an age secret key (AGE-SECRET-KEY-1...)") from None

        opened = {}
        for file, (path, body) in sealed.items():
            try:
                raw = pyrage.decrypt(body, [key])
            except Exception:
                raise ValueError(f"this key doesn't open {path}, or the file is damaged") from None
            _expect(file, path, raw)
            opened[file.name] = raw
        return opened


def _read(path: str) -> bytes:
    try:
        # zsh leaves the ~ in `FILE=~/...` alone.
        return pathlib.Path(path).expanduser().read_bytes()
    except OSError as exc:
        raise ValueError(f"can't read {path}: {exc.strerror}") from None
    except RuntimeError:
        raise ValueError(f"can't read {path}: no such home directory") from None


def _expect(file: LocalFile, path: str, raw: bytes) -> None:
    """Raise ValueError, quoting none of `raw`, unless it is the kind `file` holds."""
    try:
        stored = json.loads(raw)
        found = isinstance(stored, dict) and file.key in stored
        if found:
            file.parse(raw)
    except Exception as exc:
        raise ValueError(f"{path} is not {file.what} ({type(exc).__name__})") from None
    if not found:
        raise ValueError(f"{path} is not {file.what}: it has no {file.key}")


def _problems(file: LocalFile, raw: bytes | None) -> list[str]:
    if raw is None or file.dump is None:
        return []
    try:
        return integrity.problems(raw, file.parse, file.dump, file.check)
    except Exception as exc:
        return [f"its check failed ({type(exc).__name__})"]


def _write_all(contents: Mapping[pathlib.Path, bytes | None]) -> None:
    """Give every path its bytes (None deletes it), or leave them all as they were."""
    olds: dict[pathlib.Path, pathlib.Path] = {}
    changing: list[pathlib.Path] = []
    try:
        for path, raw in contents.items():
            if raw is not None:
                _stage(_beside(path, ".tmp"), raw)
        for path in contents:
            if path.exists():
                olds[path] = _beside(path, f".{secrets.token_hex(8)}.old")
                _set_aside(path, olds[path])
        for path, raw in contents.items():
            # Before the change, so Ctrl-C straight after it is still undone.
            changing.append(path)
            if raw is None:
                path.unlink(missing_ok=True)
            else:
                _beside(path, ".tmp").replace(path)
    except BaseException:
        for path in list(changing):
            if _put_back(path, olds.get(path)):
                changing.remove(path)
        raise
    else:
        changing.clear()
    finally:
        for path in contents:
            _beside(path, ".tmp").unlink(missing_ok=True)
        for path, old in olds.items():
            if path in changing:
                continue  # not put back, so this is the only copy
            try:
                old.unlink(missing_ok=True)
            except OSError as exc:
                logger.warning("restore: can't delete %s: %s", old, exc.strerror)

    for path, raw in contents.items():
        if raw is not None:
            logger.info("restored %s", path)
        elif path in olds:
            logger.info("deleted %s: it belonged with the data this replaced", path)


def _set_aside(path: pathlib.Path, old: pathlib.Path) -> None:
    """Keep `path`'s contents at `old` too, leaving `path` in place."""
    try:
        os.link(path, old)
    except OSError:
        _stage(old, path.read_bytes())


def _put_back(path: pathlib.Path, old: pathlib.Path | None) -> bool:
    """Undo a change to `path`; whether that worked."""
    try:
        if old:
            old.replace(path)
        else:
            path.unlink(missing_ok=True)
    except OSError as exc:
        if old:
            logger.error("restore: can't put %s back: the old one is at %s", path, old)
        else:
            logger.error("restore: can't delete the new %s: %s", path, exc.strerror)
        return False
    return True


def _beside(path: pathlib.Path, suffix: str) -> pathlib.Path:
    return path.with_name(path.name + suffix)


def _stage(tmp: pathlib.Path, raw: bytes) -> None:
    """Write `raw` readable only by its owner: these are the real documents."""
    tmp.unlink(missing_ok=True)
    tmp.touch(mode=0o600)
    tmp.write_bytes(raw)
