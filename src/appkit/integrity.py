"""Is a stored document still consistent, and will this code write all of it back?"""

from __future__ import annotations

import json
import math
import re
from collections.abc import Callable
from typing import Any

__all__ = ["IntegrityError", "problems", "require", "roundtrip"]

# The full list is on `.problems`.
SHOWN = 5

# Not False or 0: those read back as a default are exactly the loss to catch.
_EMPTY: tuple[Any, ...] = (None, "", [], {})

_FIELD = re.compile(r"[a-z_][a-z0-9_]{0,63}")


class IntegrityError(ValueError):
    """The document would lose data on rewrite, or breaks one of its own rules."""

    def __init__(self, problems: list[str]) -> None:
        self.problems = problems
        shown = "; ".join(problems[:SHOWN])
        more = f"; and {len(problems) - SHOWN} more" if len(problems) > SHOWN else ""
        super().__init__(f"{len(problems)} problem(s): {shown}{more}")


def roundtrip(
    raw: bytes, parse: Callable[[bytes], Any], dump: Callable[[Any], str | bytes]
) -> list[str]:
    """Every stored value that `dump(parse(raw))` would drop or change."""
    return _examine(raw, parse, dump, None)


def problems(
    raw: bytes,
    parse: Callable[[bytes], Any],
    dump: Callable[[Any], str | bytes],
    check: Callable[[Any], list[str]] | None = None,
) -> list[str]:
    """`roundtrip`'s problems, then the app's own `check` of the same parsed
    document. `check` returns one line per problem, naming no values."""
    return _examine(raw, parse, dump, check)


def require(
    raw: bytes,
    parse: Callable[[bytes], Any],
    dump: Callable[[Any], str | bytes],
    check: Callable[[Any], list[str]] | None = None,
) -> None:
    """`problems`, raising `IntegrityError` if there are any."""
    found = problems(raw, parse, dump, check)
    if found:
        raise IntegrityError(found)


def _examine(
    raw: bytes,
    parse: Callable[[bytes], Any],
    dump: Callable[[Any], str | bytes],
    check: Callable[[Any], list[str]] | None,
) -> list[str]:
    """Parse once, compare the rewrite, then run `check` on that one document."""
    try:
        stored = json.loads(raw)
        document = parse(raw)
    except Exception as exc:
        return [f"$: the stored document does not parse ({type(exc).__name__})"]
    try:
        rewritten = json.loads(dump(document))
    except Exception as exc:
        return [f"$: the document does not serialise ({type(exc).__name__})"]

    found: list[str] = []
    _compare(stored, rewritten, "$", found)
    if check is not None:
        found += check(document)
    return found


def _compare(stored: Any, rewritten: Any, path: str, found: list[str]) -> None:
    if _is_empty(stored) and _is_empty(rewritten):
        return

    if isinstance(stored, dict):
        if not isinstance(rewritten, dict):
            found.append(f"{path}: changed from an object to {_kind(rewritten)}")
            return
        for position, (key, value) in enumerate(stored.items()):
            child = f"{path}.{key}" if _FIELD.fullmatch(key) else f"{path}.{{key {position}}}"
            if key not in rewritten:
                if not _is_empty(value):
                    found.append(f"{child}: dropped")
                continue
            _compare(value, rewritten[key], child, found)
        return

    if isinstance(stored, list):
        if not isinstance(rewritten, list):
            found.append(f"{path}: changed from a list to {_kind(rewritten)}")
            return
        if len(stored) != len(rewritten):
            found.append(f"{path}: length changed from {len(stored)} to {len(rewritten)}")
            return
        for index, (old, new) in enumerate(zip(stored, rewritten, strict=True)):
            _compare(old, new, f"{path}[{index}]", found)
        return

    # bool apart from int, since True == 1; and NaN never equals itself.
    if _both_nan(stored, rewritten):
        return
    if isinstance(stored, bool) != isinstance(rewritten, bool) or stored != rewritten:
        found.append(f"{path}: changed")


def _both_nan(a: Any, b: Any) -> bool:
    return isinstance(a, float) and isinstance(b, float) and math.isnan(a) and math.isnan(b)


def _is_empty(value: Any) -> bool:
    return any(type(value) is type(empty) and value == empty for empty in _EMPTY)


def _kind(value: Any) -> str:
    if isinstance(value, dict):
        return "an object"
    if isinstance(value, list):
        return "a list"
    return "a scalar"
