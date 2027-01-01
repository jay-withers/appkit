"""What the modules that take log lines share."""

from __future__ import annotations

import logging


def reaches(child: logging.Logger, names: set[str]) -> bool:
    """Whether `child`'s lines already go up to one of the named loggers."""
    while child.propagate and child.parent:
        child = child.parent
        if child.name in names:
            return True
    return False
