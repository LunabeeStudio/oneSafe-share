"""Resolve the onesafe-share repo root.

Walks up from this file, then from the cwd, looking for the marker
`local-dev/oss-bin` (the canonical "this is the onesafe-share repo" signal).
"""

from __future__ import annotations

from pathlib import Path

_MARKER = Path("local-dev") / "oss-bin"


class RepoNotFoundError(Exception):
    """Raised when `oss` cannot locate the onesafe-share repo root."""


class RepoLocator:
    """Locates the onesafe-share repo root."""

    @staticmethod
    def find() -> Path:
        for start in (Path(__file__).resolve().parent, Path.cwd().resolve()):
            current = start if start.is_dir() else start.parent
            for candidate in (current, *current.parents):
                if (candidate / _MARKER).is_file():
                    return candidate
        raise RepoNotFoundError(
            "oss must be run from inside the onesafe-share repo (no local-dev/oss-bin found)"
        )
