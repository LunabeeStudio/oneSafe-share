"""Git facts about the checkout: build stamp (`GIT_SHA`) and dirty state."""

from __future__ import annotations

import subprocess

from oss.utils.repo import RepoLocator


def _git(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["git", *args], cwd=RepoLocator.find(), capture_output=True, text=True)


def dirty_paths() -> list[str]:
    """`git status --porcelain` lines, untracked files included (`oss deploy` ships them too).

    Limited to the service folder: other monorepo changes are neither shipped nor "dirty".
    """
    try:
        res = _git("status", "--porcelain", "--untracked-files=normal", "--", ".")
    except FileNotFoundError:
        return []
    return [line for line in res.stdout.splitlines() if line.strip()] if res.returncode == 0 else []


def sha() -> str:
    """12-hex HEAD, `-dirty` when the tree has local changes; `dev` outside git."""
    try:
        res = _git("rev-parse", "--short=12", "HEAD")
    except FileNotFoundError:
        return "dev"
    if res.returncode != 0 or not res.stdout.strip():
        return "dev"
    return res.stdout.strip() + ("-dirty" if dirty_paths() else "")
