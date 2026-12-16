"""Thin wrappers around `docker compose`, always run from the repo root."""

from __future__ import annotations

import json
import os
import subprocess
from collections.abc import Sequence

from rich.console import Console

from oss.utils import git
from oss.utils.repo import RepoLocator

_console = Console()

# Service name → human label. Order = display order.
SERVICES = {
    "web": "Webapp (nginx)",
    "backend": "Backend (Fastify)",
    "db": "Postgres",
    "mail": "Mailpit",
    "turn": "TURN/STUN (coturn)",
}


def _base() -> list[str]:
    return ["docker", "compose"]


def _env() -> dict[str, str]:
    """Process env + `GIT_SHA` (image label, /api/health) unless the caller already set it."""
    env = dict(os.environ)
    if not env.get("GIT_SHA"):
        env["GIT_SHA"] = git.sha()
    return env


def run(args: Sequence[str], *, check: bool = False) -> int:
    """Run `docker compose <args>` with live TTY pass-through. Returns the exit code."""
    root = RepoLocator.find()
    cmd = [*_base(), *args]
    _console.print(f"[dim]$ {' '.join(cmd)}[/dim]")
    try:
        code = subprocess.call(cmd, cwd=root, env=_env())
    except FileNotFoundError:
        _console.print("[red]docker not found on PATH[/red]")
        return 127
    if code != 0:
        _console.print(f"[red]docker compose exited with {code}[/red]")
        if check:
            raise SystemExit(code)
    return code


def capture(args: Sequence[str]) -> subprocess.CompletedProcess[str]:
    """Run `docker compose <args>` and capture output (no TTY)."""
    root = RepoLocator.find()
    return subprocess.run([*_base(), *args], cwd=root, capture_output=True, text=True)


def capture_stdin(args: Sequence[str], data: bytes) -> subprocess.CompletedProcess[bytes]:
    """Run `docker compose <args>` feeding `data` on stdin, capturing raw output."""
    root = RepoLocator.find()
    return subprocess.run([*_base(), *args], cwd=root, input=data, capture_output=True)


def ps() -> dict[str, dict]:
    """Return `{service: {State, Health, Publishers…}}` for running containers."""
    res = capture(["ps", "--all", "--format", "json"])
    if res.returncode != 0:
        return {}
    out: dict[str, dict] = {}
    text = res.stdout.strip()
    if not text:
        return out
    # Compose v2 prints either a JSON array or one JSON object per line.
    items = json.loads(text) if text.startswith("[") else [json.loads(x) for x in text.splitlines()]
    for item in items:
        out[item.get("Service", "?")] = item
    return out


def psql(sql: str) -> subprocess.CompletedProcess[str]:
    """Run a SQL statement in the db container, tab-separated output, no headers."""
    return capture(
        ["exec", "-T", "db", "psql", "-U", "onesafe", "-d", "onesafe", "-At", "-F", "\t", "-c", sql]
    )
