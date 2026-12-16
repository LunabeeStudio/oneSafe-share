"""`test-unit` — crypto + engine unit tests (`node --test`) on the host, no stack needed."""

from __future__ import annotations

import shutil
import subprocess

import typer
from rich.console import Console

from oss.utils.repo import RepoLocator

COMMAND_NAME = "test-unit"
MENU_GROUP: str | None = "Dev"
MENU_LABEL = "Dev: Unit tests (crypto + engine)"
MENU_ORDER = 30

_console = Console()

# Quoted glob, expanded by node itself (Node ≥ 22): a directory argument fails, and the
# default pattern would also run web/test/gen-vectors.mjs.
_PATTERN = "web/test/**/*.test.mjs"


def run_tests() -> int:
    if shutil.which("node") is None:
        _console.print("[red]node not found on PATH (Node 22+ required)[/red]")
        return 127
    major = subprocess.run(
        ["node", "-p", "process.versions.node.split('.')[0]"], capture_output=True, text=True
    )
    if major.returncode == 0 and major.stdout.strip().isdigit() and int(major.stdout) < 22:
        _console.print(f"[red]Node {major.stdout.strip()} found, 22+ required (test globs)[/red]")
        return 1
    cmd = ["node", "--test", _PATTERN]
    _console.print(f'[dim]$ node --test "{_PATTERN}"[/dim]')
    return subprocess.call(cmd, cwd=RepoLocator.find())


def _impl() -> None:
    code = run_tests()
    if code:
        raise typer.Exit(code=code)


def register(app: typer.Typer) -> None:
    app.command(COMMAND_NAME, help="Run the crypto + P2P engine unit tests (node --test).")(_impl)


def run_from_menu() -> None:
    run_tests()
