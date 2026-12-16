"""`test-browser` — Playwright browser tests (`e2e-browser/`) against the running stack.

Runs on the host against http://localhost:<WEB_PORT>; the tests restart the backend
container themselves (fresh rate-limit store).
"""

from __future__ import annotations

import shutil
import subprocess
import urllib.request

import typer
from rich.console import Console

from oss.utils.envfile import port
from oss.utils.repo import RepoLocator

COMMAND_NAME = "test-browser"
MENU_GROUP: str | None = "Dev"
MENU_LABEL = "Dev: Browser tests (Playwright)"
MENU_ORDER = 40

_console = Console()
_PROJECTS = ("chromium", "firefox")


def _run(cmd: list[str], cwd) -> int:
    _console.print(f"[dim]$ {' '.join(cmd)}[/dim]")
    return subprocess.call(cmd, cwd=cwd)


def _stack_up() -> bool:
    url = f"http://localhost:{port('WEB_PORT', 8600)}/api/health"
    try:
        with urllib.request.urlopen(url, timeout=3) as r:
            return r.status == 200
    except Exception:  # noqa: BLE001
        return False


def run_tests(project: str = "", grep: str = "", install: bool = False) -> int:
    root = RepoLocator.find() / "e2e-browser"
    if not (root / "package.json").is_file():
        _console.print("[red]e2e-browser/package.json not found[/red]")
        return 1
    if shutil.which("npx") is None:
        _console.print("[red]npx not found on PATH (Node 22+ required)[/red]")
        return 127
    if project and project not in _PROJECTS:
        raise typer.BadParameter(f"unknown project {project!r} (expected {', '.join(_PROJECTS)})")
    if install or not (root / "node_modules").is_dir():
        code = _run(["npm", "ci", "--no-audit", "--no-fund"], root)
        if code:
            return code
    if install:
        code = _run(["npx", "playwright", "install", *_PROJECTS], root)
        if code:
            return code
    if not _stack_up():
        _console.print(
            "[yellow]The stack does not answer /api/health: run `oss up` first.[/yellow]"
        )
    cmd = ["npx", "playwright", "test"]
    if project:
        cmd += ["--project", project]
    if grep:
        cmd += ["--grep", grep]
    return _run(cmd, root)


def _impl(
    project: str = typer.Option("", "--project", "-p", help="chromium | firefox (default: both)."),
    grep: str = typer.Option("", "--grep", "-g", help="Tag filter, e.g. @pr or @nightly."),
    install: bool = typer.Option(
        False, "--install", help="npm ci + download the Playwright browsers first."
    ),
) -> None:
    code = run_tests(project, grep, install)
    if code:
        raise typer.Exit(code=code)


def register(app: typer.Typer) -> None:
    app.command(COMMAND_NAME, help="Run the Playwright browser tests (stack must be up).")(_impl)


def run_from_menu() -> None:
    run_tests(grep="@pr")
