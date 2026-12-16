"""`setup` — create `.env` (fresh secrets) or backfill newer keys, then pull/build images."""

from __future__ import annotations

import typer
from rich.console import Console

from oss.actions.doctor import run_checks
from oss.utils import compose
from oss.utils.envfile import ensure_env, env_path

COMMAND_NAME = "setup"
MENU_GROUP: str | None = "Setup"
MENU_LABEL = "Setup: Setup"
MENU_ORDER = 10

_console = Console()


def _impl() -> None:
    if ensure_env():
        _console.print(f"[green]Created {env_path()} with fresh secrets[/green]")
    else:
        _console.print(f"[dim]{env_path()} already exists (kept, missing keys backfilled)[/dim]")
    if run_checks():
        compose.run(["build"])


def register(app: typer.Typer) -> None:
    app.command(COMMAND_NAME, help="Create or backfill .env, run doctor, build images.")(_impl)


def run_from_menu() -> None:
    _impl()
