"""`ping` — smoke check: prints the resolved repo root."""

from __future__ import annotations

import typer
from rich.console import Console

from oss.utils.repo import RepoLocator

COMMAND_NAME = "ping"
MENU_GROUP: str | None = "Setup"
MENU_LABEL = "Setup: Ping"
MENU_ORDER = 90


def _impl() -> None:
    Console().print(f"oss alive at [cyan]{RepoLocator.find()}[/cyan]")


def register(app: typer.Typer) -> None:
    app.command(COMMAND_NAME, help="Smoke check (prints resolved repo root).")(_impl)


def run_from_menu() -> None:
    _impl()
