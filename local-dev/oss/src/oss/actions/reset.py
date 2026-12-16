"""`reset` — wipe the database volume (down -v), then optionally restart."""

from __future__ import annotations

import typer
from rich.console import Console

from oss.utils import compose

COMMAND_NAME = "reset"
MENU_GROUP: str | None = "Data"
MENU_LABEL = "Data: Reset database"
MENU_ORDER = 40

_console = Console()


def _impl(
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation."),
    up: bool = typer.Option(True, "--up/--no-up", help="Start the stack again afterwards."),
) -> None:
    if not yes:
        import questionary

        if not questionary.confirm(
            "Delete ALL local shares, verifications and logs?", default=False
        ).unsafe_ask():
            _console.print("[dim]cancelled[/dim]")
            return
    compose.run(["down", "-v"])
    if up:
        compose.run(["up", "-d", "--wait"])


def register(app: typer.Typer) -> None:
    app.command(COMMAND_NAME, help="Wipe the local database (docker volume).")(_impl)


def run_from_menu() -> None:
    _impl(yes=False, up=True)
