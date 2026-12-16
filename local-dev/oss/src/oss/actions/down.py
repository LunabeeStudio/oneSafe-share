"""`down` — stop the stack (data volume kept)."""

from __future__ import annotations

import typer

from oss.utils import compose

COMMAND_NAME = "down"
MENU_GROUP: str | None = "Stack"
MENU_LABEL = "Stack: Down"
MENU_ORDER = 20


def _impl() -> None:
    compose.run(["down"])


def register(app: typer.Typer) -> None:
    app.command(COMMAND_NAME, help="Stop everything (keeps the database volume).")(_impl)


def run_from_menu() -> None:
    _impl()
