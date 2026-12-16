"""`psql` — interactive psql shell in the db container."""

from __future__ import annotations

import typer

from oss.utils import compose

COMMAND_NAME = "psql"
MENU_GROUP: str | None = "Data"
MENU_LABEL = "Data: psql shell"
MENU_ORDER = 30


def _impl() -> None:
    compose.run(["exec", "db", "psql", "-U", "onesafe", "-d", "onesafe"])


def register(app: typer.Typer) -> None:
    app.command(COMMAND_NAME, help="Open psql on the local database.")(_impl)


def run_from_menu() -> None:
    _impl()
