"""`test` — run the acceptance tests against the running stack (dev DNS zone)."""

from __future__ import annotations

import typer

from oss.utils import compose

COMMAND_NAME = "test"
MENU_GROUP: str | None = "Dev"
MENU_LABEL = "Dev: Acceptance tests"
MENU_ORDER = 20


def _impl() -> None:
    code = compose.run(["exec", "-T", "backend", "node", "dist/dev/e2e.js"])
    if code:
        raise typer.Exit(code=code)


def register(app: typer.Typer) -> None:
    app.command(COMMAND_NAME, help="Run acceptance tests (DKIM rules, purge, replay…).")(_impl)


def run_from_menu() -> None:
    compose.run(["exec", "-T", "backend", "node", "dist/dev/e2e.js"])
