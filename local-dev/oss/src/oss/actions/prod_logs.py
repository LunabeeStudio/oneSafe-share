"""`prod-logs` — tail production logs over ssh (default: backend)."""

from __future__ import annotations

import typer

from oss.actions.deploy import COMPOSE, DIR, ssh

COMMAND_NAME = "prod-logs"
MENU_GROUP: str | None = "Prod"
MENU_LABEL = "Prod: Logs"
MENU_ORDER = 20


def _impl(
    target: str = typer.Option("backend", "--target", "-t", help="backend|web|db|turn ('' = all)."),
    follow: bool = typer.Option(True, "--follow/--no-follow", "-f"),
    tail: int = typer.Option(200, "--tail", "-n"),
) -> None:
    ssh(f"cd {DIR} && {COMPOSE} logs --tail={tail} {'-f' if follow else ''} {target}", check=False)


def register(app: typer.Typer) -> None:
    app.command(COMMAND_NAME, help="Tail production logs (Ctrl-C to stop).")(_impl)


def run_from_menu() -> None:
    _impl(target="backend", follow=True, tail=200)
