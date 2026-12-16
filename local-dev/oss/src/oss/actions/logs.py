"""`logs` — tail service logs (default: backend)."""

from __future__ import annotations

import typer

from oss.actions._common import ask_target, services_for
from oss.utils import compose

COMMAND_NAME = "logs"
MENU_GROUP: str | None = "Stack"
MENU_LABEL = "Stack: Logs"
MENU_ORDER = 50


def _impl(
    target: str = typer.Option("backend", "--target", "-t", help="all|web|backend|db|mail."),
    follow: bool = typer.Option(True, "--follow/--no-follow", "-f", help="Follow output."),
    tail: int = typer.Option(200, "--tail", "-n", help="Lines of history."),
) -> None:
    args = ["logs", f"--tail={tail}"]
    if follow:
        args.append("-f")
    compose.run([*args, *services_for(target)])


def register(app: typer.Typer) -> None:
    app.command(COMMAND_NAME, help="Tail logs (Ctrl-C to stop).")(_impl)


def run_from_menu() -> None:
    target = ask_target("Logs of which service?")
    if target is not None:
        _impl(target=target, follow=True, tail=200)
