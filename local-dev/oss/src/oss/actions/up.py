"""`up` — build and start the full stack (db + mail + backend + turn + web)."""

from __future__ import annotations

import typer
from rich.console import Console

from oss.utils import compose
from oss.utils.envfile import ensure_env, port, read_env

COMMAND_NAME = "up"
MENU_GROUP: str | None = "Stack"
MENU_LABEL = "Stack: Up"
MENU_ORDER = 10

_console = Console()


def print_urls() -> None:
    _console.print()
    _console.print(f"  Webapp      [cyan]http://localhost:{port('WEB_PORT', 8600)}[/cyan]")
    _console.print(f"  Mailpit     [cyan]http://localhost:{port('MAIL_UI_PORT', 8625)}[/cyan]")
    _console.print(
        f"  API         [cyan]http://localhost:{port('API_PORT', 8601)}/api/health[/cyan]"
    )
    _console.print(f"  Inbound MX  [cyan]smtp://localhost:{port('INBOUND_SMTP_PORT', 2525)}[/cyan]")
    _console.print(
        f"  Postgres    [cyan]localhost:{port('DB_PORT', 5442)}[/cyan] (db/user: onesafe)"
    )
    turn = read_env().get("TURN_URLS", "").split(",")[0] or "TURN_URLS empty: STUN only"
    _console.print(f"  TURN/STUN   [cyan]{turn}[/cyan] (udp+tcp :{port('TURN_PORT', 3478)})")


def _impl(
    build: bool = typer.Option(True, "--build/--no-build", help="Rebuild images before starting."),
) -> None:
    if ensure_env():
        _console.print("[green]Created .env with fresh secrets[/green]")
    args = ["up", "-d", "--wait"]
    if build:
        args.append("--build")
    if compose.run(args) == 0:
        _console.print("[green]Stack is up.[/green]")
        print_urls()


def register(app: typer.Typer) -> None:
    app.command(COMMAND_NAME, help="Build and start db + mail + backend + turn + web.")(_impl)


def run_from_menu() -> None:
    _impl(build=True)
