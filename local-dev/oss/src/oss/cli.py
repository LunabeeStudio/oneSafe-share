"""Typer entry point for `oss`.

* `oss` (no sub-command) → interactive menu.
* `oss <sub>` → direct sub-command, registered by the action plugin.
"""

from __future__ import annotations

import sys

import typer
from rich.console import Console

from oss import menu
from oss.actions import discover
from oss.utils.envfile import backfill_env
from oss.utils.repo import RepoLocator, RepoNotFoundError

_err_console = Console(stderr=True)

app = typer.Typer(
    name="oss",
    help="OneSafe Share local-dev CLI.",
    no_args_is_help=False,
    add_completion=False,
)


@app.callback(invoke_without_command=True)
def _root(ctx: typer.Context) -> None:
    """Resolve the repo root, then either open the menu or fall through."""
    try:
        root = RepoLocator.find()
    except RepoNotFoundError as exc:
        _err_console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1) from exc

    # An existing .env missing newer keys (TURN_SECRET…) makes every `docker compose`
    # call fail, even `down`: backfill it before any action (stderr keeps stdout clean).
    if (root / ".env").is_file():
        try:
            for change in backfill_env():
                _err_console.print(f"[green].env: {change}[/green]")
        except OSError as exc:
            _err_console.print(f"[yellow].env backfill skipped: {exc}[/yellow]")

    if ctx.invoked_subcommand is None:
        try:
            menu.run()
        except KeyboardInterrupt:
            sys.exit(0)


for _action in discover():
    _action.register(app)
