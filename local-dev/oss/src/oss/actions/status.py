"""`status` — Rich table of the stack state."""

from __future__ import annotations

import typer
from rich.console import Console
from rich.table import Table

from oss.utils import compose

COMMAND_NAME = "status"
MENU_GROUP: str | None = "Stack"
MENU_LABEL = "Stack: Status"
MENU_ORDER = 40


def _ports(item: dict) -> str:
    pubs = item.get("Publishers") or []
    seen = sorted(
        {f"{p['PublishedPort']}→{p['TargetPort']}" for p in pubs if p.get("PublishedPort")}
    )
    return ", ".join(seen) or "—"


def build_table() -> Table:
    state = compose.ps()
    table = Table(show_header=True, header_style="bold", box=None, pad_edge=False)
    table.add_column("Service")
    table.add_column("State")
    table.add_column("Health")
    table.add_column("Ports", style="dim")
    for name, label in compose.SERVICES.items():
        item = state.get(name)
        if not item:
            table.add_row(label, "[dim]stopped[/dim]", "—", "—")
            continue
        st = item.get("State", "?")
        health = item.get("Health") or "—"
        st_fmt = f"[green]{st}[/green]" if st == "running" else f"[yellow]{st}[/yellow]"
        h_fmt = {"healthy": "[green]healthy[/green]", "unhealthy": "[red]unhealthy[/red]"}.get(
            health, health
        )
        table.add_row(label, st_fmt, h_fmt, _ports(item))
    return table


def _impl() -> None:
    Console().print(build_table())


def register(app: typer.Typer) -> None:
    app.command(COMMAND_NAME, help="Show the state of every service.")(_impl)


def run_from_menu() -> None:
    _impl()
