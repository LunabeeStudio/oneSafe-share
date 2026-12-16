"""`stats` — transfers of both modes, now and past (counts and sizes), local or `--prod`.

Runs `node dist/p2p/admin.js totals --days N` in the backend container and renders its JSON:
open and in-flight shares (live), and the daily counters of `share_stats_daily` (kept forever,
no IP, e-mail, file name or share id). Direct-mode outcomes: `oss p2p-stats`.
"""

from __future__ import annotations

import json
import shlex
from typing import Any

import typer
from rich.console import Console
from rich.table import Table

from oss.actions.deploy import COMPOSE, DIR, ssh_capture
from oss.actions.p2p_stats import _bytes, _num
from oss.utils import compose

COMMAND_NAME = "stats"
MENU_GROUP: str | None = "Data"
MENU_LABEL = "Data: Transfer stats"
MENU_ORDER = 25

_console = Console()
_MODES = {"server": "Server", "p2p": "Direct"}


def _fetch(days: int, prod: bool) -> dict[str, Any] | None:
    args = ["node", "dist/p2p/admin.js", "totals", "--days", str(days)]
    if prod:
        res = ssh_capture(f"cd {DIR} && {COMPOSE} exec -T backend {shlex.join(args)}")
        out, err = res.stdout, ""
    else:
        res = compose.capture(["exec", "-T", "backend", *args])
        out, err = res.stdout, res.stderr
    if res.returncode != 0:
        _console.print(f"[red]{err.strip() or 'admin.js totals failed (is the stack up?)'}[/red]")
        return None
    try:
        return json.loads(out)
    except ValueError:
        _console.print(f"[red]unexpected output:[/red] {out[:500]}")
        return None


def _int(v: Any) -> str:
    return _num(int(v)) if isinstance(v, (int, float)) else _num(v)


def _current(title: str, rows: list[dict[str, Any]]) -> None:
    by_mode = {r["mode"]: r for r in rows}
    parts = [
        f"{label} [cyan]{_int(by_mode.get(mode, {}).get('n', 0))}[/cyan] "
        f"({_bytes(by_mode.get(mode, {}).get('bytes', 0))})"
        for mode, label in _MODES.items()
    ]
    _console.print(f"  {title:<13}" + " · ".join(parts))


def _totals_table(title: str, key: str, rows: list[dict[str, Any]]) -> None:
    if not rows:
        _console.print(f"[dim]{title}: none[/dim]")
        return
    table = Table(title=title, title_justify="left", box=None)
    for col in (key, "created", "size", "delivered", "size"):
        table.add_column(col, justify="left" if col == key else "right")
    for r in rows:
        label = _MODES.get(r[key], r[key]) if key == "mode" else r[key]
        table.add_row(
            label,
            _int(r.get("created")),
            _bytes(r.get("createdBytes")),
            _int(r.get("delivered")),
            _bytes(r.get("deliveredBytes")),
        )
    _console.print(table)


def render(stats: dict[str, Any]) -> None:
    cur, past = stats.get("current") or {}, stats.get("past") or {}
    _console.print(f"[bold]Now[/bold] ({stats.get('now', '?')})")
    _current("open shares", cur.get("open") or [])
    _current("transferring", cur.get("transferring") or [])
    _console.print()

    win, all_time = past.get("window") or {}, past.get("allTime") or {}
    _console.print(
        f"[bold]Since {past.get('since', '?')}[/bold]: "
        f"[cyan]{_int(win.get('created'))}[/cyan] created ({_bytes(win.get('createdBytes'))}), "
        f"[cyan]{_int(win.get('delivered'))}[/cyan] delivered ({_bytes(win.get('deliveredBytes'))})"
    )
    _totals_table("By mode", "mode", win.get("byMode") or [])
    _totals_table("By day (UTC)", "day", past.get("byDay") or [])
    _console.print()
    created = _int(all_time.get("created"))
    created_bytes = _bytes(all_time.get("createdBytes"))
    delivered = _int(all_time.get("delivered"))
    delivered_bytes = _bytes(all_time.get("deliveredBytes"))
    _console.print(
        f"[bold]All time[/bold] (since {all_time.get('firstDay') or '—'}): "
        f"[cyan]{created}[/cyan] created ({created_bytes}), "
        f"[cyan]{delivered}[/cyan] delivered ({delivered_bytes})"
    )


def _impl(
    days: int = typer.Option(30, "--days", "-d", min=1, max=3650, help="Look-back window in days."),
    prod: bool = typer.Option(False, "--prod", help="Read the production database (over ssh)."),
    raw: bool = typer.Option(False, "--json", help="Print the raw JSON."),
) -> None:
    stats = _fetch(days, prod)
    if stats is None:
        raise typer.Exit(code=1)
    if raw:
        _console.print_json(data=stats)
    else:
        render(stats)


def register(app: typer.Typer) -> None:
    help_text = "Transfer counts and sizes, now and past (--days N, --prod over ssh)."
    app.command(COMMAND_NAME, help=help_text)(_impl)


def run_from_menu() -> None:
    stats = _fetch(30, prod=False)
    if stats is not None:
        render(stats)
