"""`p2p-stats` — Direct-mode transfer outcomes (p2p_transfer), local or `--prod`.

Runs `node dist/p2p/admin.js stats --days N` in the backend container and renders its JSON
(no IP, e-mail, file name or raw share id is ever stored there).
"""

from __future__ import annotations

import json
import shlex
from typing import Any

import typer
from rich.console import Console
from rich.table import Table

from oss.actions.deploy import COMPOSE, DIR, ssh_capture
from oss.utils import compose

COMMAND_NAME = "p2p-stats"
MENU_GROUP: str | None = "Data"
MENU_LABEL = "Data: Direct-mode stats"
MENU_ORDER = 26

_console = Console()


def _fetch(days: int, prod: bool) -> dict[str, Any] | None:
    args = ["node", "dist/p2p/admin.js", "stats", "--days", str(days)]
    if prod:
        res = ssh_capture(f"cd {DIR} && {COMPOSE} exec -T backend {shlex.join(args)}")
        out, err = res.stdout, ""
    else:
        res = compose.capture(["exec", "-T", "backend", *args])
        out, err = res.stdout, res.stderr
    if res.returncode != 0:
        _console.print(f"[red]{err.strip() or 'admin.js stats failed (is the stack up?)'}[/red]")
        return None
    try:
        return json.loads(out)
    except ValueError:
        _console.print(f"[red]unexpected output:[/red] {out[:500]}")
        return None


def _num(v: Any) -> str:
    return "—" if v is None else f"{v:,}" if isinstance(v, int) else str(v)


def _float(v: Any) -> float | None:
    """node-pg returns int8/numeric as strings: accept both."""
    try:
        return None if v is None or isinstance(v, bool) else float(v)
    except (TypeError, ValueError):
        return None


def _bytes(v: Any) -> str:
    n = _float(v)
    if n is None:
        return "—"
    for unit in ("B", "KiB", "MiB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.2f} GiB"


def _ms(v: Any) -> str:
    n = _float(v)
    return "—" if n is None else f"{n / 1000:.1f} s"


def _rows(title: str, cols: list[tuple[str, str]], rows: Any) -> None:
    if not rows:
        _console.print(f"[dim]{title}: none[/dim]")
        return
    table = Table(title=title, title_justify="left", box=None)
    for label, _key in cols:
        table.add_column(label)
    for row in rows:
        table.add_row(*(_num(row.get(key)) for _label, key in cols))
    _console.print(table)


def render(stats: dict[str, Any]) -> None:
    _console.print(
        f"[bold]Direct mode[/bold] since {stats.get('since', '?')}: "
        f"[cyan]{_num(stats.get('total'))}[/cyan] finished transfer attempts"
    )
    d, b = stats.get("durationMs") or {}, stats.get("declaredBytes") or {}
    _console.print(
        f"  duration p50 {_ms(d.get('p50'))} · p90 {_ms(d.get('p90'))}   "
        f"size p50 {_bytes(b.get('p50'))} · p90 {_bytes(b.get('p90'))} · max {_bytes(b.get('max'))}"
    )
    _console.print()
    _rows("Outcomes", [("outcome", "outcome"), ("n", "n")], stats.get("byOutcome"))
    _rows("Paths", [("path", "path"), ("n", "n")], stats.get("byPath"))
    _rows(
        "Clients",
        [("sender", "sender"), ("recipient", "recipient"), ("n", "n"), ("done", "done")],
        stats.get("byClients"),
    )
    _rows("Abort codes", [("code", "code"), ("n", "n")], stats.get("abortCodes"))
    # Sender-tab discard rate (decision 15, iOS) = webkit/mobile `sender_offline` over all
    # webkit/mobile shares. A NULL reason is a share still active.
    closes = [
        {**r, "reason": r.get("reason") or "(active)"} for r in stats.get("closesByReason") or []
    ]
    _rows(
        "Shares by close reason",
        [("sender client", "sender_client"), ("reason", "reason"), ("n", "n")],
        closes,
    )


def _impl(
    days: int = typer.Option(7, "--days", "-d", min=1, help="Look-back window in days."),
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
    app.command(COMMAND_NAME, help="Direct-mode transfer stats (--days N, --prod over ssh).")(_impl)


def run_from_menu() -> None:
    stats = _fetch(7, prod=False)
    if stats is not None:
        render(stats)
