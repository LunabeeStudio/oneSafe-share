"""`shares` — list recent shares and their verifications."""

from __future__ import annotations

import typer
from rich.console import Console
from rich.table import Table

from oss.utils import compose

COMMAND_NAME = "shares"
MENU_GROUP: str | None = "Data"
MENU_LABEL = "Data: Shares"
MENU_ORDER = 10

_console = Console()


def _table(title: str, cols: list[str], sql: str) -> None:
    res = compose.psql(sql)
    if res.returncode != 0:
        _console.print(f"[red]{res.stderr.strip() or 'psql failed (is the stack up?)'}[/red]")
        return
    table = Table(title=title, title_justify="left", box=None)
    for c in cols:
        table.add_column(c)
    for line in res.stdout.splitlines():
        if line.strip():
            table.add_row(*line.split("\t"))
    _console.print(table)


def _impl(limit: int = typer.Option(15, "--limit", "-n")) -> None:
    # "secret stored" = K2 still held (a P2P share never stores a ciphertext).
    _table(
        "Shares",
        [
            "id",
            "recipient",
            "mode",
            "status",
            "reads",
            "claims",
            "sender",
            "expires",
            "secret stored",
        ],
        "SELECT s.id, s.recipient_email, s.mode, "
        "s.status || coalesce(' (' || s.close_reason || ')', ''), "
        "s.reads || '/' || s.max_reads, s.claims || '/3', "
        "CASE WHEN s.mode <> 'p2p' THEN '—' "
        "WHEN EXISTS (SELECT 1 FROM p2p_conn c WHERE c.share_id = s.id AND c.role = 'sender') "
        "THEN 'online' ELSE 'offline' END, "
        "to_char(s.expires_at, 'YYYY-MM-DD HH24:MI'), "
        "CASE WHEN s.k2_wrapped IS NULL THEN 'no' ELSE 'yes' END "
        f"FROM share s ORDER BY s.created_at DESC LIMIT {int(limit)}",
    )
    _console.print()
    _table(
        "Verifications",
        ["nonce", "share", "status", "claimed", "created", "reason"],
        "SELECT left(nonce, 12) || '…', share_id, status, coalesce(claimed_mode, ''), "
        "to_char(created_at, 'MM-DD HH24:MI:SS'), coalesce(reject_reason, '') "
        f"FROM verification ORDER BY created_at DESC LIMIT {int(limit)}",
    )


def register(app: typer.Typer) -> None:
    app.command(COMMAND_NAME, help="List recent shares and verifications.")(_impl)


def run_from_menu() -> None:
    _impl(limit=15)
