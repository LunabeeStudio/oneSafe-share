"""`inbound` — show the inbound proof log (audit + replay protection)."""

from __future__ import annotations

import typer

from oss.actions.shares import _table

COMMAND_NAME = "inbound"
MENU_GROUP: str | None = "Data"
MENU_LABEL = "Data: Inbound proof log"
MENU_ORDER = 20


def _impl(limit: int = typer.Option(20, "--limit", "-n")) -> None:
    _table(
        "Inbound e-mails",
        ["received", "from", "d=", "nonce", "result", "reason"],
        "SELECT to_char(received_at, 'MM-DD HH24:MI:SS'), coalesce(from_addr, ''), "
        "coalesce(dkim_domain, ''), coalesce(left(nonce, 12), ''), result, coalesce(reason, '') "
        f"FROM inbound_log ORDER BY received_at DESC LIMIT {int(limit)}",
    )


def register(app: typer.Typer) -> None:
    app.command(COMMAND_NAME, help="Show the inbound proof e-mail log.")(_impl)


def run_from_menu() -> None:
    _impl(limit=20)
