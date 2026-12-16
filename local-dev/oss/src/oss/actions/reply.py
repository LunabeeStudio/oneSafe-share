"""`reply` — simulate the recipient's DKIM-signed proof e-mail (dev zone only).

Picks a pending verification, then sends a reply signed with the fake
`*.test` zone key through the inbound SMTP server. Attack scenarios let you
check the rejection rules (forged From, tampered body, replay, wrong box).
"""

from __future__ import annotations

import typer
from rich.console import Console
from rich.table import Table

from oss.utils import compose
from oss.utils.envfile import read_env

COMMAND_NAME = "reply"
MENU_GROUP: str | None = "Dev"
MENU_LABEL = "Dev: Simulate recipient reply"
MENU_ORDER = 10

_console = Console()

SCENARIOS = {
    "valid": ("Valid signed reply from the recipient", []),
    "unsigned": ("Forged From, no DKIM signature (rule 1)", ["--unsigned"]),
    "tampered": ("Body modified after signing (rule 1, bh)", ["--tamper"]),
    "replay": ("Same message delivered twice (rule 9)", ["--times", "2"]),
    "wrong-box": ("Signed reply from another mailbox (rule 6)", []),
}


def _pending() -> list[tuple[str, str, str]]:
    res = compose.psql(
        "SELECT v.nonce, s.recipient_email, to_char(v.created_at, 'HH24:MI:SS') "
        "FROM verification v JOIN share s ON s.id = v.share_id "
        "WHERE v.status = 'pending' AND v.created_at > now() - interval '10 minutes' "
        "ORDER BY v.created_at DESC LIMIT 20"
    )
    if res.returncode != 0:
        raise RuntimeError(res.stderr.strip() or "psql failed (is the stack up?)")
    return [tuple(line.split("\t")) for line in res.stdout.splitlines() if line.strip()]  # type: ignore[misc]


def _send(nonce: str, sender: str, scenario: str) -> None:
    if read_env().get("DEV_DNS_ZONE", "false") != "true":
        _console.print(
            "[red]DEV_DNS_ZONE is not true in .env: simulated replies cannot pass DKIM.[/red]"
        )
        return
    if scenario not in SCENARIOS:
        raise typer.BadParameter(f"unknown scenario {scenario!r}")
    if scenario == "wrong-box":
        sender = "mallory@dev.test"
    flags = SCENARIOS[scenario][1]
    compose.run(
        [
            "exec",
            "-T",
            "backend",
            "node",
            "dist/dev/simulate-reply.js",
            "--nonce",
            nonce,
            "--from",
            sender,
            *flags,
        ]
    )
    _console.print("[dim]Check the result: oss inbound (or watch the recipient page).[/dim]")


def _impl(
    nonce: str = typer.Option(None, "--nonce", help="Nonce (default: most recent pending)."),
    sender: str = typer.Option(None, "--from", help="From address (default: share recipient)."),
    scenario: str = typer.Option("valid", "--scenario", "-s", help=", ".join(SCENARIOS)),
) -> None:
    pending = _pending()
    if nonce is None:
        if not pending:
            _console.print(
                "[yellow]No pending verification. Click « Prouver que c'est moi » first.[/yellow]"
            )
            return
        nonce, recipient, _ = pending[0]
    else:
        recipient = next((r for n, r, _ in pending if n == nonce), None)
    _send(nonce, sender or recipient or "alice@dev.test", scenario)


def register(app: typer.Typer) -> None:
    app.command(COMMAND_NAME, help="Simulate the recipient's DKIM-signed reply (dev).")(_impl)


def run_from_menu() -> None:
    import questionary

    pending = _pending()
    if not pending:
        _console.print(
            "[yellow]No pending verification.[/yellow] Open a share link "
            "(as a *@dev.test recipient) and click « Prouver que c'est moi » first."
        )
        return
    table = Table(box=None)
    for col in ("nonce", "recipient", "created"):
        table.add_column(col)
    for row in pending:
        table.add_row(*row)
    _console.print(table)
    pick = questionary.select(
        "Which verification?",
        choices=[questionary.Choice(f"{n[:12]}…  {r}  ({t})", value=(n, r)) for n, r, t in pending],
    ).unsafe_ask()
    if not pick:
        return
    scenario = questionary.select(
        "Scenario?",
        choices=[questionary.Choice(f"{k:10} {v[0]}", value=k) for k, v in SCENARIOS.items()],
    ).unsafe_ask()
    if scenario:
        _send(pick[0], pick[1], scenario)
