"""`share-close` — operator close of a share (abuse response), local or `--prod`.

Runs `node dist/p2p/admin.js close <shareId>` in the backend container: same effect as a
sender close with reason `operator` (both modes: ciphertext and K2 NULLed, live sockets
told `closed`). Prints the JSON result; exit code 1 when nothing was closed.
"""

from __future__ import annotations

import re
import shlex

import typer
from rich.console import Console

from oss.actions.deploy import COMPOSE, DIR, ssh
from oss.utils import compose

COMMAND_NAME = "share-close"
MENU_GROUP: str | None = "Data"
MENU_LABEL = "Data: Close a share (operator)"
MENU_ORDER = 25

_console = Console()
_SHARE_ID = re.compile(r"^[A-Za-z0-9_-]{22}$")
_ADMIN = ["node", "dist/p2p/admin.js"]


def _share_id(value: str) -> str:
    # Accept a pasted link too: /s/<id>#<K1> → <id> (the fragment never leaves this machine).
    value = value.strip()
    m = re.search(r"/s/([A-Za-z0-9_-]{22})(?:[#?].*)?$", value)
    share_id = m.group(1) if m else value
    if not _SHARE_ID.match(share_id):
        shown = value.split("#", 1)[0]  # never echo a K1 fragment
        raise typer.BadParameter(f"not a share id (22 base64url chars): {shown!r}")
    return share_id


def close(share_id: str, *, prod: bool) -> int:
    args = [*_ADMIN, "close", share_id]
    if prod:
        return ssh(f"cd {DIR} && {COMPOSE} exec -T backend {shlex.join(args)}", check=False)
    return compose.run(["exec", "-T", "backend", *args])


def _impl(
    share_id: str = typer.Argument(..., help="Share id (or the /s/<id> link)."),
    prod: bool = typer.Option(False, "--prod", help="Run on the production VPS (over ssh)."),
) -> None:
    code = close(_share_id(share_id), prod=prod)
    if code:
        raise typer.Exit(code=code)


def register(app: typer.Typer) -> None:
    app.command(COMMAND_NAME, help="Close a share now (operator / abuse), --prod over ssh.")(_impl)


def run_from_menu() -> None:
    import questionary

    raw = questionary.text("Share id (or link):").unsafe_ask()
    if not raw:
        return
    try:
        share_id = _share_id(raw)
    except typer.BadParameter as exc:
        _console.print(f"[red]{exc}[/red]")
        return
    where = questionary.select("Where?", choices=["local", "prod"]).unsafe_ask()
    if (
        where == "prod"
        and not questionary.confirm(f"Close {share_id} in PRODUCTION?", default=False).unsafe_ask()
    ):
        return
    close(share_id, prod=where == "prod")
