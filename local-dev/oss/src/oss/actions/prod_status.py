"""`prod-status` — production containers, HTTPS health, SMTP :25 banner and STUN on :3478."""

from __future__ import annotations

import json
import socket
import urllib.request

import typer
from rich.console import Console

from oss.actions.deploy import COMPOSE, DIR, public_host, ssh, turn_host, verify_domain
from oss.utils import stun

COMMAND_NAME = "prod-status"
MENU_GROUP: str | None = "Prod"
MENU_LABEL = "Prod: Status"
MENU_ORDER = 30

_console = Console()


def _impl() -> None:
    verify, turn = verify_domain(), turn_host()
    ssh(f"cd {DIR} && {COMPOSE} ps", check=False)
    url = f"https://{public_host()}/api/health"
    try:
        with urllib.request.urlopen(url, timeout=10) as r:
            body = r.read(500).decode(errors="replace")
            try:
                sha = json.loads(body).get("sha", "?")
            except (ValueError, AttributeError):
                sha = "?"
            _console.print(f" [green]✔[/green] {url} → {r.status} (build {sha})")
    except Exception as exc:  # noqa: BLE001 — 503 = LISTEN listener down
        _console.print(f" [red]✘[/red] {url} → {exc}")
    try:
        with socket.create_connection((verify, 25), timeout=10) as s:
            banner = s.recv(200).decode(errors="replace").strip()
            _console.print(f" [green]✔[/green] {verify}:25 → {banner}")
    except Exception as exc:  # noqa: BLE001
        _console.print(f" [red]✘[/red] {verify}:25 → {exc}")
    try:
        seen = stun.binding(turn, 3478, timeout=3.0)
        _console.print(f" [green]✔[/green] stun:{turn}:3478 (udp) → binding ok, sees {seen}")
    except Exception as exc:  # noqa: BLE001
        _console.print(f" [red]✘[/red] stun:{turn}:3478 (udp) → {exc}")


def register(app: typer.Typer) -> None:
    app.command(
        COMMAND_NAME, help="Production state, HTTPS health, SMTP :25 banner, STUN :3478/udp."
    )(_impl)


def run_from_menu() -> None:
    _impl()
