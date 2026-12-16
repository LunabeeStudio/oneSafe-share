"""`doctor` — read-only health check of the local environment."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import socket
import subprocess
import urllib.request

import typer
from rich.console import Console

from oss.utils import compose, stun
from oss.utils.envfile import env_path, lan_ipv4, read_env
from oss.utils.repo import RepoLocator

COMMAND_NAME = "doctor"
MENU_GROUP: str | None = "Setup"
MENU_LABEL = "Setup: Doctor"
MENU_ORDER = 20

_console = Console()
_PORTS = {
    "WEB_PORT": 8600,
    "API_PORT": 8601,
    "DB_PORT": 5442,
    "MAIL_UI_PORT": 8625,
    "INBOUND_SMTP_PORT": 2525,
    "TURN_PORT": 3478,  # coturn, udp + tcp (checked over tcp)
}


def _port_free(port: int) -> bool:
    with socket.socket() as s:
        return s.connect_ex(("127.0.0.1", port)) != 0


def run_checks() -> bool:
    ok = True

    def check(label: str, passed: bool, hint: str = "") -> None:
        nonlocal ok
        ok &= passed
        mark = "[green]✔[/green]" if passed else "[red]✘[/red]"
        _console.print(f" {mark} {label}" + (f"  [dim]{hint}[/dim]" if hint and not passed else ""))

    check("docker on PATH", shutil.which("docker") is not None, "install Docker Desktop / OrbStack")
    daemon = (
        subprocess.run(["docker", "info"], capture_output=True).returncode == 0
        if shutil.which("docker")
        else False
    )
    check("docker daemon reachable", daemon, "start Docker")
    check("docker compose v2", compose.capture(["version"]).returncode == 0)
    env = read_env()
    check(".env present", env_path().is_file(), "run: oss setup")
    if env:
        check("ONESAFE_KEK set", bool(env.get("ONESAFE_KEK")), "run: rm .env && oss setup")
        if env.get("DEV_DNS_ZONE") == "true":
            _console.print(" [yellow]![/yellow] DEV_DNS_ZONE=true (fake *.test DNS — dev only)")
        check(
            "TURN_SECRET set (hex)",
            bool(re.fullmatch(r"[0-9a-f]{32,}", env.get("TURN_SECRET", ""))),
            "run: oss setup (backfills it)",
        )
        _ice_hints(env)

    running = (
        {k for k, v in compose.ps().items() if v.get("State") == "running"} if daemon else set()
    )
    for key, default in _PORTS.items():
        p = int(env.get(key, default))
        if running:
            continue  # ports are expected to be taken by our own stack
        check(f"port {p} free ({key})", _port_free(p), f"change {key} in .env")
    if "turn" in running:
        host = _turn_host(env) or "127.0.0.1"
        port = int(env.get("TURN_PORT", _PORTS["TURN_PORT"]))
        try:
            seen = stun.binding(host, port)
            check(f"coturn answers STUN on {host}:{port}/udp (sees {seen})", True)
        except (OSError, ValueError) as exc:
            check(f"coturn answers STUN on {host}:{port}/udp", False, str(exc))
    if "web" in running:
        _manifest_hint(int(env.get("WEB_PORT", _PORTS["WEB_PORT"])))
    return ok


def web_aggregate() -> str:
    """Aggregate of web/public as the web image computes it for /hashes.json (§18.9):
    sha256 of `<sha256>  <path>\\n` lines, every *.js / *.html, paths sorted bytewise."""
    root = RepoLocator.find() / "web" / "public"
    paths = sorted(
        (p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()),
        key=lambda s: s.encode(),
    )
    listing = "".join(
        f"{hashlib.sha256((root / p).read_bytes()).hexdigest()}  {p}\n"
        for p in paths
        if p.endswith((".js", ".html"))
    )
    return hashlib.sha256(listing.encode()).hexdigest()


def _manifest_hint(web_port: int) -> None:
    """Warning only: a web image older than the checkout's web/public (rebuild with oss up)."""
    url = f"http://localhost:{web_port}/hashes.json"
    try:
        with urllib.request.urlopen(url, timeout=3) as res:
            served = json.load(res).get("aggregate")
    except (OSError, ValueError) as exc:
        _console.print(f" [yellow]![/yellow] {url} unreadable ({exc})  [dim]rebuild: oss up[/dim]")
        return
    if served == web_aggregate():
        _console.print(" [green]✔[/green] web image matches this checkout's web/public")
    else:
        _console.print(
            " [yellow]![/yellow] web image differs from web/public (hashes.json)"
            "  [dim]rebuild: oss up[/dim]"
        )


def _turn_host(env: dict[str, str]) -> str | None:
    m = re.match(r"^turns?:\[?([^\]/?]+?)\]?:\d+", env.get("TURN_URLS", ""))
    return m.group(1) if m else None


def _ice_hints(env: dict[str, str]) -> None:
    """Warnings only: Direct mode still works without TURN when both peers can connect directly."""
    host = _turn_host(env)
    if not env.get("TURN_URLS"):
        _console.print(" [yellow]![/yellow] TURN_URLS empty: STUN only, no relay (Direct mode)")
        return
    if host and host.startswith("127."):
        _console.print(
            f" [yellow]![/yellow] TURN_URLS uses {host}: Firefox ignores loopback ICE servers"
        )
    lan = lan_ipv4()
    if host and lan and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host) and host != lan:
        _console.print(
            f" [yellow]![/yellow] TURN_URLS points to {host} but this machine's LAN IP is {lan}"
            "  [dim]oss up / oss setup refresh it[/dim]"
        )


def _impl() -> None:
    if not run_checks():
        raise typer.Exit(code=1)


def register(app: typer.Typer) -> None:
    app.command(COMMAND_NAME, help="Read-only health check.")(_impl)


def run_from_menu() -> None:
    run_checks()
