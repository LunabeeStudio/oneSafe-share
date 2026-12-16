"""`.env` management: create it from `.env.example` with fresh secrets, backfill newer keys."""

from __future__ import annotations

import base64
import re
import secrets
import socket
from pathlib import Path

from rich.console import Console

from oss.utils.repo import RepoLocator

_console = Console()

# Keys introduced after .env files already existed (Direct mode): appended when missing.
# Values come from `_generated()` or, failing that, from `.env.example`.
_BACKFILL = ("TURN_SECRET", "TURN_URLS", "STUN_URLS")
# ICE server values written by `oss` itself (LAN IPv4): refreshed when the LAN IP changes.
_MANAGED_TURN = re.compile(
    r"^turn:(\d+\.\d+\.\d+\.\d+):(\d+)\?transport=udp,turn:\1:\2\?transport=tcp$"
)


def env_path() -> Path:
    return RepoLocator.find() / ".env"


def _parse(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        m = re.match(r"^\s*([A-Z0-9_]+)\s*=\s*(.*)$", line)
        if m:
            out[m.group(1)] = m.group(2)
    return out


def read_env() -> dict[str, str]:
    path = env_path()
    return _parse(path.read_text()) if path.is_file() else {}


def lan_ipv4() -> str | None:
    """This machine's primary non-loopback IPv4 (a UDP connect only does a route lookup)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 9))  # TEST-NET-1: never contacted
            ip = s.getsockname()[0]
    except OSError:
        return None
    return None if ip.startswith("127.") or ip == "0.0.0.0" else ip


def ice_urls(host: str, turn_port: int) -> dict[str, str]:
    """TURN_URLS / STUN_URLS for the dev coturn published on `host:turn_port`."""
    return {
        "TURN_URLS": f"turn:{host}:{turn_port}?transport=udp,turn:{host}:{turn_port}?transport=tcp",
        "STUN_URLS": f"stun:{host}:{turn_port}",
    }


def _ice_host() -> str:
    ip = lan_ipv4()
    if ip is None:
        _console.print(
            "[yellow]No LAN IPv4 found: TURN/STUN URLs use 127.0.0.1 "
            "(Firefox ignores loopback ICE servers).[/yellow]"
        )
        return "127.0.0.1"
    return ip


def _generated(turn_port: int) -> dict[str, str]:
    return {
        "POSTGRES_PASSWORD": secrets.token_urlsafe(18),
        "ONESAFE_KEK": base64.b64encode(secrets.token_bytes(32)).decode(),
        "INBOUND_WEBHOOK_SECRET": secrets.token_hex(32),
        # Hex only: the coturn image entrypoint evals its arguments.
        "TURN_SECRET": secrets.token_hex(32),
        **ice_urls(_ice_host(), turn_port),
        # Local stack only: .env.example ships it off, since the fake zone lets anyone forge a proof.
        "DEV_DNS_ZONE": "true",
    }


def _set_line(text: str, key: str, value: str) -> str:
    return re.sub(rf"^{key}=.*$", lambda _m: f"{key}={value}", text, flags=re.M)


def ensure_env() -> bool:
    """Create `.env` if missing, else backfill keys added since. Returns True when just created."""
    path = env_path()
    example = (RepoLocator.find() / ".env.example").read_text()
    if not path.is_file():
        text = example
        for key, value in _generated(_port_of(_parse(example))).items():
            text = _set_line(text, key, value)
        path.write_text(text)
        path.chmod(0o600)
        return True
    for line in backfill_env(example):
        _console.print(f"[green].env: {line}[/green]")
    return False


def backfill_env(example: str | None = None) -> list[str]:
    """Append missing Direct-mode keys (and fill an empty TURN_SECRET) in an existing `.env`;
    refresh oss-written TURN/STUN URLs when the LAN IP changed. Returns what changed."""
    path = env_path()
    example = example if example is not None else (RepoLocator.find() / ".env.example").read_text()
    text = path.read_text()
    env = _parse(text)
    turn_port = _port_of(env)
    changes: list[str] = []

    if "TURN_SECRET" in env and not env["TURN_SECRET"]:
        text = _set_line(text, "TURN_SECRET", secrets.token_hex(32))
        changes.append("filled empty TURN_SECRET")

    missing = [k for k in _BACKFILL if k not in env]
    if missing:
        defaults = _parse(example)
        fresh = (
            _generated(turn_port)
            if {"TURN_SECRET", "TURN_URLS", "STUN_URLS"} & set(missing)
            else {}
        )
        block = "".join(f"{k}={fresh.get(k, defaults.get(k, ''))}\n" for k in missing)
        text = text + ("" if text.endswith("\n") or not text else "\n")
        text += (
            "\n# Direct (P2P) mode, added by oss (oneSafe6_common/share-protocol/SPEC.md §8.1)\n"
            + block
        )
        changes += [f"added {k}" for k in missing]

    m = _MANAGED_TURN.match(env.get("TURN_URLS", ""))
    ip = lan_ipv4()
    if (
        m
        and ip
        and m.group(1) != ip
        and env.get("STUN_URLS", "") in ("", f"stun:{m.group(1)}:{m.group(2)}")
    ):
        for key, value in ice_urls(ip, int(m.group(2))).items():
            text = _set_line(text, key, value)
        changes.append(f"TURN_URLS/STUN_URLS moved to the new LAN IP {ip} (was {m.group(1)})")

    if changes:
        path.write_text(text)
    return changes


def _port_of(env: dict[str, str]) -> int:
    try:
        return int(env.get("TURN_PORT") or 3478)
    except ValueError:
        return 3478


def port(name: str, default: int) -> int:
    try:
        return int(read_env().get(name, default))
    except ValueError:
        return default
