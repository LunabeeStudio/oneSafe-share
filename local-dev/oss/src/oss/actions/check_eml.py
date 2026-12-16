"""`check-eml` — lot 1 diagnostic: run DKIM rules 1–4 (real DNS) on exported .eml files.

Send a mail from the provider to test (Gmail, Outlook, iCloud, Yahoo, Orange,
Free…) to any mailbox you own, export the original message as .eml, then:

    oss check-eml ~/Downloads/*.eml

Rules 6–9 (nonce, recipient match, replay) need a live share: use `oss test`.
"""

from __future__ import annotations

import json
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from oss.utils import compose

COMMAND_NAME = "check-eml"
MENU_GROUP: str | None = "Dev"
MENU_LABEL = "Dev: Check real .eml (lot 1)"
MENU_ORDER = 30

_console = Console()


def _check(path: Path) -> dict:
    res = compose.capture_stdin(
        ["exec", "-T", "backend", "node", "dist/dev/check-eml.js"], path.read_bytes()
    )
    if res.returncode != 0:
        return {
            "ok": False,
            "reason": res.stderr.decode().strip() or "check failed",
            "signatures": [],
        }
    return json.loads(res.stdout.decode().strip().splitlines()[-1])


def _render(path: Path, r: dict, verbose: bool) -> None:
    mark = "[green]✔ ÉLIGIBLE[/green]" if r.get("ok") else "[red]✘ REFUSÉ[/red]"
    _console.print(f"\n{mark}  [bold]{path.name}[/bold]  from={r.get('fromAddr') or '?'}")
    if not r.get("ok"):
        _console.print(f"  [red]{r.get('reason')}[/red]")
    _console.print(
        f"  d= retenu : {r.get('dkimDomain') or '—'}  ·  "
        f"[dim]DMARC p={r.get('dmarcPolicy') or 'aucune'} (info)[/dim]"
    )
    sigs = r.get("signatures") or []
    if sigs:
        table = Table(box=None, pad_edge=False)
        for col in ("d=", "s=", "algo", "bits", "From/To/Subject signés", "verdict"):
            table.add_column(col)
        for s in sigs:
            signed = set(s.get("signedHeaders") or [])
            fts = " ".join(("✔" if h in signed else "✘") + h for h in ("from", "to", "subject"))
            if s.get("failedRule") is not None:
                verdict = f"[red]{s.get('reason')}[/red]"
            elif s.get("alignment") == "google-workspace-default":
                verdict = "[green]ok (Google Workspace, clé par défaut)[/green]"
            else:
                verdict = "[green]ok[/green]"
            table.add_row(
                s["domain"], s["selector"], s["algo"], str(s.get("keyBits") or "—"), fts, verdict
            )
        _console.print(table)
    if verbose:
        for ar in r.get("upstreamAuthResults") or []:
            _console.print(f"  [dim]upstream: {ar[:300]}[/dim]")


def _impl(
    files: list[Path] = typer.Argument(..., exists=True, dir_okay=False, help=".eml file(s)"),
    verbose: bool = typer.Option(
        False, "--verbose", "-v", help="Show upstream Authentication-Results."
    ),
) -> None:
    results = [(p, _check(p)) for p in files]
    for p, r in results:
        _render(p, r, verbose)
    if len(results) > 1:
        summary = Table(title="\nRésumé", title_justify="left", box=None)
        for col in ("domaine", "fichier", "résultat"):
            summary.add_column(col)
        for p, r in sorted(results, key=lambda x: (x[1].get("fromAddr") or "").split("@")[-1]):
            domain = (r.get("fromAddr") or "?").split("@")[-1]
            summary.add_row(
                domain,
                p.name,
                "[green]ok[/green]" if r.get("ok") else f"[red]{r.get('reason')}[/red]",
            )
        _console.print(summary)
    if not all(r.get("ok") for _, r in results):
        raise typer.Exit(code=1)


def register(app: typer.Typer) -> None:
    app.command(COMMAND_NAME, help="Lot 1: check DKIM rules 1–4 on real .eml exports.")(_impl)


def run_from_menu() -> None:
    import questionary

    raw = questionary.path("Path to .eml file:").unsafe_ask()
    if not raw:
        return
    path = Path(raw).expanduser()
    if not path.is_file():
        _console.print(f"[red]not a file: {path}[/red]")
        return
    _render(path, _check(path), verbose=True)
