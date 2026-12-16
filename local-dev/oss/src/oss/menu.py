"""Interactive menu (two levels: sections → actions).

Ctrl-C at the top quits; in a submenu it goes back; inside an action it
interrupts the action and returns to the menu.
"""

from __future__ import annotations

import questionary
from questionary import Choice, Separator, Style
from rich.console import Console
from rich.panel import Panel

from oss.actions import Action, discover
from oss.actions.status import build_table

_console = Console()
_QUIT = "__quit__"
_BACK = "__back__"
_SECTION_ORDER = ["Stack", "Dev", "Data", "Prod", "Setup"]
_GLYPHS = {"Stack": "▶", "Dev": "✉", "Data": "◆", "Prod": "☁", "Setup": "⚙"}

_STYLE = Style(
    [
        ("qmark", "fg:#5fd7d7 bold"),
        ("question", "bold"),
        ("pointer", "fg:#5fd7d7 bold"),
        ("highlighted", "fg:#5fd7d7 bold"),
        ("answer", "fg:#5fd7d7 bold"),
        ("separator", "fg:#8a8a8a"),
        ("instruction", "fg:#8a8a8a italic"),
    ]
)


def run() -> None:
    sections, leaves = _plan(discover())
    while True:
        _console.clear()
        _banner()
        choices: list = [
            Choice(f"{_GLYPHS.get(n, '•')} {n}", value=(n, acts)) for n, acts in sections
        ]
        choices += [Choice(f"• {a.menu_label}", value=a) for a in leaves]
        choices += [Separator(), Choice("Quit", value=_QUIT)]
        pick = questionary.select("oss", choices=choices, style=_STYLE, pointer="❯").unsafe_ask()
        if pick == _QUIT:
            _console.clear()
            _console.print("[dim]bye.[/dim]")
            return
        if isinstance(pick, tuple):
            _section(*pick)
        else:
            _run_action(pick)


def _section(name: str, acts: list[Action]) -> None:
    while True:
        _console.clear()
        _console.print(Panel.fit(f"[bold cyan]{name}[/bold cyan]", border_style="cyan"))
        choices: list = [Choice(_short(a.menu_label, name), value=a) for a in acts]
        choices += [Separator(), Choice("← Back", value=_BACK)]
        try:
            pick = questionary.select(name, choices=choices, style=_STYLE, pointer="❯").unsafe_ask()
        except KeyboardInterrupt:
            return
        if pick == _BACK:
            return
        _run_action(pick)


def _run_action(action: Action) -> None:
    _console.clear()
    _console.rule(f"[bold cyan]{action.menu_label}[/bold cyan]")
    try:
        action.run_from_menu()
    except KeyboardInterrupt:
        _console.print("[yellow]interrupted[/yellow]")
    except SystemExit:
        pass
    try:
        questionary.press_any_key_to_continue("Press any key to return to the menu…").unsafe_ask()
    except KeyboardInterrupt:
        pass


def _plan(actions: list[Action]) -> tuple[list[tuple[str, list[Action]]], list[Action]]:
    buckets: dict[str, list[Action]] = {}
    leaves: list[Action] = []
    for a in actions:
        if a.menu_group is None:
            leaves.append(a)
        else:
            buckets.setdefault(a.menu_group, []).append(a)
    ordered = [n for n in _SECTION_ORDER if n in buckets]
    ordered += sorted(n for n in buckets if n not in _SECTION_ORDER)
    return [(n, buckets[n]) for n in ordered], leaves


def _short(label: str, section: str) -> str:
    prefix = f"{section}: "
    return label[len(prefix) :] if label.startswith(prefix) else label


def _banner() -> None:
    _console.print(
        Panel.fit(
            "[bold cyan]OneSafe Share[/bold cyan] [dim]· local-dev[/dim]",
            border_style="cyan",
        )
    )
    try:
        _console.print(build_table())
    except Exception:  # noqa: BLE001 — the banner must never break the menu
        _console.print("[dim]status unavailable (is Docker running?)[/dim]")
