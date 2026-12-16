"""Action plugin registry for `oss`.

Every sibling module (except `_*`) is auto-discovered and exposed both as a
Typer sub-command and as an interactive menu entry. Adding an action is a
single new file under `actions/` — no edits to `cli.py` or `menu.py`.

## Action module contract

    COMMAND_NAME: str            Typer sub-command name (`oss <cmd>`).
    MENU_GROUP: str | None       Menu section ("Stack", "Dev", "Data", "Setup"); None = top level.
    MENU_LABEL: str              Label in the interactive picker.
    MENU_ORDER: int              Sort key within the group.
    def register(app) -> None    Registers the Typer sub-command.
    def run_from_menu() -> None  Runs from the menu. Must return normally (no typer.Exit).
"""

from __future__ import annotations

import importlib
import pkgutil
from collections.abc import Callable
from dataclasses import dataclass
from types import ModuleType

import typer


@dataclass(frozen=True)
class Action:
    """A discovered action plugin."""

    command_name: str
    menu_group: str | None
    menu_label: str
    menu_order: int
    register: Callable[[typer.Typer], None]
    run_from_menu: Callable[[], None]
    module: ModuleType


def discover() -> list[Action]:
    """Discover all action plugins, sorted for menu display."""
    actions: list[Action] = []
    for module_info in pkgutil.iter_modules(__path__):
        if module_info.name.startswith("_"):
            continue
        module = importlib.import_module(f"{__name__}.{module_info.name}")
        actions.append(_build_action(module))
    actions.sort(
        key=lambda a: (a.menu_group is not None, a.menu_group or "", a.menu_order, a.menu_label)
    )
    return actions


def _build_action(module: ModuleType) -> Action:
    required = ("COMMAND_NAME", "MENU_LABEL", "MENU_ORDER", "register", "run_from_menu")
    missing = [attr for attr in required if not hasattr(module, attr)]
    if missing:
        raise RuntimeError(
            f"Action module {module.__name__!r} is missing required attributes: "
            f"{', '.join(missing)}"
        )
    return Action(
        command_name=module.COMMAND_NAME,
        menu_group=getattr(module, "MENU_GROUP", None),
        menu_label=module.MENU_LABEL,
        menu_order=module.MENU_ORDER,
        register=module.register,
        run_from_menu=module.run_from_menu,
        module=module,
    )
