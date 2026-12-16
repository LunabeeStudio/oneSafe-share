"""`restart` — restart all services or one (`--target`), optionally rebuilding."""

from __future__ import annotations

import typer

from oss.actions._common import TargetOpt, ask_target, services_for
from oss.utils import compose
from oss.utils.envfile import ensure_env

COMMAND_NAME = "restart"
MENU_GROUP: str | None = "Stack"
MENU_LABEL = "Stack: Restart"
MENU_ORDER = 30


def _impl(
    target: str = TargetOpt,
    build: bool = typer.Option(
        False, "--build", "-b", help="Rebuild the image(s) and recreate (picks up code changes)."
    ),
) -> None:
    services = services_for(target)
    ensure_env()  # compose refuses to start without the newer keys (TURN_SECRET…)
    if build:
        compose.run(["up", "-d", "--wait", "--build", "--force-recreate", *services])
    else:
        compose.run(["restart", *services])


def register(app: typer.Typer) -> None:
    app.command(
        COMMAND_NAME, help="Restart services (--target web|backend|db|mail|turn, --build)."
    )(_impl)


def run_from_menu() -> None:
    import questionary

    target = ask_target("Restart which service?")
    if target is None:
        return
    build = (
        target in ("all", "backend", "web")
        and questionary.confirm(
            "Rebuild image(s) to pick up code changes?", default=True
        ).unsafe_ask()
    )
    _impl(target=target, build=bool(build))
