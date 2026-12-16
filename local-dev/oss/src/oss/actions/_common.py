"""Shared helpers for actions (not an action: leading underscore)."""

from __future__ import annotations

import typer

from oss.utils.compose import SERVICES

TARGETS = ["all", *SERVICES.keys()]

TargetOpt = typer.Option("all", "--target", "-t", help=f"Service to act on: {', '.join(TARGETS)}.")


def services_for(target: str) -> list[str]:
    """Map a --target value to compose service names (empty list = all)."""
    if target == "all":
        return []
    if target not in SERVICES:
        raise typer.BadParameter(
            f"unknown target {target!r} (expected one of {', '.join(TARGETS)})"
        )
    return [target]


def ask_target(message: str = "Which service?") -> str | None:
    import questionary

    return questionary.select(
        message, choices=[questionary.Choice(t, value=t) for t in TARGETS]
    ).unsafe_ask()
