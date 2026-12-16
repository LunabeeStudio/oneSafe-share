"""`open` — open the webapp or the Mailpit inbox in the browser."""

from __future__ import annotations

import webbrowser

import typer

from oss.utils.envfile import port

COMMAND_NAME = "open"
MENU_GROUP: str | None = "Stack"
MENU_LABEL = "Stack: Open in browser"
MENU_ORDER = 60

_TARGETS = {
    "web": ("WEB_PORT", 8600),
    "mail": ("MAIL_UI_PORT", 8625),
}


def _impl(what: str = typer.Argument("web", help="web | mail")) -> None:
    if what not in _TARGETS:
        raise typer.BadParameter("expected 'web' or 'mail'")
    key, default = _TARGETS[what]
    url = f"http://localhost:{port(key, default)}"
    print(f"opening {url}")
    webbrowser.open(url)


def register(app: typer.Typer) -> None:
    app.command(COMMAND_NAME, help="Open the webapp (web) or Mailpit (mail).")(_impl)


def run_from_menu() -> None:
    import questionary

    what = questionary.select("Open what?", choices=["web", "mail"]).unsafe_ask()
    if what:
        _impl(what)
