"""`publish` — mirror the deployed code to the public repository (SPEC §18.9, O1b).

Exports the committed HEAD with `git archive`, byte for byte: this service folder becomes the
repository root and `oneSafe6_common/share-protocol/` becomes `protocol/`. The export replaces
the content of a local clone of OSS_PUBLIC_REPO, is committed as one snapshot and tagged
`deploy-<build>`, `<build>` being the GIT_SHA the running instance shows on /securite. Then the
branch and the tag are pushed (never forced).

`oss deploy` runs it after each deploy of a clean tree. Run alone, it first checks that
production runs HEAD, so a tag never names code that is not deployed. A dirty or `dev` build is
never published. `--dry-run` prepares the commit in the clone and pushes nothing.

Defaults: OSS_PUBLIC_REPO=git@github.com:LunabeeStudio/oneSafe-share.git,
OSS_PUBLIC_BRANCH=main, OSS_PUBLIC_CLONE=~/.cache/oss/oneSafe-share.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from datetime import UTC, datetime
from pathlib import Path

import typer
from rich.console import Console

from oss.utils import git
from oss.utils.repo import RepoLocator

COMMAND_NAME = "publish"
MENU_GROUP: str | None = "Prod"
MENU_LABEL = "Prod: Publish source"
MENU_ORDER = 11

_console = Console()

REPO = os.environ.get("OSS_PUBLIC_REPO", "git@github.com:LunabeeStudio/oneSafe-share.git")
BRANCH = os.environ.get("OSS_PUBLIC_BRANCH", "main")
CLONE = Path(
    os.environ.get(
        "OSS_PUBLIC_CLONE",
        Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "oss" / "oneSafe-share",
    )
)
PROTOCOL_DIR = "oneSafe6_common/share-protocol"


def _run(*args: str, cwd: Path, stdout: int | None = None) -> subprocess.CompletedProcess[bytes]:
    res = subprocess.run(args, cwd=cwd, stdout=stdout)
    if res.returncode != 0:
        _console.print(f"[red]failed ({res.returncode}): {' '.join(args)}[/red]")
        raise typer.Exit(code=res.returncode)
    return res


def _out(*args: str, cwd: Path) -> str:
    return _run(*args, cwd=cwd, stdout=subprocess.PIPE).stdout.decode().strip()


def _prepare_clone() -> None:
    """Fresh clone, or the existing one reset to the remote branch (orphan when it has none)."""
    if not (CLONE / ".git").is_dir():
        CLONE.parent.mkdir(parents=True, exist_ok=True)
        _run("git", "clone", "--quiet", REPO, str(CLONE), cwd=CLONE.parent)
    else:
        _run("git", "remote", "set-url", "origin", REPO, cwd=CLONE)
        _run("git", "fetch", "--quiet", "--prune", "--tags", "origin", cwd=CLONE)
    has_branch = bool(_out("git", "ls-remote", "--heads", "origin", BRANCH, cwd=CLONE))
    if has_branch:
        _run("git", "checkout", "--quiet", "-B", BRANCH, f"origin/{BRANCH}", cwd=CLONE)
        _run("git", "reset", "--quiet", "--hard", f"origin/{BRANCH}", cwd=CLONE)
    else:
        # Orphan state even when a dry run left a local commit on BRANCH.
        _run("git", "symbolic-ref", "HEAD", f"refs/heads/{BRANCH}", cwd=CLONE)
        subprocess.run(["git", "update-ref", "-d", f"refs/heads/{BRANCH}"], cwd=CLONE)
        _run("git", "read-tree", "--empty", cwd=CLONE)
    _run("git", "clean", "--quiet", "-ffdx", cwd=CLONE)


def _export(top: Path, service_dir: str) -> None:
    """Replace the clone's files with HEAD's service folder (root) and protocol folder."""
    for entry in CLONE.iterdir():
        if entry.name == ".git":
            continue
        if entry.is_dir() and not entry.is_symlink():
            shutil.rmtree(entry)
        else:
            entry.unlink()
    for tree, prefix in ((service_dir, ""), (PROTOCOL_DIR, "protocol/")):
        archive = subprocess.Popen(
            ["git", "archive", "--format=tar", f"--prefix={prefix}", f"HEAD:{tree}"],
            cwd=top,
            stdout=subprocess.PIPE,
        )
        extract = subprocess.run(["tar", "-xf", "-", "-C", str(CLONE)], stdin=archive.stdout)
        archive.stdout.close()
        if archive.wait() != 0 or extract.returncode != 0:
            _console.print(f"[red]export of {tree} failed[/red]")
            raise typer.Exit(code=1)


def _check_running(sha: str) -> None:
    from oss.actions.deploy import DIR, ssh_capture

    running = ssh_capture(f"sed -n 's/^GIT_SHA=//p' {DIR}/.env.prod").stdout.strip()
    if running != sha:
        _console.print(
            f"[red]Production runs {running or '?'}, HEAD is {sha}: deploy first "
            "(`oss deploy` publishes after deploying).[/red]"
        )
        raise typer.Exit(code=1)


def publish(*, dry_run: bool = False, check_running: bool = True) -> None:
    sha = git.sha()
    if sha == "dev" or sha.endswith("-dirty"):
        _console.print(f"[red]Not publishing build {sha}: commit first.[/red]")
        raise typer.Exit(code=1)
    if check_running:
        _check_running(sha)
    root = RepoLocator.find()
    top = Path(_out("git", "rev-parse", "--show-toplevel", cwd=root))
    service_dir = root.relative_to(top).as_posix()
    tag = f"deploy-{sha}"

    _prepare_clone()
    if _out("git", "tag", "--list", tag, cwd=CLONE):
        _console.print(f"[green]{tag} is already published.[/green]")
        return
    _export(top, service_dir)
    _run("git", "add", "--all", cwd=CLONE)
    changed = subprocess.run(["git", "diff", "--cached", "--quiet"], cwd=CLONE).returncode != 0
    has_head = (
        subprocess.run(
            ["git", "rev-parse", "--verify", "--quiet", "HEAD"],
            cwd=CLONE,
            stdout=subprocess.DEVNULL,
        ).returncode
        == 0
    )
    if changed or not has_head:
        _run("git", "commit", "--quiet", "-m", f"Deploy {sha}", cwd=CLONE)
    else:
        _console.print("[dim]Same files as the last deploy: tagging the existing commit.[/dim]")
    when = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    _run("git", "tag", "-a", tag, "-m", f"Build {sha}, deployed {when}", cwd=CLONE)
    _run("git", "--no-pager", "show", "--stat", "--format=%h %s", tag, cwd=CLONE)

    if dry_run:
        _console.print(f"[yellow]Dry run: {tag} prepared in {CLONE}, nothing pushed.[/yellow]")
        # Drop the local tag, or the next run would take it for a published one.
        _run("git", "tag", "-d", tag, cwd=CLONE, stdout=subprocess.DEVNULL)
        return
    _run("git", "push", "--quiet", "origin", f"{BRANCH}", f"refs/tags/{tag}", cwd=CLONE)
    _console.print(f"[green]Published {tag}[/green] to {REPO} ({BRANCH}).")


def _impl(
    dry_run: bool = typer.Option(False, "--dry-run", help="Prepare the commit, push nothing."),
) -> None:
    publish(dry_run=dry_run)


def register(app: typer.Typer) -> None:
    app.command(
        COMMAND_NAME, help="Publish the deployed code to the public oneSafe-share repository."
    )(_impl)


def run_from_menu() -> None:
    import questionary

    if not questionary.confirm(f"Publish HEAD to {REPO} (public)?", default=False).unsafe_ask():
        return
    try:
        publish()
    except typer.Exit:
        pass
