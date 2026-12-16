"""`deploy` — ship the current checkout to the production VPS and (re)start it.

Streams the git-tracked files (committed or not) to `OSS_DEPLOY_HOST:OSS_DEPLOY_DIR`
as a tar archive over ssh (no remote dependency). Refuses a dirty tree (uncommitted or
untracked changes) unless `--force`, so the recorded build SHA means something.
On the server, `.env.prod` is created on first deploy and every key added since is
appended when missing (secrets generated there, never copied back); `GIT_SHA` is
rewritten on every deploy. Then builds and starts `docker-compose.prod.yml`, and publishes the
deployed code to the public repository (`oss publish`; skipped for a dirty tree or `--no-publish`).

Target, from the environment (no default, so that nothing deploys to a guessed host):
OSS_DEPLOY_HOST (ssh host or alias), OSS_PUBLIC_HOST (web host, e.g. share.example.com),
OSS_VERIFY_DOMAIN (proof mail domain, e.g. verify.example.com) and OSS_TURN_HOST (STUN/TURN host,
defaults to OSS_PUBLIC_HOST). OSS_DEPLOY_DIR defaults to /opt/onesafe-share.
"""

from __future__ import annotations

import os
import re
import subprocess

import typer
from rich.console import Console

from oss.utils import git
from oss.utils.repo import RepoLocator

COMMAND_NAME = "deploy"
MENU_GROUP: str | None = "Prod"
MENU_LABEL = "Prod: Deploy"
MENU_ORDER = 10

_console = Console()

DIR = os.environ.get("OSS_DEPLOY_DIR", "/opt/onesafe-share")
COMPOSE = "docker compose -f docker-compose.prod.yml --env-file .env.prod"


def env(name: str, example: str) -> str:
    """A required setting of the deployment target; exits with a hint when it is missing."""
    value = os.environ.get(name, "").strip()
    if not value:
        _console.print(f"[red]{name} is not set[/red] (for example {name}={example}).")
        raise typer.Exit(code=2)
    return value


def public_host() -> str:
    return env("OSS_PUBLIC_HOST", "share.example.com")


def verify_domain() -> str:
    return env("OSS_VERIFY_DOMAIN", "verify.example.com")


def turn_host() -> str:
    return os.environ.get("OSS_TURN_HOST", "").strip() or public_host()


def _host() -> str:
    return env("OSS_DEPLOY_HOST", "my-vps")


# `.env.prod` keys, appended on the server when missing. Values are shell words evaluated
# there: "$(openssl …)" generates a secret, '…' is a literal
# (oneSafe6_common/share-protocol/SPEC.md §8.1).
# Direct mode and app access are always on (no P2P_MODE / APP_*_MODE gate): open 3478 +
# 49160-49999/udp and load deploy/nftables-coturn.nft (README) before the first deploy. Kill
# switches: P2P_IP_DENYLIST, `oss share-close`, empty TURN_URLS, or taking the service down.
def _env_keys() -> tuple[tuple[str, str], ...]:
    turn = turn_host()
    return (
        ("POSTGRES_PASSWORD", '"$(openssl rand -hex 24)"'),
        ("ONESAFE_KEK", '"$(openssl rand -base64 32)"'),
        ("INBOUND_WEBHOOK_SECRET", '"$(openssl rand -hex 32)"'),
        ("PUBLIC_URL", f"'https://{public_host()}'"),
        ("VERIFY_DOMAIN", f"'{verify_domain()}'"),
        ("WEB_PORT", "'8640'"),
        ("SMTP_HOST", "''"),
        # Hex only: the coturn image entrypoint evals its arguments.
        ("TURN_SECRET", '"$(openssl rand -hex 32)"'),
        (
            "TURN_URLS",
            f"'turn:{turn}:3478?transport=udp,turn:{turn}:3478?transport=tcp'",
        ),
        ("STUN_URLS", f"'stun:{turn}:3478'"),
        # 840 relay ports: one share (<= 2 x 3 mints x user-quota 12 = 72 allocations)
        # stays under 10 %.
        ("TURN_TOTAL_QUOTA", "'800'"),
        ("PUBLIC_WS_ORIGIN", f"'wss://{public_host()}'"),
        ("ABUSE_CONTACT", "''"),
        # Native apps of the Lunabee demo deployment: replace them for another deployment
        # (oneSafe6_common/share-protocol/AMENDMENT-native.md §10.3).
        (
            "APPLINKS_IOS_APP_IDS",
            "'VH79XGK7M2.studio.lunabee.oneSafeShare.ios'",
        ),
        ("APPLINKS_IOS_APP_CLIP_IDS", "'VH79XGK7M2.studio.lunabee.oneSafeShare.ios.Clip'"),
        # Signing fingerprints already published for the Bubbles App Link on
        # https://www.onesafe-apps.com/.well-known/assetlinks.json (same packages, same keys);
        # studio.lunabee.onesafe.share has its own Play App Signing key.
        (
            "APPLINKS_ANDROID",
            "'studio.lunabee.onesafe.dev="
            "A5:6C:B6:FE:CA:9D:57:C7:32:E3:75:52:99:16:F1:16:66:1E:69:91:09:70:F0:C6:6B:BA:82:B9:D2:1B:65:57,"
            "studio.lunabee.onesafe.share.dev="
            "A5:6C:B6:FE:CA:9D:57:C7:32:E3:75:52:99:16:F1:16:66:1E:69:91:09:70:F0:C6:6B:BA:82:B9:D2:1B:65:57,"
            "studio.lunabee.onesafe="
            "F7:E7:06:86:B6:93:D3:39:60:9D:25:DF:33:EA:61:B3:4D:B8:3E:CF:4B:E8:C1:74:BF:31:61:6E:EF:AC:CE:24,"
            "studio.lunabee.onesafe.share="
            "BF:83:8A:C5:A1:28:9B:3E:DF:BE:C3:3A:86:FE:B2:91:A3:79:0D:30:F8:82:D7:36:EA:A9:E8:C0:9F:29:32:26'",
        ),
        # SOURCE_REPOS is deliberately not backfilled: unset keeps the compose/backend default
        # (the public oneSafe repositories, §18.9); an operator sets it (empty = no link) only to
        # change it.
    )


_SHA_RE = re.compile(r"^(?:[0-9a-f]{12,40}(?:-dirty)?|dev)$")


def _ensure_env(sha: str) -> str:
    """Remote script: create/backfill `.env.prod` (0600 when created), then record GIT_SHA."""
    if not _SHA_RE.match(sha):
        raise typer.BadParameter(f"unexpected git sha {sha!r}")
    adds = "; ".join(f"add {key} {value}" for key, value in _env_keys())
    return (
        f"set -e; cd {DIR}; umask 077; touch .env.prod; "
        # A file without a final newline would glue the first appended key to its last line.
        '[ ! -s .env.prod ] || [ -z "$(tail -c1 .env.prod)" ] || echo >> .env.prod; '
        'add() { grep -q "^$1=" .env.prod || { printf "%s=%s\\n" "$1" "$2" >> .env.prod; '
        'echo "  .env.prod: added $1"; }; }; '
        f"{adds}; "
        f"sed -i '/^GIT_SHA=/d' .env.prod; echo 'GIT_SHA={sha}' >> .env.prod"
    )


def ssh(cmd: str, *, check: bool = True) -> int:
    host = _host()
    _console.print(f"[dim]$ ssh {host} {cmd[:90]}…[/dim]")
    code = subprocess.call(["ssh", host, cmd])
    if check and code != 0:
        _console.print(f"[red]remote command failed ({code})[/red]")
        raise typer.Exit(code=code)
    return code


def ssh_capture(cmd: str) -> subprocess.CompletedProcess[str]:
    """Run a remote command and capture its output (stderr passes through)."""
    host = _host()
    _console.print(f"[dim]$ ssh {host} {cmd[:90]}…[/dim]")
    return subprocess.run(["ssh", host, cmd], stdout=subprocess.PIPE, text=True)


def _upload() -> None:
    root = RepoLocator.find()
    files = subprocess.run(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        cwd=root,
        capture_output=True,
        check=True,
    ).stdout
    # Skip tracked files deleted in the working tree.
    existing = b"\0".join(f for f in files.split(b"\0") if f and (root / f.decode()).exists())
    host = _host()
    _console.print(f"[dim]$ tar | ssh {host} tar -x -C {DIR}[/dim]")
    tar = subprocess.Popen(
        ["tar", "--no-xattrs", "-czf", "-", "--null", "-T", "-"],
        cwd=root,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        env={**os.environ, "COPYFILE_DISABLE": "1"},  # no macOS ._ files
    )
    remote = subprocess.Popen(
        ["ssh", host, f"mkdir -p {DIR} && tar --warning=no-unknown-keyword -xzf - -C {DIR}"],
        stdin=tar.stdout,
    )
    tar.stdin.write(existing)
    tar.stdin.close()
    tar.stdout.close()
    if tar.wait() != 0 or remote.wait() != 0:
        _console.print("[red]upload failed[/red]")
        raise typer.Exit(code=1)


def _check_clean(force: bool) -> None:
    dirty = git.dirty_paths()
    if not dirty:
        return
    if force:
        _console.print(f"[yellow]Deploying a dirty tree ({len(dirty)} paths, --force).[/yellow]")
        return
    _console.print(
        f"[red]Working tree is dirty ({len(dirty)} paths): commit first, or --force.[/red]"
    )
    for line in dirty[:15]:
        _console.print(f"  [dim]{line}[/dim]")
    if len(dirty) > 15:
        _console.print(f"  [dim]… {len(dirty) - 15} more[/dim]")
    raise typer.Exit(code=1)


def _impl(
    build: bool = typer.Option(True, "--build/--no-build", help="Rebuild images on the server."),
    force: bool = typer.Option(
        False, "--force", help="Deploy even with uncommitted or untracked changes."
    ),
    publish: bool = typer.Option(
        True, "--publish/--no-publish", help="Publish the deployed code to the public repository."
    ),
) -> None:
    _check_clean(force)
    public_host(), verify_domain(), _host()  # fail before uploading anything
    sha = git.sha()
    _upload()
    ssh(_ensure_env(sha))
    ssh(f"cd {DIR} && {COMPOSE} up -d --wait {'--build' if build else ''}")
    ssh(f"cd {DIR} && {COMPOSE} ps")
    _console.print(f"[green]Deployed {sha}.[/green] https://{public_host()}")
    if not publish:
        _console.print("[yellow]Not published (--no-publish): run `oss publish` later.[/yellow]")
    elif sha.endswith("-dirty"):
        _console.print("[yellow]Dirty build: not published (/securite: unverifiable).[/yellow]")
    else:
        from oss.actions.publish import publish as publish_source

        try:
            publish_source(check_running=False)
        except typer.Exit:
            _console.print("[red]Deployed, but publishing failed: fix, then `oss publish`.[/red]")
            raise


def register(app: typer.Typer) -> None:
    app.command(COMMAND_NAME, help="Deploy to the production VPS (tar over ssh + compose).")(_impl)


def run_from_menu() -> None:
    import questionary

    dirty = git.dirty_paths()
    if (
        dirty
        and not questionary.confirm(
            f"Working tree is dirty ({len(dirty)} paths). Deploy anyway?", default=False
        ).unsafe_ask()
    ):
        return
    try:
        _impl(build=True, force=bool(dirty))
    except typer.Exit:
        pass
