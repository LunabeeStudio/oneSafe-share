#!/usr/bin/env bash
# One-shot installer for the `oss` CLI.
#
# Finds a Python >= 3.11 on PATH, (re)creates local-dev/.venv with it,
# upgrades pip (PEP 660 editable installs need pip >= 21.3), installs oss
# in editable mode. Pass --link to symlink `oss` into ~/.local/bin.
#
# Idempotent: re-runs cleanly on an existing venv.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="$SCRIPT_DIR/.venv"
OSS_DIR="$SCRIPT_DIR/oss"

py_ok() {
  "$1" -c "import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)" >/dev/null 2>&1
}

PY=""
for candidate in python3.13 python3.12 python3.11 python3 python; do
  if command -v "$candidate" >/dev/null 2>&1 && py_ok "$candidate"; then
    PY="$(command -v "$candidate")"
    break
  fi
done
if [[ -z "$PY" ]]; then
  echo "ERROR: Python 3.11+ required (brew install python@3.12)." >&2
  exit 1
fi
echo "==> Using $PY ($("$PY" --version 2>&1))"

if [[ -d "$VENV_DIR" ]] && ! py_ok "$VENV_DIR/bin/python"; then
  echo "==> Existing venv uses an older Python — recreating"
  rm -rf "$VENV_DIR"
fi
if [[ ! -d "$VENV_DIR" ]]; then
  echo "==> Creating venv at $VENV_DIR"
  "$PY" -m venv "$VENV_DIR"
fi

echo "==> Upgrading pip"
"$VENV_DIR/bin/python" -m pip install --upgrade --quiet pip
echo "==> Installing oss in editable mode"
"$VENV_DIR/bin/pip" install --quiet -e "$OSS_DIR"

if [[ "${1:-}" == "--link" ]]; then
  mkdir -p "$HOME/.local/bin"
  ln -sf "$SCRIPT_DIR/oss-bin" "$HOME/.local/bin/oss"
  echo "==> Linked ~/.local/bin/oss"
fi

echo ""
echo "Done. Try:"
echo "  $SCRIPT_DIR/oss-bin ping"
echo "  $SCRIPT_DIR/oss-bin            # interactive menu"
