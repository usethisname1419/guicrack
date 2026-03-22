#!/usr/bin/env bash
# Install guicrack to PATH. Run from this directory.
set -euo pipefail

INSTALL_USER=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --user)
      INSTALL_USER=1
      shift
      ;;
    -h | --help)
      cat <<'EOF'
Usage:
  sudo ./install.sh              System install: /usr/local/lib/guicrack + /usr/local/bin/guicrack
  ./install.sh --user            User install:   ~/.local/share/guicrack + ~/.local/bin/guicrack

Then run: guicrack
(For --user, ensure ~/.local/bin is on PATH.)

Captures: next to the app if writable, else ~/.local/share/guicrack/captures (or $XDG_DATA_HOME).
Override: export GUICRACK_CAPTURES=/path/to/captures
EOF
      exit 0
      ;;
    *)
      echo "Unknown option: $1 (try --help)" >&2
      exit 1
      ;;
  esac
done

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ "$INSTALL_USER" -eq 1 ]]; then
  if [[ "$(id -u)" -eq 0 ]]; then
    echo "Do not use sudo with --user (files would go in root's home)." >&2
    exit 1
  fi
  APPDIR="${HOME}/.local/share/guicrack"
  BINDIR="${HOME}/.local/bin"
else
  if [[ "$(id -u)" -ne 0 ]]; then
    echo "System install requires root. Run: sudo $0" >&2
    echo "Or use: $0 --user" >&2
    exit 1
  fi
  APPDIR="/usr/local/lib/guicrack"
  BINDIR="/usr/local/bin"
fi

mkdir -p "$APPDIR"
install -m644 "$HERE/backend.py" "$HERE/gui.py" "$APPDIR/"

mkdir -p "$BINDIR"
cat >"$BINDIR/guicrack" <<EOF
#!/usr/bin/env bash
export GUICRACK_HOME="$APPDIR"
exec python3 "$APPDIR/gui.py" "\$@"
EOF
chmod 755 "$BINDIR/guicrack"

echo "Installed: $BINDIR/guicrack"
echo "App files: $APPDIR"
if [[ "$INSTALL_USER" -eq 1 ]]; then
  case ":${PATH}:" in
    *":${HOME}/.local/bin:"*) ;;
    *)
      echo "Add to PATH if needed: export PATH=\"\$HOME/.local/bin:\$PATH\""
      ;;
  esac
fi
