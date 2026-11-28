#!/bin/sh
# Install netscan as a command, so you can run:  netscan -sV 192.168.1.10
#
#   sudo ./install.sh                     -> /usr/local/bin/netscan  (works with sudo, e.g. sudo netscan -sS ...)
#   PREFIX="$HOME/.local" ./install.sh    -> ~/.local/bin/netscan    (no root needed)
#
# Remove it again with ./uninstall.sh (same PREFIX). Needs only python3.
set -eu

PREFIX="${PREFIX:-/usr/local}"
SRC="$(cd "$(dirname "$0")" && pwd)"
LIB="$PREFIX/lib/netscan"
BIN="$PREFIX/bin/netscan"

command -v python3 >/dev/null 2>&1 || { echo "error: python3 not found" >&2; exit 1; }
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' \
    || { echo "error: Python 3.9 or newer is required" >&2; exit 1; }

mkdir -p "$LIB" "$PREFIX/bin" 2>/dev/null || {
    echo "error: cannot write to $PREFIX - run with sudo, or use: PREFIX=\"\$HOME/.local\" ./install.sh" >&2
    exit 1
}
rm -rf "$LIB/netscan"
cp -R "$SRC/netscan" "$LIB/netscan"
find "$LIB" -name __pycache__ -prune -exec rm -rf {} + 2>/dev/null || true

cat > "$BIN" <<EOF
#!/usr/bin/env python3
import sys
sys.path.insert(0, "$LIB")
from netscan.cli import main
main()
EOF
chmod 755 "$BIN"

echo "installed: $BIN"
case ":$PATH:" in
    *":$PREFIX/bin:"*) ;;
    *) echo "note: $PREFIX/bin is not on your PATH - add it, e.g.  export PATH=\"$PREFIX/bin:\$PATH\"" ;;
esac
echo "try:  netscan -sV 127.0.0.1"
