#!/bin/sh
# Remove the netscan command installed by install.sh (use the same PREFIX you installed with).
set -eu
PREFIX="${PREFIX:-/usr/local}"
rm -f "$PREFIX/bin/netscan"
rm -rf "$PREFIX/lib/netscan"
echo "removed netscan from $PREFIX"
