#!/bin/sh
# install.sh|release_files/install.sh|rev 4.1.0
# Use only the verified source distribution and its protected file profile.
set -eu
case $# in
    2) ;;
    *) echo "Usage: install.sh /absolute/install.json check|dry-run|fetch|inventory|prepare|activate|recover" >&2; exit 2 ;;
esac
case "$1" in
    /*) ;;
    *) echo "Installer profile must be an absolute path" >&2; exit 2 ;;
esac
root=$(CDPATH='' cd -P -- "$(dirname -- "$0")/.." && pwd)
cd "$root/infrastructure_files/native"
exec /usr/bin/python3 -EsB ./install.py --config "$1" "$2"
