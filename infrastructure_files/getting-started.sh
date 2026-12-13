#!/bin/sh
# infrastructure_files/getting-started.sh | rev 1.0.0
# Copyright 2024-2027 Brian Verre, All Rights Reserved.
set -eu

usage() {
    printf 'Usage: %s --binary PATH --config PATH\n' "$0"
}

fail() {
    printf '%s: %s\n' "$0" "$1" >&2
    exit 2
}

binary=
config=
while [ "$#" -gt 0 ]; do
    case "$1" in
        --help|-h)
            usage
            exit 0 ;;
        --binary)
            [ "$#" -ge 2 ] && [ -z "$binary" ] || fail 'supply one --binary PATH'
            binary=$2
            shift 2 ;;
        --config)
            [ "$#" -ge 2 ] && [ -z "$config" ] || fail 'supply one --config PATH'
            config=$2
            shift 2 ;;
        *) fail 'unsupported argument; see --help' ;;
    esac
done

case "$binary" in
    /*) ;;
    *) fail '--binary requires an absolute path' ;;
esac
case "$config" in
    /*) ;;
    *) fail '--config requires an absolute path' ;;
esac

[ -f "$binary" ] && [ -x "$binary" ] || fail 'staged server binary is missing or is not executable'
[ ! -L "$config" ] && [ -f "$config" ] && [ -r "$config" ] ||
    fail 'configuration must be a readable, regular, non-symlink file'
mode=$(stat -c '%a' -- "$config") || fail 'could not inspect configuration permissions'
case "$mode" in
    400|600) ;;
    *) fail 'configuration permissions must be 0400 or 0600' ;;
esac

exec "$binary" --config "$config"
