#!/bin/bash
# go-tests.sh|docs/qemu/go-tests.sh|rev 4.2.0
# Build and verify the isolated lab tests. Never execute test code on the host.
set -euo pipefail
umask 077
fail() { printf '%s\n' "$*" >&2; exit 1; }
[[ $# == 3 && $2 == /* && $3 == /* ]] ||
    fail "usage: $0 build|verify /absolute/path/to/go /absolute/output-directory"
mode=$1
compiler=$2
out=$(realpath -e -- "$3")
cd "$(dirname "$(realpath -e -- "$0")")/../.."
[[ $out != "$PWD" && $out != "$PWD/"* && -d $out && -O $out ]] ||
    fail 'Use an owned directory outside the source tree'
pin=$(awk '$1 == "toolchain" {print $2}' go.mod)
module=$(awk '$1 == "module" {print $2}' go.mod)
[[ $pin == go1.26.10 && $module == github.com/bitwisexornot/netbranch ]] || fail 'Unexpected module or compiler pin'
[[ $("$compiler" version) == "go version $pin linux/amd64" ]] || fail 'Wrong Go toolchain'
suites=(stream-recovery proof roundtrip sshserver workload)
packages=(shared/management/client client/internal proxy/internal/roundtrip client/ssh/server management/server/workload)
case $mode in
    build)
        [[ -z $(find "$out" -mindepth 1 -maxdepth 1 -print -quit) ]] || fail 'Build directory must be empty'
        [[ $("$compiler" env CGO_ENABLED) == 1 ]] || fail 'The native build requires CGO'
        "$compiler" mod verify
        for i in "${!suites[@]}"; do
            CGO_CFLAGS='-O2 -g0' CGO_CXXFLAGS='-O2 -g0' CGO_LDFLAGS='-O2 -g0' \
                "$compiler" test -c -p 7 -mod=readonly -trimpath -buildvcs=false -ldflags='-s -w' \
                -o "$out/${suites[i]}.test" "./${packages[i]}"
        done ;;
    verify) ;;
    *) fail 'Expected build or verify' ;;
esac
cd "$out"
manifest=$(mktemp)
trap 'rm -f -- "$manifest"' EXIT
for i in "${!suites[@]}"; do
    file=${suites[i]}.test
    [[ -f $file && ! -L $file && -x $file ]] || fail "Invalid $file"
    info=$("$compiler" version -m "$file")
    [[ ${info%%$'\n'*} == "$file: $pin" ]] || fail "Wrong version for $file"
    grep -Fxq $'\tpath\t'"$module/${packages[i]}.test" <<<"$info" || fail "Unexpected package for $file"
    for flag in GOOS=linux GOARCH=amd64 CGO_ENABLED=1 -trimpath=true; do
        grep -Fxq $'\tbuild\t'"$flag" <<<"$info" || fail "Missing $flag for $file"
    done
    sha256sum -- "$file" >>"$manifest"
done
if [[ $mode == build ]]; then
    (set -C; cat "$manifest" >SHA256SUMS)
fi
[[ -f SHA256SUMS && ! -L SHA256SUMS ]] && cmp -s "$manifest" SHA256SUMS ||
    fail 'Unexpected executable hash, name, count or ordering'
sha256sum --strict -c SHA256SUMS
sha256sum SHA256SUMS
