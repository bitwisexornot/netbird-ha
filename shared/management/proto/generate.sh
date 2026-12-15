#!/usr/bin/env bash
# generate.sh|shared/management/proto/generate.sh|rev 2.0.0
set -euo pipefail

# The private RPC replacement is independent of the management service.
# Supply an already reviewed, immutable Linux amd64 tool directory.
if [[ $# -ne 2 || "$1" != /* || ( "$2" != --all && "$2" != --proxy-only ) ]]; then
    echo 'usage: generate.sh /absolute/protobuf-toolchain --proxy-only|--all' >&2
    exit 2
fi
tools="$(realpath -e -- "$1")"
(
    cd "$tools/bin"
    sha256sum --check --strict - <<'PIN'
3d6aef252f3851bdee5a7e7a2c8c927d4980e014d8ac0f18c8ba2d6f084a0504  protoc
7ced22bdc9dc30793b712dbffc31181e0fa9a992415d9006dc7232956fce8b99  protoc-gen-go
3c7f1d5361b0562a3c516010ee17ae9b8cf0e6ee41fb9fa9c2557931dea553f9  protoc-gen-go-grpc
PIN
)
cd "$(dirname "$(realpath "$0")")"
inputs=(proxy_service.proto)
if [[ "$2" == --all ]]; then
    inputs+=(management.proto)
fi
"$tools/bin/protoc" -I . -I "$tools/include" \
    --plugin="protoc-gen-go=$tools/bin/protoc-gen-go" \
    --plugin="protoc-gen-go-grpc=$tools/bin/protoc-gen-go-grpc" \
    --go_out=paths=source_relative:. --go-grpc_out=paths=source_relative:. "${inputs[@]}"
