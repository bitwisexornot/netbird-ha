#!/bin/bash
# build.sh|infrastructure_files/native/build.sh|rev 4.2.0
# Build on an amd64 host. Do not run guest tests or launch services here.
set -euo pipefail
if [[ $# != 1 || $1 != /* || $1 == / || -e $1 || -L $1 ]]; then
  echo 'Usage: build.sh /absolute/new-artifact-directory' >&2
  exit 2
fi
out=$1
umask 077
cd -- "$(dirname -- "$0")/../.."
test "$(go env GOOS)/$(go env GOARCH)" = linux/amd64
test "$(go env GOVERSION)" = go1.26.10
mkdir -m 0700 -- "$out"
mkdir "$out/bin"
build_program() {
  local binary=$1 package=$2
  CGO_ENABLED=1 CGO_CFLAGS='-O2 -g0' CGO_CXXFLAGS='-O2 -g0' CGO_LDFLAGS='-O2 -g0' \
    go build -mod=readonly -trimpath -buildvcs=false -p 8 \
    -ldflags='-s -w -X github.com/bitwisexornot/netbranch/version.version=4.2.0' \
    -o "$out/bin/$binary" "./$package"
}
build_program netbranch-server combined
build_program netbranch client
build_program netbranch-management management
build_program netbranch-signal signal
build_program netbranch-relay relay
build_program netbranch-proxy proxy/cmd/proxy
build_program netbranch-roster proxy/cmd/roster
build_program netbranch-commission management/tools/commission
build_program portalguard infrastructure_files/native/dashboard/portalguard
for tool in authority-maintain issuer-sync mcp-bridge mcp-observer credential-agent credential-gateway; do
  build_program "$tool" "management/tools/$tool"
done
for tool in resource-client resource-status; do
  build_program "$tool" "proxy/cmd/$tool"
done
(cd "$out"; sha256sum bin/* > SHA256SUMS)
go version -m "$out"/bin/* > "$out/BUILD.txt"
