# Privileged tests

Some tests in this repo need `root` or mutate host network state: they create
TUN/WireGuard interfaces, open netlink/raw sockets, or shell
out to `ip`/`iptables`/`nft`/`ifconfig`/`route`. Running them on a developer
machine would require `sudo` and could leave stray interfaces or routes behind.

These tests are gated behind the **`privileged` build tag** so the default test
run is host-safe.

## Running tests

Build the intended test executable on the host with `go test -c` and place
it into a full-system QEMU guest. Use the tagged executable for WireGuard,
firewall and route tests. The guest's case should invoke the host-built executable
with the privileges and fixture network it needs. Preserve the package
working directory or copy the test's relative fixtures with it.

```sh
CGO_CFLAGS=-O1 CGO_CXXFLAGS=-O1 go test -c -p 8 -mod=readonly \
  -tags 'devcert privileged' -o /lab/artifacts/bin/netbranch-nftables.test \
  ./client/firewall/nftables
```

Place `run_go_suite.py` and `stage01.py` under `guest/` in the artifacts tree.
A suite manifest relative to that tree can contain the following case:

```json
[{"name":"nftables","binary":"bin/netbranch-nftables.test","timeout":120}]
```

With the example saved as `suite.json`, add this action to the topology,
using the selected guest's name:

```json
{"node":"lab","command":["sudo","-n","python3","guest/run_go_suite.py","suite.json"],"timeout_seconds":150}
```

Run via the checked-in [QEMU runner](../tests/integration/qemu/run.py) or

```sh
make test-privileged QEMU_IMAGE=/lab/debian13.qcow2 QEMU_IMAGE_SHA256=LOCKED_SHA256 \
  QEMU_TOPOLOGY=/lab/privileged-cases.json QEMU_ARTIFACTS=/lab/artifacts \
  QEMU_OUTPUT=/lab/new-privileged-evidence
```

Supply the actual locked image digest and case file. Keep privileged suites
inside their isolated guest. Run ordinary packages through the same guest
runner, using the `devcert` build tag when the package requires it. See the
[contribution guide](../CONTRIBUTING.md) for image and evidence procedures.

## Adding a privileged test

A test is privileged if it does any of:

- creates a real interface via `iface.NewWGIFace(...).Create()`,
- opens a netlink or raw socket that hard-fails without `CAP_NET_ADMIN`,
- shells out to `ip`, `iptables`, `nft`, `ifconfig`, or `route` to change state.

Add the tag to the **top** of the file, combined with any existing platform
constraint:

```go
//go:build privileged && linux

package foo
```

If a file mixes privileged and pure-logic tests, **split it**: keep the pure
tests (and any shared data — type/var declarations, table-driven `testCases`,
helper interfaces) in an untagged file, and move the privileged tests into a
`*_privileged_test.go` file with the tag. Shared declarations must stay untagged,
otherwise the unprivileged files in the package will not compile.

Always verify both build modes compile on every target platform:

```bash
go vet -tags devcert ./...
go vet -tags 'devcert privileged' ./...
```

## Evidence review

Record each executable's source revision, build tags, artifact digest and guest
test command together with the resulting evidence.
