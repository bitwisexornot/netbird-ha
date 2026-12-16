# Contributing to NetBranch

Use the [NetBranch fork](https://github.com/bitwisexornot/netbranch) for fork changes. NetBranch's upstream project maintains its own contribution and review process. Report upstream issues through that project.

## Code of conduct

This project and everyone participating in it are governed by the [Code of Conduct](CODE_OF_CONDUCT.md). By participating, you are expected to uphold it. Report unacceptable behavior to community@netbranch.io.

## Repository layout

| Path | Responsibility |
| --- | --- |
| `client/` | Agent, CLI, daemon IPC and desktop client |
| `management/` | REST and gRPC control plane, stores, account and policy management |
| `signal/` | Peer registration and exchange |
| `relay/` and `stun/` | Relay transport and address discovery |
| `combined/` | Combined service composition |
| `proxy/` | Identity-aware reverse proxy |
| `shared/` | Shared gRPC and HTTP contracts, clients and common helpers |
| `infrastructure_files/` and `release_files/` | Deployment and packaging integration |
| `tests/integration/` | Fork's HA test coverage and native guest fixtures |

## Build and generate

Use the toolchain named in `go.mod`, the system's compiler and an ABI compatible with the target. Follow the [native build guide](docs/BUILD_DEPLOY.md) to download the locked GitHub sources and compile production C, C++ and CGO at `-O2`. Use `-O1` for the named QEMU test fixtures below. Share a maximum of eight simultaneous build jobs.

Build the Combined and client smoke artifacts on the host into a guest input directory.

```sh
mkdir -p smoke-artifacts/bin
CGO_ENABLED=1 CC=gcc CGO_CFLAGS=-O1 CGO_CXXFLAGS=-O1 \
  go build -p 8 -mod=readonly -o smoke-artifacts/bin/netbranch-server ./combined
CGO_ENABLED=0 go build -p 8 -mod=readonly -o smoke-artifacts/bin/netbranch ./client
```

Use the recorded compiler paths and flags for qualified builds. For a protocol change, edit the `.proto` or OpenAPI source and invoke its repository generator with the pinned versions. Preserve original generator headers and check the resulting diff.

## Run tests in QEMU

Use Debian 13 Trixie amd64 as the required execution environment. Record the exact image release and SHA-256 from the official image manifest, the guest kernel, the QEMU version and acceleration, and the hashes of the guest binaries. Provision the host with Python 3, QEMU system x86_64, `qemu-img`, OpenSSH client tools, and `cloud-localds` or `xorriso`. The base image must support cloud-init, SSH and Python 3. The combined smoke also needs the guest TUN device.

Prepare the guest fixture from the repository root and run the harness self-check.

```sh
mkdir -p smoke-artifacts/guest
cp tests/integration/guest/stage01.py smoke-artifacts/guest/
python3 tests/integration/qemu/run.py \
  --image /verified/debian-13-genericcloud-amd64.qcow2 \
  --image-sha256 REPLACE_WITH_LOCKED_IMAGE_SHA256 \
  --topology tests/integration/qemu/self-check.example.json \
  --artifacts smoke-artifacts \
  --output /new/self-check-evidence
```

Replace the image, digest and evidence paths with their real values before running. The runner creates disposable guests, consumes local guest artifacts and writes evidence into a new output directory. Use the checked-in [guest fixture instructions](tests/integration/guest/README.md) for the combined smoke and its file-backed configuration. The smoke validates a single-node native loopback deployment. Use the other guest fixtures for cross-replica HA, external PostgreSQL and Redis, public edge routing, and rolling upgrades.

Run project test executables inside these guests. For a unit package with no fixture setup, it is permissible to compile the test binary on the host and give it to the guest runner. Record GitHub's static metadata checks and QEMU results in separate evidence rows. Reviewers schedule project tests by invoking the QEMU entry point on a reviewer-controlled host.

## Native packaging

The GoReleaser definitions retain local native builds, archives and package
recipes. Build a local release snapshot with one GoReleaser build job at a time and up to eight Go compiler jobs. Use the
matching native operating system and SDK for Wails GUI packaging. The desktop
frontend uses the pnpm version and frozen lockfile in `client/ui/frontend`.

Run the native core package build with production compiler flags.

```sh
GOFLAGS='-p=8 -mod=readonly' CGO_CFLAGS=-O2 CGO_CXXFLAGS=-O2 \
  goreleaser release --snapshot --clean --parallelism 1 --config .goreleaser.yaml
```

## Pull requests

- Open a focused draft in this fork with its verified destination branch.
- Preserve prerequisite branches while reviewed successors depend on them. Record the actual base and head.
- Use the change summary as the PR body. Include exact source and build inputs, substantive changes, compatibility, evidence for each result, and outstanding limitations.
- Review the [workflow controls](.github/WORKFLOWS.md) before pushing. Preserve upstream notices and review the [Contributor License Agreement](CONTRIBUTOR_LICENSE_AGREEMENT.md) that accompanied the upstream work.
