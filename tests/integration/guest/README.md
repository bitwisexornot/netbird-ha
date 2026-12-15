<!-- tests/integration/guest/README.md | rev 1.0.0 -->
# Guest smoke checks and version evidence

For dependency and native installer qualification, see [Native installer fixtures](STAGE03.md).

Run these commands through [`../qemu`](../qemu) in disposable Debian 13 QEMU guests. They require Python 3.13, a root-owned guest marker created by the harness, and root inside the guest. The product smoke also needs a kernel providing `/dev/net/tun` and native Management/Signal and client binaries compiled on the host from the same fork revision.

## Harness self-check

Copy this directory as `guest/` and run `sudo python3 guest/stage01.py self-check`. The self-check verifies guest identity, an actual HTTP readiness transition, rejection of HTTP 503 with a bounded deadline, process and temporary state cleanup, and redacted evidence after a generated canary reaches a private fixture log. It reports fixture behavior only.

## Current identity and installer coverage

Use the revision fixtures with an isolated PostgreSQL cluster, a synthetic issuer and an explicitly approved principal. Provision the database and issuer first, apply the migration and only then run the admission and upgrade checks. The historical numbered suites and their original records describe older branches. Scenarios that required a local identity service, setup tokens or an authorization-code login stop with a diagnostic. Retained helpers are shared by the current guest fixtures. Do not report the older suites as passing against this fork.

## Optional package version probes

Copy [`versions.example.json`](versions.example.json) as `versions.json` and provide the corresponding pinned executables and Debian packages. Add local `.deb` dependencies to its `runtime_packages` list when the cloud image lacks their shared libraries. Run `sudo python3 guest/version_probe.py --config versions.json`. The probe extracts the PostgreSQL payload and optional runtime packages to temporary state and executes version commands as `nobody`. It reports each package separately. This checks executable loading and reported versions. Service start, protocol behavior and package activation have separate gates.
