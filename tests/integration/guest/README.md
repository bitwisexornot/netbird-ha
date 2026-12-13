<!-- tests/integration/guest/README.md | rev 1.0.0 -->
<!-- Copyright 2024-2027 Brian Verre, All Rights Reserved. -->
# Stage 01 guest evidence

For dependency and native installer qualification, see [Stage 03 QEMU fixtures](STAGE03.md).

Run these commands through [`../qemu`](../qemu) in disposable Debian 13 QEMU guests. They require Python 3.13, a root-owned guest marker created by the harness, and root inside the guest. The product smoke also needs a kernel providing `/dev/net/tun` and native Management/Signal and client binaries compiled on the host from the same fork revision.

## Harness self-check

Stage this directory as `guest/` and run `sudo python3 guest/stage01.py self-check`. The self-check verifies guest identity, an actual HTTP readiness transition, rejection of HTTP 503 with a bounded deadline, process and temporary state cleanup, and redacted evidence after a generated canary reaches a private fixture log. It reports fixture behavior only.

## Legacy single-node smoke

Stage the host-built `./client` and `./combined` outputs as `bin/netbird` and `bin/netbird-server`. Stage [`smoke.example.json`](smoke.example.json) as `smoke.json` at the staged artifact root, beside `guest/` and `bin/`. The executable paths in the JSON are relative to the configuration file. Avoid forwarding its localhost application ports out of the guest. The combined binary also exposes guest-local services for embedded metrics, Relay and STUN.

Copy `GeoLite2-City_20240305.mmdb` and `geonames_20240305.db` from `management/server/testdata/` to `geo/` beside `smoke.json`. The fixture verifies both repository test assets before copying them into the private server data directory. The old server can then start without downloading missing geographical datasets.

Run `sudo python3 guest/stage01.py smoke --config smoke.json` with a 240-second action timeout. The fixture uses the combined legacy server with disposable SQLite and embedded authentication. It verifies the real instance and OIDC endpoints, initializes an owner, confirms that duplicate setup is rejected, authenticates through an authorization-code flow with PKCE, and uses the supported API to create a one-use setup key. The native client reads the key from a private file and must show Management and Signal connected in JSON status. The Management REST API must show the enrolled peer online at its assigned VPN address. A private client mount namespace and the disposable guest isolate the run's client state.

Every run produces bounded JSON evidence and a nonzero result upon failure. The fixture discards raw logs, credentials, config and state. The smoke deliberately leaves routing, DNS and firewall qualification to their own guest cases. PostgreSQL, Redis, TURN, inter-peer traffic and HA failover need separate native QEMU scenarios.

## Optional package version probes

Stage [`versions.example.json`](versions.example.json) as `versions.json` and provide the corresponding pinned executables and Debian packages. Add locally staged `.deb` dependencies to its `runtime_packages` list when the cloud image lacks their shared libraries. Run `sudo python3 guest/version_probe.py --config versions.json`. The probe extracts the PostgreSQL payload and optional runtime packages to temporary state and executes version commands as `nobody`. It reports each package separately. This checks executable loading and reported versions. Service start, protocol behavior and package activation have separate gates.
