<!-- STAGE07.md|tests/integration/guest/STAGE07.md|rev 1.0.0 -->
<!-- Copyright 2024-2027 Brian Verre, All Rights Reserved. -->

# Upgrade and rollback in QEMU

Use the pinned Debian 13 amd64 image and [QEMU harness](../README.md). Verify the compiled dependency archive and stage PostgreSQL 17.11 and Debian ICU separately. See the [operational upgrade guide](../../../docs/ha-parity/stage07-upgrade.md) for role and backup requirements.

| Staged path | Input |
| --- | --- |
| `bin/netbird-server-legacy`, `bin/netbird-legacy` | Frozen original fork `f1cf7f6b` binaries from the verified dependency archive |
| `bin/netbird-server-stage06` | Stage 06 Combined SHA-256 `f97cf38efde0eae607096ff92297341094a39d8a575942b96bc1b9fe44da93ca` |
| `bin/netbird-server`, `bin/netbird` | Stage 07 Combined and qualified current Linux client |
| `bin/redis-server` | Pinned Redis 8.12.2 from the dependency archive |
| `bin/stage07-proxy-probe` | Host build of `./tests/integration/guest/stage07proxy` using the shared compile budget |
| `packages/`, `geo/` | Pinned PostgreSQL and ICU packages and [geographic fixtures](STAGE05.md) |
| `guest/` | `stage07_upgrade.py`, `stage07_proxy_token.py`, `stage06_edge.py`, `stage06_peer.py`, `stage05_management.py`, `stage04_signal.py`, `stage03.py`, `stage03_lifecycle.py`, `stage02.py`, `stage01.py`, `mesh.py`, and `version_probe.py` |

Build the proxy probe on the host. Use a new evidence directory and reserve space for the staged archive and QEMU overlay.

```sh
go build -p 2 -trimpath -o /absolute/path/to/staged-tree/bin/stage07-proxy-probe ./tests/integration/guest/stage07proxy

python3 tests/integration/qemu/run.py \
  --image /absolute/path/to/debian-13-genericcloud-amd64.qcow2 \
  --image-sha256 003af4aaabaa9d85652a235b56ee2a15c8cfc2eb8f2c933d4d4223358e7e0bf0 \
  --topology tests/integration/qemu/stage07-upgrade.example.json \
  --artifacts /absolute/path/to/staged-tree \
  --output /absolute/path/to/new-evidence-directory --accel auto
```

For the frozen original-fork baseline and backup alone, copy the topology and change its `qualify` argument to `baseline`. That action needs only the original product binaries, Redis, the native proxy probe, the PostgreSQL and ICU packages, and the guest files.

The maintenance path stops the original fork before activating the new PostgreSQL authority and Signal registry. It checks OAuth authorization-code/PKCE, reconnects two enrolled peers using their original profiles, and verifies retained owner PAT, legacy proxy, policy, route and audit state. The compatible replacement uses two private Combined processes in one guest. It replaces a Stage 06 replica with Stage 07 while the other replica serves authenticated requests. It checks Signal readiness, Management transport identity and owner access.

The fixture takes three `pg_dump` archives with the application stopped, then verifies their catalogs and digests. It uses `pg_restore --single-transaction --exit-on-error` to restore into blank databases using the original role names. The original binaries recover with the saved protected configuration and peer profiles. The fixture verifies absence of a committed post-backup API mutation and its audit record and reports the tested recovery time and data-loss window.
