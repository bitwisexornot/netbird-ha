<!-- infrastructure_files/README.md | rev 1.1.0 -->

# Native deployment inputs

Use the [build and deployment guide](../docs/BUILD_DEPLOY.md) and [native systemd installer](native/INSTALLER.md) to run NetBird HA on Debian or Ubuntu. Download the selected pinned GitHub sources and build the executable payloads. Start and provision PostgreSQL 17.11 or later through the database host's normal service management before preparing NetBird. [PostgreSQL prerequisites](../docs/ha-parity/stage03-postgresql.md)

For a disposable QEMU lab, start a Combined executable with a private configuration using the local launcher.

```sh
./infrastructure_files/getting-started.sh \
  --binary /lab/artifacts/bin/netbird-server \
  --config /lab/config/server.yaml
```

The configuration file requires mode `0400` or `0600`. It controls the advertised URL, listeners, TLS, external identity verification profile, data directory and stores. See the [Combined configuration types](../combined/cmd/config.go) and the [QEMU smoke fixture](../tests/integration/guest/README.md). Management and Signal also support native standalone deployments. [Standalone Management](../management/README.md) · [Signal flags](../signal/README.md)

When upgrading, back up management and verification configuration, enrollment and signing keys, TLS inputs, databases and the current DNS and edge inventory. Record versions and checksums. Rehearse cutover and restore against disposable copies of existing data. [Upgrade and rollback](../docs/ha-parity/stage07-upgrade.md)
