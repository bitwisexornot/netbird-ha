<!-- infrastructure_files/README.md | rev 1.0.0 -->
<!-- Copyright 2024-2027 Brian Verre, All Rights Reserved. -->

# Native deployment inputs

The current parity baseline runs the combined NetBird server as a local process from a staged native binary and a private configuration file. Use the disposable [QEMU smoke fixture](../tests/integration/guest/README.md) to exercise it. The fixture creates its data directory and credentials, starts the service, seeds an owner through its API and captures evidence.

To start the staged combined server with your own reviewed laboratory configuration, provide its absolute paths:

```sh
./infrastructure_files/getting-started.sh \
  --binary /lab/artifacts/bin/netbird-server \
  --config /lab/config/server.yaml
```

The configuration must be a regular file with mode `0400` or `0600`. It controls the advertised URL, listeners, TLS, identity provider, data directory, stores and secrets. See the [combined server configuration types](../combined/cmd/config.go) and generate a disposable example using the guest fixture. Keep the lab behind its private guest boundary. Use peer-auth keys and TLS according to the selected version and deployment contract.

Management and Signal can also run as native standalone services. Their [Management](../management/README.md) and [Signal](../signal/README.md) guides describe the service flags.

For versioned native installation and systemd activation on Debian 13, use the [installer guide](native/INSTALLER.md). It describes verified local inputs, the gRPC source cache and recovery after an interrupted activation. Follow the [PostgreSQL profile guide](../docs/ha-parity/stage03-postgresql.md) when the deployment uses the separately staged PostgreSQL package.

## Existing deployments

Before the upgrade stage, assemble deployment inputs from an operator-controlled export. Preserve the management and identity configuration, enrollment and signing keys, TLS configuration, database backups and independent auth and event state, and the current DNS and edge inventory. Record source versions and checksums. Preserve ownership and restricted modes for secrets. Keep existing data separate from the disposable parity reference. Use the planned restoration qualification before attempting an existing deployment's migration or enterprise cutover.

The parity baseline includes the community source tree. The edge integration and rollout stages qualify the public dashboard, migration and multi-node failover.
