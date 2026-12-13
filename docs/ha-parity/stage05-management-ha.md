<!-- stage05-management-ha.md|docs/ha-parity/stage05-management-ha.md|rev 0.85.1 -->
<!-- Copyright 2024-2027 Brian Verre, All Rights Reserved. -->

# Management HA

Enable Management HA with `server.managementHAConfigFile` in Combined YAML or `ManagementHAConfigFile` in standalone JSON. Set the Management store engine to `postgres`. Both entry points load the same protected file before accepting API or peer connections. Configure the same deployment name, explicit datastore encryption key and identity policy on all replicas. Use the same peer-auth signing key on every replica if you enable peer authentication. Distribute a shared protected PostgreSQL Dex store configuration if using the embedded identity provider. Keep the configured issuer URL stable regardless of the replica that accepts a client request.

```yaml
clusterID: production
postgresDSNFile: /etc/netbird/secrets/management-postgres
eventPostgresDSNFile: /etc/netbird/secrets/activity-postgres
redisURLFile: /etc/netbird/secrets/management-redis
# accessLogPostgresDSNFile: /etc/netbird/secrets/access-log-postgres
# networkMapPrimaryDSNFile: /etc/netbird/secrets/map-reader
# networkMapReplicaDSNFile: /etc/netbird/secrets/map-replica
# mcpEnabled: true
# mcpTools: [list_peers]
```

Files require absolute paths, mode 0400 or 0600, and ownership by the running service account or root. The DSN or Redis URL file contains one line. Manage TLS trust for a `rediss://` URL with the service account's normal system CA trust. The Management authority, event database, and embedded Dex database must be separate. Configure Dex with `server.authStore` in Combined or `EmbeddedIdP.Storage` in standalone. Configure a separate cookie encryption key if required for an existing deployment. An opted-in deployment derives a shared cookie encryption key from its datastore key if a cookie key is absent. Separate differently privileged PostgreSQL users may access the main database for network-map reads. An explicitly selected network-map reader must contain the same authority identity, and an optional PostgreSQL replica must follow that authority. Access logs default to the Management primary database. Move a dedicated PostgreSQL access-log DSN from `server.accessLogStore` to `accessLogPostgresDSNFile` in the protected HA file. Use the HA settings for the main and activity DSNs and Redis pool instead of Combined's normal store DSN fields, cache Redis URL file, or legacy environment settings.

The PostgreSQL authority serializes startup and persists a deployment binding to the Redis namespace. The initial replica generates the binding and an identity marker in Redis. A startup interrupted during initial binding can resume against the originally selected endpoints. A later startup rejects a missing or different Redis marker or a mismatched Management authority configuration. New Redis connections also verify the marker. Preserve the marker and Redis single-use state through recovery with persistent storage and a non-evicting cache policy. Deleting the marker or flushing a live Redis database can cause state misses on previously established connections. Treat this as a recovery event and investigate which Redis deployment or backup was restored before starting replicas. Set credentials separately from the endpoint identities so rotations of PostgreSQL and Redis passwords preserve the binding.

With embedded Dex in HA mode, a configured owner seeds the local identity store only when both that store and the Management account store are empty. Put the bcrypt hash in `server.auth.owner.password` in Combined YAML or `EmbeddedIdP.Owner.Hash` in standalone JSON. Subsequent starts preserve the committed owner and password. Use the shared administration API for password and identity connector changes. A configured connector seeds its ID when absent. Any stored connector with that ID takes precedence over replica-local definitions, so supply the same seed configuration on all replicas until initial setup completes. To remove a seeded connector, remove its configuration from all replicas before deleting it through the shared API. Otherwise a future restart can seed it again. Existing shared OAuth clients retain their MFA chains during replica startup. During a rolling upgrade, finish replacing older replicas before rotating shared credentials or editing connector definitions.

Management update wake messages carry a hint only. PostgreSQL contains the committed account network serial and retained update inputs. Each replica rebuilds eligible peer maps from authorized committed state for its connected peers and checks durable stream authority before delivering an update. Authoritative session state also protects disconnect and cleanup. A Redis interruption can temporarily prevent shared login-filter operations, token consumption, or MCP grant operations. It does not turn those operations into unchecked in-memory fallbacks.

Use PostgreSQL's default `READ COMMITTED` isolation for Management and keep replica clocks synchronized. Peer ownership compares session start timestamps across replicas. A lagging clock can delay a legitimate claim until its generation advances past the stored generation. Management checks ownership before writing to an open stream and while an idle or blocked stream remains open. A frame already handed to the transport can reach a client during the check interval. The peer write fence still prevents a previous session from overwriting the replacement session's durable metadata or clearing its connection.

MCP is optional in the HA file. The broker uses the configured policy and borrows the authenticated Redis pool, with deployment-scoped keys. Restart clients' authorization flows when migrating transient state from a single-instance deployment into a new HA namespace.

Management schedules credential renewal at 75% of the guaranteed lifetime, after accounting for up to one second of wire timestamp rounding. Renewal and teardown are bound to the owning peer stream. The refresh tests measure credential generation and queueing. Stream backpressure and the compatibility debouncer can delay delivery. Native coturn and Relay continuity have separate deployment tests.

Allow a draining Management replica to finish its shutdown. The shutdown path waits for the update worker before closing PostgreSQL and Redis resources. Maintain the same cluster identity and binding database across planned failover and restarts. The paired Management fixtures describe the validation performed on the pinned Debian QEMU image.

For the Stage 07 Dex startup checks, compile `./idp/dex` on the host with `go test -c -tags stage07_postgres` and stage the result under `bin/stage07-dex-ha.test`. Stage the native store fixture files and use the [Dex topology](../../tests/integration/qemu/stage07-dex.example.json) with the [Dex suite](../../tests/integration/guest/stage07-dex.example.json) as `suite.json`. The guest creates a dedicated PostgreSQL database, exercises owner bootstrap and password preservation, and checks duplicate seed handling, connector and MFA preservation, and shutdown without a dedicated Dex listener.
