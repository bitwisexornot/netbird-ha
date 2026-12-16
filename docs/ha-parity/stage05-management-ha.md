<!-- stage05-management-ha.md|docs/ha-parity/stage05-management-ha.md|rev 4.0.0 -->

# Management HA

Enable Management HA with `server.managementHAConfigFile` in Combined YAML or `ManagementHAConfigFile` in standalone JSON. Set the Management store engine to `postgres`. Both entry points load the same protected file before accepting API or peer connections. Configure the same deployment name, explicit datastore encryption key and identity policy on all replicas. Use the same peer-auth signing key on every replica. Install a reviewed deployment file and [external identity profile](../IDENTITY_TRUST.md). Keep the configured issuer URL stable regardless of the replica that accepts a client request.

```yaml
clusterID: production
postgresDSNFile: /etc/netbird-ha/secrets/management-postgres
eventPostgresDSNFile: /etc/netbird-ha/secrets/activity-postgres
redisURLFile: /etc/netbird-ha/secrets/management-redis
# accessLogPostgresDSNFile: /etc/netbird-ha/secrets/access-log-postgres
# networkMapPrimaryDSNFile: /etc/netbird-ha/secrets/map-reader
# networkMapReplicaDSNFile: /etc/netbird-ha/secrets/map-replica
# mcpConfigFile: /etc/netbird-ha/secrets/mcp.json
```

Use absolute paths to regular files, mode 0400 or 0600, owned by the service account or root. Each DSN or Redis URL file contains a single line. Use separate PostgreSQL databases and roles for Management and activity events. Set the server certificate name and trusted CA on each remote PostgreSQL connection. Use an authenticated `rediss://` endpoint with a trusted certificate and an isolated Redis database. Retain the shared CA files outside release directories. See [PostgreSQL prerequisites](stage03-postgresql.md).

The PostgreSQL authority serializes startup and persists a deployment binding to the Redis namespace. The initial replica generates the binding and an identity marker in Redis. A startup interrupted during initial binding can resume against the originally selected endpoints. A later startup rejects a missing or different Redis marker or a mismatched Management authority configuration. New Redis connections also verify the marker. Preserve the marker and Redis single-use state through recovery with persistent storage and a non-evicting cache policy. Deleting the marker or flushing a live Redis database can cause state misses on previously established connections. Treat this as a recovery event and investigate which Redis deployment or backup was restored before starting replicas. Set credentials separately from the endpoint identities so rotations of PostgreSQL and Redis passwords preserve the binding.

Management update wake messages carry a hint only. PostgreSQL contains the committed account network serial and retained update inputs. Each replica rebuilds eligible peer maps from authorized committed state for its connected peers and checks durable stream authority before delivering an update. Authoritative session state also protects disconnect and cleanup. A Redis interruption can temporarily prevent shared login-filter operations, token consumption, or MCP grant operations. It does not turn those operations into unchecked in-memory fallbacks.

Use PostgreSQL's default `READ COMMITTED` isolation for Management and keep replica clocks synchronized. Peer ownership compares session start timestamps across replicas. A lagging clock can delay a legitimate claim until its generation advances past the stored generation. Management checks ownership before writing to an open stream and while an idle or blocked stream remains open. A frame already handed to the transport can reach a client during the check interval. The peer write fence still prevents a previous session from overwriting the replacement session's durable metadata or clearing its connection.

Combined refuses `server.store.dsn`, `server.store.file`, `server.activityStore`, `server.accessLogStore` and `server.cacheRedisURLFile` overrides in HA mode. Optional MCP configuration belongs in its own protected file. Keep MCP closed until separately commissioned.

Management schedules credential renewal at 75% of the guaranteed lifetime, after accounting for up to one second of wire timestamp rounding. Renewal and teardown are bound to the owning peer stream. The refresh tests measure credential generation and queueing. Stream backpressure and the compatibility debouncer can delay delivery. Native coturn and Relay continuity have separate deployment tests.

Allow a draining Management replica to finish its shutdown. The shutdown path waits for the update worker before closing PostgreSQL and Redis resources. Maintain the same cluster identity and binding database across planned failover and restarts. The paired Management fixtures describe the validation performed on the pinned Debian QEMU image.
