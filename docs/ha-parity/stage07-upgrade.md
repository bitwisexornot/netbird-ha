<!-- stage07-upgrade.md|docs/ha-parity/stage07-upgrade.md|rev 0.85.1 -->

# Historical cutover and recovery

This document records a retired migration rehearsal. Its identity, credential and mixed-client procedures do not apply to 3.0.0. For a current deployment follow the [native installer](../../infrastructure_files/native/INSTALLER.md) and the [Signal HA guide](stage04-signal-configuration.md). Start a fresh namespace with mandatory signed peer credentials. Never route an uncredentialed client to the new cluster.

The frozen legacy fork is `f1cf7f6b9d91ffd17aeb83f81ee61c351cd88442`. The current fork uses NetBranch `v0.85.1` with native deployment, PostgreSQL-backed Management authority and a separately configured Signal namespace. Plan a maintenance cutover between those generations. Existing accounts, peer keys, policy, routes, Dex identity and audit rows are persistent data. Legacy Redis lease, peer registry, login-filter and notification keys belong to the old protocol generation. Allocate a fresh target namespace and keep the old Redis deployment available for rollback.

For updates within the current protocol generation, consider a rolling replacement only after checking the participating versions' schema, Redis binding, Relay and Signal authentication, and Management transport identity. Drain one replica, upgrade it, verify the issuer and backend readiness, and reconnect an enrolled peer before moving the next replica. Same-version initial setup and committed state must remain shared. A rolling deployment is unsuitable when the versions advertise different Management RPC keys or use incompatible Signal ownership or signing policies. [Management authority](stage05-management-ha.md) · [Signal configuration](stage04-signal-configuration.md) · [Edge cutover](stage06-edge.md#management-transport-identity-and-cutover)

## Translate legacy deployment inputs

Use the immutable legacy configuration and live file and database inventory as the source. The original Compose template names some settings differently from the old parsers. Read the actual effective configuration before recording values. Write new protected profiles and secret files using the current schemas. The target's runtime selection comes from these files.

| Legacy input | Target disposition |
| --- | --- |
| `NB_HA_ENABLED`, legacy `HA.Enabled`, Signal `--ha-enabled` | Select `server.managementHAConfigFile` and `server.signalHAConfigFile` in Combined, or the separate protected entry points in standalone. Remove the old selections from the service launch profile. |
| `NB_HA_REDIS_ADDRESS` and `NB_HA_REDIS_PASSWORD` | Put the Management endpoint, ACL user, password and database in the protected `redisURLFile`. Put the Signal endpoint and ACL user in the Signal profile and the password in `redisPasswordFile`. Configure server-name and CA verification for TLS. |
| `NB_REDIS_DB` or `NB_HA_REDIS_DB` | Choose an explicit Management URL database and a distinct cluster namespace. Signal uses Redis database zero with a fresh namespace. Verify the value in the actual old service since some legacy parsers ignored database overrides. |
| Legacy Redis timeouts and pool sizes | Use the current Management pool defaults and the bounded Signal `timeout`. Select the `leaseTTL` deliberately from the deployment's failure tolerance. Previous flags and key prefixes do not carry forward as Redis keys. |
| `NB_SIGNAL_PEER_TTL`, heartbeat, registry and channel settings | Use the current Signal lease contract, `namespace`, signing key and peer verification policy. The target manages renewal internally. Choose a distinct `instanceID` for each running process. |
| `NB_MGMT_PEERS_REGISTRY_KEY`, account-channel, lock, login-filter and ephemeral keys and timings | PostgreSQL now owns peer and account authority. Management treats Redis wakeups as hints and keeps admission and transient claims within the `clusterID` binding. Start a separate target key namespace. |
| Legacy PostgreSQL host, port, database and credentials | Keep each data store's verified endpoint and role or restore its backup to a prepared endpoint. Reference Management and event DSNs through protected files. Configure shared PostgreSQL Dex with `server.authStore` or `EmbeddedIdP.Storage`. Restore a dedicated access-log store if one was configured. |
| Legacy origins, listener ports, and Relay or TURN values | Keep the issuer and client-visible URLs stable over the cutover. Configure the native edge routes, explicit private listeners and trust rules, protected Relay authentication, and separate coturn credential settings. Review the compatibility listeners before opening traffic. |
| Legacy Dashboard image and application overrides | Use the pinned static export and file-backed public settings. Keep browser OAuth clients public and keep secret-bearing inputs with Management or the identity provider. |

Prepare and start PostgreSQL 17.11 or later independently of NetBranch. Use the installer and service profile checks with the actual target inputs. Store DSNs, credentials and signing keys in protected paths with the required ownership and modes. Do not place per-process configuration, secrets or database state under the versioned binary tree. [Installer](../../infrastructure_files/native/INSTALLER.md) · [PostgreSQL prerequisites](stage03-postgresql.md) · [TURN](../../infrastructure_files/native/TURN.md) · [Dashboard](../../infrastructure_files/native/dashboard/README.md)

## Back up and verify one consistent checkpoint

1. Record the active generation, binary digests, effective service definitions, protected profiles, resolved file references, issuer and PostgreSQL database identities. Copy the exact files and Linux ownership and modes to a protected checkpoint. Include peer state if the client hosts are in the migration scope. Retain the original datastore encryption key and the embedded IdP signing and cookie material or their persisted inputs.
2. Remove the writable Management endpoints from traffic and stop every writer. Coordinate with Signal, Relay and any audit writer. Record the last operator-visible policy, route, peer and audit checkpoints. Quiescing writers makes the independent database backups one logical recovery point.
3. Back up Management, Dex and activity separately. Include any separate reverse-proxy access log authority. Capture PostgreSQL roles and the grants used to provision them. Protect the database backups as credentials. Use a deployment-specific backup method and capture the Redis state used by an already active HA deployment. Before starting replicas after a restore, restore the corresponding PostgreSQL authority binding and matching Redis marker and state together. Preserve the configured PostgreSQL endpoint identities recorded in that binding, including the host, port and database names for Dex, activity and a dedicated access-log database. A private DNS alias can preserve the configured identity when moving to a different host. A legacy-to-new cutover uses a new target binding and retains the old Redis generation for legacy recovery.
4. Verify each backup's size, checksum and contents. A listing alone establishes readable metadata. Restore to empty disposable validation databases and query markers in each authority to verify usable backups. Restore the original owner, object grants and service identities before starting readers or writers.

For example, with `pg_service.conf` entries already set for protected connections, use a private backup directory and custom-format archives.

```sh
umask 077
pg_dump --format=custom --file=main.dump 'service=netbranch_backup_main'
pg_dump --format=custom --file=dex.dump 'service=netbranch_backup_dex'
pg_dump --format=custom --file=events.dump 'service=netbranch_backup_events'
sha256sum main.dump dex.dump events.dump > SHA256SUMS
sha256sum --check SHA256SUMS
pg_restore --list main.dump
pg_restore --list dex.dump
pg_restore --list events.dump
```

Use `pg_restore --exit-on-error --single-transaction --dbname='service=netbranch_restore_main' main.dump` with an empty, correctly provisioned database. Repeat for the Dex and event databases with their own service entries. Check archive hashes again immediately before a restore and test the restored service roles through their normal connections.

## Cut over or roll back

1. Keep the old binaries and the verified checkpoint while preparing the target. Keep the edge out of service and start only the authority needed to run Management startup migrations. Let that instance establish the intended target deployment binding before starting more replicas. Confirm an authenticated API read, unchanged owner and peer identifiers, a policy and route read, visible audit history, and normal connections from previously registered peers.
2. Use the original credentials to verify compatibility before issuing replacements. NetBranch preserves existing credential hashes and transport identities where the version contract supports them. Verify the scope of a tenant credential with its intended account. Rotate credentials after all reachable Management replicas accept the target format. Keep any required original credentials under the original rollback policy. [Proxy token compatibility](stage05-proxy-tokens.md)
3. Add the target replicas and edge routes in a controlled order. Verify live peer traffic, committed update delivery and the expected public issuer from client networks. Record the time authority was stopped, the snapshot point, the first healthy API and the first restored peer traffic.
4. If migration fails after any schema or persisted-state change, stop the candidate, move traffic away and restore the verified old checkpoint to a clean data authority. Install its original binary and protected service profiles, including configuration files outside the binary generation. Restore the matching Redis generation when applicable. Start the original writers and check the same state and traffic markers before reopening access. A binary pointer change cannot reverse database schema or replace stable service profiles. Do not run the old binary against the migrated data unless that specific compatibility was established.

Report recovery time from the tested restore start through authenticated restore validation. In the guest rehearsal, that interval includes peer reconnection, proxy-token acceptance, database checks and verification of the checkpoint boundary. Report the recovery point relative to the durable checkpoint and the exact post-checkpoint observations that the restored state discarded. Treat those measurements as results of the recorded QEMU workload. Record credentials, application stores, files and any optional external authorities that were outside the test.
