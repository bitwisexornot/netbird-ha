<!-- ISSUER_STATE.md|docs/ISSUER_STATE.md|rev 4.1.0 -->
# Operate enrolled issuer streams

Configure the [new site](COMMISSIONING.md) first. Prepare separate protected JSON profiles for the CLI, Dashboard and each resource reader. Each profile binds the issuer, deployment, organization, audience, epoch, stream, PostgreSQL role, mTLS leaf, private signing key and response verifier. Reject reuse across families. The profile's numeric discriminator is a mandatory field. Do not translate or negotiate protocol versions.

## Reader operation

Use the file paths assigned to the service account. Verify wall time and the committed trust floor before connecting. Enroll an empty stream using its offline role. Use a separate non-root runtime user with a restricted database role for every reader. Confirm the starting checkpoint, initial snapshot and acknowledgment before exposing Management.

```sh
issuer-sync -config /etc/netbranch/readers/cli.json -action probe
issuer-sync -config /etc/netbranch/readers/cli.json -action run
```

Run the second command under supervision. Use `-action ready` to check local readiness. Repeat for the Dashboard and each independently approved resource. Read the [reader implementation](../management/tools/issuer-sync/main.go) for the role requirements on `init`, `enable-sponsors`, `once` and `snapshot`. A sponsor profile is required for every workload grant.

## Withdrawal scope

The CLI assertion carries `peer_sha256`. Compute SHA-256 over the UTF-8 bytes of `netbranch/resource-peer`, one zero byte and the raw 32-byte WireGuard public key. Encode the digest as 64 lowercase hex characters. The authenticated request must prove possession of the same key. A policy heartbeat can cover only a currently delivered map serial. A heartbeat overtaken by a newer map is skipped without advancing a deadline. A race after an offer requires a fresh stream.

A signed generation retirement including rotation, expiration, logout, signer loss or grant loss invalidates only leases committed under that exact token correlation and stream. The issuer follows a peer-bound CLI retirement with a second signed `peer_withdrawn` row immediately after the generation retirement. Its subject and expiration must match the retired generation. The generation event revision identifies the entitlement. The peer event revision equals its own stream cursor. The target is the peer digest. The `group_digest` field carries the retired token correlation and `horizon_ms` carries its positive original expiration. Both rows carry `complete=false`. A receipt for the generation must agree with the peer and subject. Admission need never have occurred. This event cannot disable a later login to the same key.

A separate administrative `peer_withdrawn` row has a null digest field and a zero horizon. It remains a durable peer fence. An unknown administrative peer or an inconsistent tagged pair blocks import. A signer withdrawal targets only its exact key ID digest. The event preserves the signed application scope. The local fence uses the separate signer category so that unrelated sponsored credentials remain valid. Registry and grant notices remain auditable. Their producer emits terminal rows for the affected generations. Only an explicit application suspension or organization disablement stops the whole scope. Resource withdrawal applies to its own proxy scope.

## Startup and publication timing

Before starting any listener, Management requires an exact enrolled site and both live, acknowledged streams in one observation. Bootstrap lock acquisition and schema work have separate limits of 45 seconds and two minutes. After key verification, startup can retry a full readiness check for up to ten seconds so that an in-progress reader transaction can finish. No signed deadline moves.

A fresh, verified human JWT can arrive before its publication checkpoint. With a nonzero `admissionWaitMS`, each process permits up to 16 concurrent read-only publication checks. It checks the expected audience, stream and per-token generation. Waiting ends at the earliest of caller cancellation, JWT expiration, 15 seconds from issuance or 12 seconds from first observation. An explicitly retired, incomplete or mismatched generation fails closed. After a wait, Management verifies the token again and still applies the configured revision budget and all admission checks. The wait creates no user, peer, grant or reservation. Zero disables publication waiting. Preserve the original operation journal on an ambiguous result. Never retry a mutation to resolve an unknown outcome.

For offline operation keep the standalone geolocation update switch disabled and set Combined `server.disableGeoliteUpdate` to `true`. Keep exactly one matching, nonempty pair of `GeoLite2-City_YYYYMMDD.mmdb` and `geonames_YYYYMMDD.db` in its protected data directory. With neither installed, the server starts only if no location posture check exists. Location policy creation requires an installed pair on every arm. Partial, mismatched, symlinked or unreadable installations fail startup. Metrics listen only on IPv4 loopback. Management does not open a second legacy RPC socket.

## Isolation and restoration

Lose the issuer feed and verify both the terminal stream deadline and the Linux packet cutoff. Reconnect only after inspecting the protected checkpoint, writer cursor, signer epoch and pending receipts. Reject regressions, unobserved history and conflicting same-epoch bytes. Without a confirmed witness or with an unfenced old writer, keep promotion closed. A restart must not authorize an earlier peer grant.

A matching signed acknowledgment with a plausible recorded time beyond the reader's current clock allowance keeps the outbox pending. The reader remembers the verified checkpoint, leaves authorization closed, and retries the same operation. A bad operation ID, digest, cursor, nonpositive recorded time or timestamp at or after checkpoint expiry is a permanent disagreement. Check time synchronization on every replica. Do not relax the reader margin or replay an expired authorization.

For a latched history fault, stop the affected reader, compare its signed history and pending operation with the independent writer, confirm the intended stream and external floor and reconcile the original operation before serving. Use the enrolled reader identity with `issuer-sync -config /path/to/the/approved/config.json -action snapshot` under supervision. A partial snapshot retains its operation ID and blocks ordinary polling. Every retained page is validated again. Replaying an accepted prefix compares all event identities, ordering, digests and observation pins against durable state before applying any missing suffix in that page's transaction. On success restart the regular reader and verify `-action ready`. If history differs or a receipt cannot be established, keep the service closed. Never remove the floor or edit a cursor to start a reader.
