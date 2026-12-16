<!-- README.md|client/internal/leaseguard/README.md|rev 4.1.0 -->
# Short-lived policy for direct Linux peers

This optional generation-two capability is for a controlled trial. The site must already require online policy enforcement. Omitting `endpointPolicy` keeps that generation's interface-wide timeout. It does not produce installation receipts.

## Enrollment

1. Inventory both Management arms and all peers in scope. Require matching builds, Linux kernel WireGuard, nftables with timed sets and wall-clock expressions, a working firewall, a protected network namespace and a trustworthy clock. A single privileged owner must control the device, routes and policy tables. Reserve the `netbranch_lease_` table prefix. Never let another firewall manager flush these tables.
2. Restrict this deployment to direct host peers. Each remote key can have one or two unique host addresses (`/32` or `/128`). Limit one map to 4,096 peers. A routed prefix, legacy implicit firewall policy, unsupported device or ambiguous key binding closes access. Transit traffic is always denied. Windows, Android and userspace networking have no qualified equivalent and cannot participate.
3. Fence writes and stop both Management arms. Apply [endpoint_policy.sql](../../../management/server/authority/endpoint_policy.sql) once as the schema owner on the active writer in the approved Management schema. Grant only `SELECT, INSERT, UPDATE` on `authority_endpoint_current` to the Management runtime role. Keep deletion, ownership, DDL and schema creation out of that role. Keep this table and all projection floors in the consistent database backup. Stop if the active writer or retained floors cannot be independently verified.
4. Include `"endpointPolicy": 1` in the reviewed deployment profile **before** sealing and approving its digest. Reconcile both arms with the same approved commitment. Never edit a running site's profile in place or reuse an approval made without this field. Without an approved transition, leave the site offline. Missing projection state blocks readiness.
5. Start with isolated peers. Check participant, boot, stream and map continuity and the unrelated peer's traffic every time a key is retired. A successful login alone cannot qualify a site. To retreat, close admission, wait for all timed grants to expire, verify packet denial and follow the approved deployment replacement procedure. Preserve the prior writer and receipt evidence.

## Client 4.1.0 readiness and recovery

A direct peer starts with a new kernel gate that drops every packet. While that gate is closed, interface setup and the first Sync have a maximum of 30 seconds, capped by the human login expiry. The initial login checkpoint can expire during that interval without admitting traffic. A current authenticated Sync must supply the map, endpoint grants and their own deadline. A heartbeat or a session extension cannot open this gate. Once the first Sync arrives, the ordinary signed cutoff applies immediately. Startup time cannot prolong a live grant.

The authenticated map and kernel gate must be installed and the first encrypted receipt accepted before the daemon reports an active direct connection. A short policy deadline can expire while an interactive extension is traveling through the authority. If Management has committed a valid renewal and the matching receipt is durable, the new user deadline remains valid for a fresh login. The expired map stays closed. Up to three consecutive recovery attempts use only peer proof, never the bearer. Recovery cannot extend an unsupported or expired grant.

The engine keeps the earlier of wall, monotonic and Linux boot deadlines. A forward correction up to five seconds shortens the effective remaining time. An observed correction cannot return budget to the gate, even if a later slew is below the one-second rollback tolerance. Boot regression or a larger discontinuity closes the gate. After process death the existing independent nftables timeout and absolute cutoff still apply.

Keep direct endpoint policy off mixed deployments until every participating operating system has a qualified kernel enforcement path. The Linux implementation does not authorize other platforms to substitute a process-only timer.

## Interpreting the evidence

For a direct client, Management first converts either supported source representation to a full snapshot. It sorts remote and offline peer lists by key while preserving ACL order. This keeps the engine from independently expanding a compact envelope into a different order.

An authenticated Sync stream supplies a fresh connection nonce and a peer-specific hash of the Linux boot identifier. Management challenges each snapshot and heartbeat with a fresh nonce. It binds the receiver, boot, connection, sequence, exact ordered map after expansion, account serial, acknowledged withdrawal floor, epoch, online cutoff and remote peer deadlines. An unavailable remote receives zero. The sender requires an acknowledgment before replacing an offer on that stream. A new connection supersedes the prior challenge.

The local engine closes its gate while installing a map. A heartbeat alone cannot install a map. Renewing a human lease cannot prolong an old gate. The client checks the kernel interface, public key and exact AllowedIPs, then installs a drop-only nftables policy that also checks the interface index. Each present address receives a source and destination cutoff bounded by the earlier peer and local deadlines. The kernel enforces elapsed and wall-clock limits with a 250 ms early margin. Pending peers stay closed until a later verified refresh. Fresh grants never override ordinary firewall denial.

The encrypted SyncMeta acknowledgment records successful handler return after policy publication. It does not attest the integrity of the client, prove a remote handshake, prove that a packet was delivered or certify another peer. Query the primary for the active deployment, peer, `serial`, `sequence`, `cursor_floor`, `epoch`, `issued_at`, `applied_at` and `deadline`. A null `applied_at` indicates an outstanding offer. `last_applied_at` and `last_receipt` can concern an earlier offer. This bounded projection holds current state, so export operator evidence separately before the next update. Protect it as sensitive metadata.

A reconnect requires a new challenge. Reordering a map under an existing serial can close admission. Test both full maps and expanded component maps in the exact target topology. Treat any differing expansion as a failed qualification. Independent packet measurements after suspension, clock changes, partition, relay failure and failover remain required before production admission.

## Isolated checks

Build `./client/internal/leaseguard` with `go test -c -tags=integration` and transfer the binary into the marked, disposable Debian QEMU fixture. Record its hash. Run each case in a new network namespace.

```sh
sudo unshare --net ./leaseguard.test -test.v -test.run '^TestIndependentPeerPackets$'
sudo unshare --net ./leaseguard.test -test.v -test.run '^TestKernelLeasePackets$'
```

The first case puts two real WireGuard peers behind the same local interface. The second exercises explicit closure, writer exit, wall-clock expiry and a separate control interface. Neither uses live site credentials. Record guest kernel, time source and packet observations. A skipped fixture gives no enforcement evidence.
