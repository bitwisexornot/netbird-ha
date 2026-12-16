<!-- QUALIFICATION-261215-v5.md|docs/QUALIFICATION-261215-v5.md|rev 4.0.0 -->
# NetBranch 4.0.0 qualification and rollout

This is a breaking engineering release for self-hosted sites with a third party vendor identity service. Existing peer grants, previous CLI login requests and unbound bearer generations cannot be imported as current authorization. The [alterations inventory](../ALTERATIONS.md) compares the source against NetBranch v0.85.1.

## Decisions that affect operators

1. Treat a CLI login as permission for one WireGuard peer and one generation. The client erases the compact bearer after a successful handoff. Reconnecting proves the existing key and cannot extend its grant. Use a fresh attended approval for an extension. Explicit logout, issuer revocation, expiry and administrative suspension have separate evidence. A late terminal event for an earlier generation cannot remove an approved replacement.
2. Recheck the authenticated account and the map revision before sending a map. Only refresh a heartbeat while current authorization remains valid. Never use a heartbeat to reauthorize stale policy. Refuse the managed deadline on hosts that cannot enforce it in the kernel.
3. Commission Management, Signal and their databases independently. A Redis subscriber count cannot confirm peer delivery. Admission requires live Redis and peer proof. A successful inter-replica acknowledgment means the owner wrote the frame to the destination stream. Only a peer-side observation can prove receipt.
4. Enroll a private resource with an operation identifier, approved backend prefixes, shared signing-key epoch, separate application credentials and an outcome reader. Enforce authorization before connecting to the backend. Do not retry an uncertain write under a fresh identifier. Check the application separately for business completion.
5. Treat permanent stop as an irreversible account operation. Require a current owner with fresh action approval. Verify the original disposition on a lost response. Use listener drain for maintenance.

## Observed in the lab

The workspace built Linux amd64 release and test executables. Tests ran in full-system Debian 13 guests using the standard PostgreSQL 17.12 package, protected configuration files and isolated lab identities. The virtual hosts shared a physical machine. The results give no evidence of physical site independence.

| Boundary | Positive or refusal observation |
| --- | --- |
| Management | Standalone and Combined services used explicit listeners and PostgreSQL-backed accounts. Conflicting HA store selectors were refused. Repeated protected preparation produced identical files. |
| Identity and policy | The issuing service and native clients used enrolled passwords and current factors. A missing or replayed factor was refused. A peer substitution failed. Signed generation retirement and replacement signer isolation were exercised with PostgreSQL. |
| Stream recovery | Stale checkpoints closed access during network loss. A new reader accepted the original signed snapshot at cursor 34, followed by a generation and its two terminal events. No floor or history was reset. |
| Linux peers | Two peers exchanged three IPv4 and four IPv6 echo replies in each direction on the paired contract. Timed firewall state was read separately from database state. |
| Signal | Two replicas exchanged authenticated messages with owner acknowledgment. A missing destination was refused. Redis loss removed readiness. |
| Dashboard | Chromium and Firefox exercised the compiled owner form with controlled network responses. The trials covered keyboard focus, duplicate submission, uncertain outcomes, invalidation, stale state, role denial and tenant mismatch. A separate live owner API trial committed one action-bound stop across both arms, with identical historical receipts in a fresh owner session and denial of an unexpired inspection grant. They do not establish the live two-tab ingress flow. |
| Private tools | The donor review matched 75 operations, six projected reads and 69 exclusions. Six socket-activated publishers returned signed, restricted projections and refused a wrong scope. Both installed arms served peer, route and issuer status reads over the private TLS route. Peer identities and route counts matched the owner REST result. The isolated label trial confirmed dual acknowledgment, signed recovery and a separately approved inverse. |
| Optional access | The paired workload trial verified signed setup redemption, machine enrollment and connection, two independent personal-token status actions, replay refusal and recovery of a deliberately lost approval. In a separate 30-operation issuer trial all 90 headers arrived within two seconds. The slowest took 1,518.655 ms. Removing the database duty blocked new decisions. No production credential family is enabled by this evidence. |

The repository contains the test inputs and operating procedures. Private host names, keys, paired sources, deployment inventories and issuer-specific receipts stay outside the repository.

## Installation and recovery

1. Follow [native installation](../infrastructure_files/native/INSTALLER.md) and the [coordinated cutover](ISSUER_STATE.md). Close ingress and stop previous writers. Back up both stores and preserve signed floors, terminal commands, unknown operation IDs and audit receipts separately. Record the actual endpoint digest on each replica.
2. Rehearse restoration and schema conversion with the original reviewed bytes. Check current group mappings, service roles, DNS ownership, exact listeners, TLS identities and signing keys. Retire unprovable grants. A restored database cannot establish its own current authority.
3. Start the private readers and confirm both acknowledged heads against independent evidence. Reconstruct a faulted reader only from verified signed history. Never clear a fault, advance a cursor or rewrite a withdrawal by hand. If continuity cannot be proven, keep that scope closed.
4. Reopen one arm under observation. Check health, a fresh login, a token-free reconnect, a denied alternate peer, an explicit withdrawal and final packet refusal before opening the second arm. Confirm an unrelated user retains access. Repeat on both ingress routes.
5. On uncertainty fence traffic, drain the affected role and reconcile the original operation. Recover from an independently verified backup plus current negative history. Do not downgrade over an active store.

## Limits

Qualification does not establish sustained load bounds, independent failover and fencing, full audit export custody, all private endpoint and application combinations, or a second tenant. Windows, Android and Darwin have no qualified equivalent of the Linux kernel deadline. Keep managed traffic closed there. The portal, CLI, proxy, MCP and service identities are separate. A successful test for one never opens another. Keep optional roles and mixed service credentials disabled until their own site-specific commissioning evidence is complete. No browser SSH, remote desktop, new identity discovery, device flow or OAuth authorization is introduced.
