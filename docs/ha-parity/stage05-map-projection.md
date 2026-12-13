<!-- stage05-map-projection.md | docs/ha-parity | rev 0.85.1 -->
<!-- Copyright 2024-2027 Brian Verre, All Rights Reserved. -->

# Management map projection

Management keeps account, policy and peer state in the writable PostgreSQL
primary. A committed update records its account revision, affected peer IDs and
ordinary update reason in `netbird_management_map_events_v1`. An account-wide
reason applies to the account's connected sessions. A targeted reason applies
only to its listed peers. Records carry no network maps, credentials or tokens.

Every Management replica polls the journal and builds the affected peer's map
through the standard network-map calculator. The existing primary/replica
serial comparison still governs reads from an optional network-map replica.
A snapshot behind the committed revision is retried. The result is enqueued
only on the session for which that peer's view was computed. The gRPC stream
checks its generation against the primary before sending, including the
initial response and subsequent control refreshes.

A namespaced Redis wake signals that polling can happen sooner. Wake
publication occurs after PostgreSQL commit. It is coalesced, carries a fixed
value and has no account or peer data. The receiver always reads the journal
and current state from PostgreSQL. The scheduled poll proceeds when a wake
is lost or Redis becomes unreachable.

PostgreSQL commits the ordinary data mutation before its update hook issues
the journal record. If the process exits in that interval, the primary
account network serial still advances. The replica compares the primary
serial to the actual snapshot that each local stream received, including
its initial response. A short grace interval gives the precise journal scope
time to arrive. For a remaining revision gap, the replica rebuilds each
affected account's local peer views and delivers only changed views.
This comparison ignores account-wide serial increments and transient refresh
credentials. A mutation that crashes before its update hook and has no durable
network serial change must be recovered by the specific feature's normal
reconciliation or by reconnect.

Journal identities are allocated by serialized inserts, so a polling cursor
cannot skip a lower identity whose transaction is still in progress.
Replica restarts admit new streams with current state and do not replay events
that predate startup. Journal entries are eligible for bounded deletion after
24 hours. If a delivery channel fills during an active session, its pending
event is retried from current authorized state.

The PostgreSQL Management role needs permission to create the journal table and
its retention index during HA initialization. Both objects live in the
Management database, separate from the auth and event databases. A running
replica uses the same role as the Management store. A PostgreSQL primary outage
prevents safe stream updates; existing ownership checks close unverifiable
streams and peers can reconnect after the primary recovers. Redis outage
degrades wake latency without moving the durable map authority.
