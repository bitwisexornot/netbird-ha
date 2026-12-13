<!-- stage04-locks.md|docs/ha-parity/stage04-locks.md|rev 0.85.1 -->
<!-- Copyright 2024-2027 Brian Verre, All Rights Reserved. -->

# Distributed resource leases

`distributed.RedisLock` makes one bounded claim per acquisition. Each successful acquisition has a new cryptographic owner token and an increasing resource generation. Redis assigns the generation and records the owner with its expiry in one script. The renewal and release scripts compare the entire acquisition value before changing the key. A former holder cannot renew or remove its successor's lease. A release that finds the lease absent or superseded succeeds without changing Redis.

Pass a holding context to `Acquire` and an independent cleanup context to `Release`. The lease accepts a TTL of 300 milliseconds to one hour. The renewal worker tries every third of that interval. It cancels the lease on the first uncertain renewal. Use `Lease.Context` for cancellation of lease-scoped work. A Redis reconnect permits fresh acquisition after the earlier lease is released or expires. Every fresh acquisition uses a separate owner and generation. An uncertain initial claim also expires by TTL.

## Durable mutation boundary

Use `distributed.Mutate` to give a durable target the `Fence` and a transaction callback. A `FenceStore` maintains its high-water generation and owner per namespace and resource. Within the same transaction as the protected write, it admits a higher generation or confirms the current generation and owner. It returns `ErrFenceRejected` for a lower generation or a conflicting owner at the same generation. Its transaction must also respect cancellation and roll back on callback errors. `Mutate` checks lease validity around the callback and cancels its context when the lease loses ownership. The durable check prevents a paused former holder from writing after its successor has committed at that target. External effects require an equivalent check at their destination to receive that protection.

Redis keeps separate namespaced `lease` and `fence` keys per resource under the versioned key format. Only the lease key expires. Configure the coordinator so that the counter cannot be evicted, deleted, or rolled back while the resource can still receive fenced writes. The guarantee across coordinator outages requires continuous generation history. Before accepting new writes after a lost history, quiesce former holders and establish a new generation source or recover the authoritative counters without reusing generations.

The old `lock:<sanitized-resource>` keys use a separate format and may merge distinct resource names. Drain old lock holders for an affected resource before switching its protected writes to the versioned scheme. Stage 04 qualifies the shared primitive and a durable transaction fixture. Management mutation wiring belongs to Stage 05.
