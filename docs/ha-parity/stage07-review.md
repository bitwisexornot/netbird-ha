<!-- stage07-review.md|docs/ha-parity/stage07-review.md|rev 0.85.1 -->
<!-- Copyright 2024-2027 Brian Verre, All Rights Reserved. -->

# Stage 07 first-party review

Stage 07 starts from `a95021e4fe57969a5ad718824ab2e0566e2d0df7`, the verified Stage 06 merge into the Stage 05 lineage. The reference archive is NetBird `v0.85.1`, commit `27ae3fa4dd0a6de7e9ace81dffa3b87d6de74c31`. Review boundaries are the fork additions and revisions and their integration with the product and operational design. Exact donor paths were identified by Git object and mode. Their source falls outside the review scope. [Alterations](../../ALTERATIONS.md) · [56 legacy dispositions](fork-path-disposition.md)

## Design and affected contracts

| Boundary | Contract reviewed |
| --- | --- |
| Management and peer maps | PostgreSQL owns sessions, committed liveness and monotonic account revisions. Redis supplies wakeups and transient admission state. A projection reader must be able to infer a changed authorized view even if the writer exits before sending a wakeup. |
| Identity and configuration | The common embedded Dex store owns persisted identities. A restart with old local bootstrap input must preserve an existing password change. Every participating replica uses the shared issuer and Management authority while standalone behavior remains compatible. |
| Native activation | The release pointer, ACTIVE record and journal establish the commit boundary. An interrupted post-commit cleanup must leave the committed release active. A failure to stop a candidate service must retain recoverable metadata. |
| Legacy cutover and restore | A recoverable checkpoint comprises cooperating database authorities, the matching release and protected files, and any required Redis binding or original Redis generation. Prove client and operator behavior at product entry points after cutover and restore. |
| Test and publication boundaries | Runtime test bodies execute in native processes inside full-system QEMU guests. The branch is reviewed for publication triggers and retains the pinned donor license and attribution files. |

## Repair rationale

The old peer-status path advanced the account revision before committing embedded-proxy liveness. A replica could consume that revision with the old view and never receive the writer's later notification. PostgreSQL now applies the revision in the same statement as the applicable fenced connection mutation. The network-map reader takes one consistent snapshot. Connect, exact release, retry, sweep and graceful instance cleanup must preserve this boundary. A concurrent account mutation can hold the inverse lock order. The projected write uses a nonwaiting account lock and rolls back on contention so the existing retry paths can run again. This repair uses the existing PostgreSQL schema. A rolling replacement can temporarily include replicas with the former revision behavior. Treat the revised contract as active after every serving replica has been upgraded.

Native activation records the prior and candidate releases before starting candidate services. Recovery now distinguishes a distinct candidate with agreeing committed ACTIVE and current pointer from a pre-commit journal. Recovery retains the committed candidate in the former case. Before a rollback switches the pointer, the stop sweep attempts every affected unit. If any unit cannot be stopped, the journal and pointer stay available for a subsequent recovery. Restore matching protected profiles independently when they changed outside the release tree. [Cutover and recovery](stage07-upgrade.md)

The embedded Dex owner input is a bootstrap credential in HA. Its transaction seeds only an empty identity store with no Management accounts. Persisted owner changes, connector settings, and OAuth client MFA state survive replica initialization. Shared initialization accepts a duplicate creation that a concurrent replica already committed. Apply later connector updates through the shared identity management interface. The embedded provider also cancels its owned background work and closes its store when stopped without a separate listener.

The earlier Stage 06 integrated run received one HTTP 401 from a fresh post-restart account call. A separate two-guest replay with the same binaries returned HTTP 200 through the edge and both replicas. The retained evidence does not isolate the earlier cause. Keep clocks synchronized for the strict JWT issuance-time and stream ownership checks.

## Qualification references

The Stage 07 PR body records the complete runtime results, measured recovery interval, exact binary digests, guest image and action evidence. [Defect ledger](defect-ledger.md) · [Native test guide](../../tests/integration/README.md)
