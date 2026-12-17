<!-- README.md|management/server/workload/README.md|rev 4.2.0 -->

# Private credentials

This optional service admits one deliberately small set of operations on separate private hosts. The normal Dashboard, human login, peer registration, proxy registration and service identities cannot use these credentials. Leave `credentialFile` and `credentialSHA256` absent from the deployment when the prerequisites below are missing. No listener is then expected. Never publish these hosts through a shared ingress or reverse proxy.

| Family | Device request | Authority service | Purpose | Maximum approval |
| --- | --- | --- | --- | --- |
| machine | `POST /private/machine` | TCP 9546 | Enroll one named device and peer once, then request a new connection epoch | 24 hours |
| setup | `POST /private/setup` | TCP 9547 | Redeem a prerequisite for one linked machine | 15 minutes |
| pat | `GET /private/peer-status/{target}` | TCP 9548 | Read only whether the owner's named peer currently qualifies for service | 1 hour |

A PAT returns one eligibility bit. No list, administrator action, enrollment or delegation is available. A setup result grants no packet access. The machine service records enrollment and short connection epochs. **No unattended tunnel or general mesh access is enabled.** The machine transport here is private HTTP/1.1 over TLS 1.3 with an independent X25519 peer challenge. A future packet consumer must independently prove the exact peer and machine, check `credential_v2.machine_epochs` against the writer, match the exact current rights digest, and enforce every destination and deadline even during process death or partition. A readback receipt is never usable as a ticket. Do not substitute a human peer, automation flag or legacy setup key.

## Prepare the writer and service accounts

1. Verify the approved deployment, independently signed archive, both installations, the two protected configuration digests and commissioning records. Install generation 2 Management authority and issuer state. Check the CLI stream has an acknowledged live head, a complete sponsor projection and current mapped entitlements. Stop all writers when taking the reviewed backup and applying the schema. Reconcile any existing active or pending identities first. Quarantine old setup and personal-token records under restricted custody, retain opaque evidence and verify rejection on every human route. No old credential may be imported.
2. Use separate, dedicated non-owner PostgreSQL logins for import, one executor per family, retirement and read-only audit. Deny inherited roles, role switching, superuser, schema creation, replication and row-security bypass. Remove public create privileges. The schema owner alone installs `schema.sql` once on the Management writer. It adds a persistent peer family constraint to `public.peers` and a withdrawal trigger to `public.issuer_fence`. Invalid historical peer encodings must be investigated before commissioning. Keep peers and tombstones together across restore.

```sh
psql -X -v ON_ERROR_STOP=1 'service=netbranch_commissioning' -f management/server/workload/schema.sql
psql -X -v ON_ERROR_STOP=1 'service=netbranch_commissioning' \
  -v importer=netbranch_private_import -v executor=netbranch_machine \
  -v custodian=netbranch_private_retire -v reader=netbranch_private_read \
  -f management/server/workload/roles.sql
```

## Protected files and signatures

Use absolute, clean paths. Keep configuration under `/etc/netbranch`, with no symlinks or group-writable ancestors. Configure no environment overrides. The gateway rejects ambient PostgreSQL variables. Keep shared public evidence and approvals owned by root, mode 0640, group-readable only by their assigned service principals. Set private service directories to 0700. Per-duty keys, tags, device private profiles and DSNs require mode 0600 or stricter with only their consuming principal able to read them. Prevent access from the other family users, the Dashboard and peers. Keep import DSNs offline. All JSON fields shown in the corresponding structs are required unless explicitly tagged `omitempty`. Use UTF-8, exact case, no duplicates or extras. Digests are lowercase hexadecimal SHA-256 of the original bytes. Public key byte strings use canonical unpadded base64url unless specified otherwise.

| File | Contract and custody |
| --- | --- |
| `/etc/netbranch/deployment.json` | Reviewed deployment profile with `credentialFile` pointing to `/etc/netbranch/credentials/site.json` and `credentialSHA256` pinning those exact bytes. The database marker pins the deployment. Preserve those bytes in each installed service copy. |
| `/etc/netbranch/credentials/site.json` | `enrollment` in [activation.go](activation.go). Set `version` to 3. Include the mandatory `qualification` records described below. Supply `archiveSHA256`, `releaseFile`, `releaseKey`, `reviewKeys`, `boundaries` and `boundarySHA256` for both A and B, plus one `duties` entry mapping each enabled family to one owning `arm`, absolute `file` and `sha256`. Pin the four independent raw 32-byte Ed25519 public keys only after checking them out of band. |
| Release and boundary documents | Preserve original bytes and detached 64-byte signatures. Both arms reference the same signed release policy, approved artifacts, generation, migration, account, stream and enrollment revision. Every arm and duty requires separate Management key, mTLS identity, service identity, response signer, authority database enrollment, grant and policy. Machine requires N1, personal credentials require N3. A linked setup and machine require N1, N2 and N4 together, each a distinct reviewed artifact. Only one authority listener and its matching private gateway may serve a stream at once. Validate the independent network allocation and refusal tests offline. |
| `/etc/netbranch/credentials/{family}/duty.json` | `duty` in [gateway.go](gateway.go). Include `grant`, `executor` login, `postureSHA256`, owning `arm`, independent `issuerGrantSHA256` and real `issuerPolicySHA256`, separate `reviewOperationA` and `reviewOperationB` UUIDs, fresh `ownerStepUpSHA256` and the family-specific fields below. The site's signed reference covers every byte. |
| `executionDSN`, `importDSN` | Different absolute file paths. Each contains one PostgreSQL URL using an explicit user, host, port and database with `sslmode=verify-full` and `sslrootcert`. Pin an approved server name and CA. Provide the client's own `sslcert` and `sslkey` or `passfile` where appropriate. TLS 1.3 and a writable server are required. Only the offline import environment should have the import secret. |
| `transport` | `Config` in [transport/client.go](../issuerstate/transport/client.go). Use the exact private numeric address and port, source IP, DNS host including port, CA, numbered CRL and minimum CRL number, service-specific client certificate and key, leaf pins and independent response signing public key in hex plus its SHA-256. `signerFile` is the separate raw 32-byte Management signing seed. |
| Listener | Set `listen` to one private numeric IP and port matching the approved origin, `source` to the sole private device address, `certFile` and `keyFile` to the gateway PEM pair, `leafSHA256` to its DER pin, `clientCAFile` to the device issuer. Use a separate random raw 32-byte `challengeFile`. The device certificate needs clientAuth, the configured Ed25519 key and exact leaf fingerprint. |

The release requires detached signatures from `release` and `commissioning`. Each boundary and the site require `commissioning`, `credential-reviewer-a` and `credential-reviewer-b`. Sign the contract domain, slash, exact role name, one NUL byte and the unchanged file bytes with Ed25519. The release and boundary domains are their literal `contract` fields. Use `netbranch/credential/v1/site-v3` for the site. Append `.<role>.sig` to each signed path. Keep private signing keys offline. A release or changed trust set requires new review. Independent endpoint probes and live writer checks still apply. When placement is configured, grant the private service group read-only access to the root-owned observation file. Startup and use require a fresh healthy observation for the installed allocation.

## Mandatory admission evidence

Keep both application and authority listeners off until a controlled, fenced qualification proves exact recovery of a reserved operation, issuer and audience validation at every boundary, peer withdrawal and the historical readback path. Keep the successful redacted artifacts under independent custody. Use a separately commissioned stream, signing keys and leaves for the selected family. Drain and fence that family before changing the site. Leave all credential services disabled without independent approval. The signed site may cover one standalone machine or one personal credential. The only permitted two-duty site is a setup and its designated successor machine. No other combination is accepted.

For a single duty the signed site object requires `qualification` keyed by exactly `A` and `B`. Omit the `credentialID` and `partnerID` fields from that duty reference and leave the grant link empty. The linked pair requires exactly `A/setup`, `B/setup`, `A/machine` and `B/machine`. Each row contains `family`, `boundarySHA256` for that arm, `streamID`, `epoch`, `observed`, `expires` and `evidence`. Times are integer Unix seconds. Use at most 24 hours from observation, within the signed activation deadline. Each reviewer must independently verify every artifact before signing. The program checks scope, evidence commitments and signatures. It cannot determine the truth of an external measurement from a digest alone.

The `evidence` map requires seven distinct nonzero lowercase SHA-256 values for every arm and family. Capture the protected status request and signed non-authorizing historical response under fresh authority as `statusRequest` and `statusResponse`. Use `wrongCallerRefused` for a crossed identity, `peerWithdrawal` for actual terminated access with the unaffected control still active, `scopeValidation` for malformed issuer and audience denials, `reservationRecovery` for an interrupted operation reconciled without a second effect and `exclusiveStream` for the approved stream, leaf and signer isolation inventory. Keep credentials out of the evidence. Never transfer an evidence set between arms or epochs. Missing, expired or changed approval withholds the credential path. Runtime authorization, operation recovery and machine leases are capped by the earliest of the signed activation and all required qualification expiries. A longer qualification on one arm or family cannot extend another’s deadline.

## Linked enrollment and handoff

Both boundaries must name setup and machine with one account and independently pinned scope material for each. Give the two `duties` entries the same owning `arm`, distinct absolute files and distinct digests. For each duty reference include its own `credentialID` and the other's `partnerID` as canonical UUIDs. Each signed duty packet must carry those exact IDs in the grant and its reciprocal link, and the grant revision must match that family’s scope. Keep each duty packet and its secrets readable only by that family’s service account. Sharing a site commitment gives neither service access to the other's private packet.

1. Commission and import both approved grants offline using separate executor identities. The writer checks both current grants against the same deployment, stream, arm, account, sponsor, subject revision, target, peer and device. Renew neither grant implicitly.
2. Prepare the verified immutable release before configuring the optional private service. The native installer checks one credential service per profile with the installed `credential-gateway --review` verifier. This checks the signed site without opening a socket or reading a duty secret. Actual startup and import separately verify the selected duty, its rights and the required private files. Keep the units disabled outside the reviewed window.
3. Run the approved setup authority and setup gateway first. Redeem once. Resolve a lost reply against the original operation with that service still available. A missing or uncertain record cannot authorize the successor. Stop and fence both setup services before changing the selected family.
4. Start the independently approved machine authority and machine gateway before the setup grant expires. Machine enrollment requires the committed setup operation and receipt. Reconnection requires its own proof and a committed machine enrollment. An expired setup credential grants nothing further. A current enrolled machine remains independently subject to its own deadlines and all signed site qualifications.
5. Connect directly to the authoritative PostgreSQL writer, without transaction pooling. The gateway holds a dedicated advisory lock for the deployment and stream and retains four request connections. Reserve five connections per active gateway. Losing the writer session, lock or signed authorization stops new work. Fence an old primary before promoting a replacement because PostgreSQL advisory locks do not replicate. Restart under fresh admission checks after a verified handoff.

## Issue and commission

1. Obtain a fresh human step-up for this exact purpose and intended recipient. Record original staging time, owner, specific local ACL target, predecessor or absence, device posture and expiry. Separate request, review and signing duties. Prior stages and pending review remain offline and convey no entitlement. The independent authority also requires an active factor and two current approvals for its original database-computed policy digest. A local signature cannot stand in for a remote vote.
2. The recipient generates an Ed25519 identity and a separate X25519 peer key for machine or setup. Use the same approved device and peer for a linked pair. For setup and PAT create a separate X25519 delivery key. Keep private material on the endpoint. Validate all public values and custody independently. File-based keys require a protected host. Do not enable the service where non-exportable keys are mandatory.
3. Build `Grant` and `Binding` as defined in [policy.go](policy.go). Use fresh distinct UUIDs for credential, sponsor, account alias and target. Bind `localAccount` to the exact retained account identifier. For PAT, `localTarget` is the actual peer ID owned by that sponsor. Use the canonical private HTTPS DNS origin including explicit port, exact method and route from the table. Supply the device's raw Ed25519 public key, DER leaf pin and raw peer public key where applicable. `verifierBinding` is 32 independent random public-reference bytes in hex, unrelated to any secret. `stagedMS` is the original staging time in UTC milliseconds. Neither approval retry nor connection extends `expiresMS`. `leaseCapMS` is 1–5000 for machine and zero otherwise. Use empty strings for absent link, local target or peer. Linked credential IDs must be reciprocal.
4. The duty field `rightsFile` identifies the reviewed original file. Its format is Go compact JSON with no trailing newline, in the exact field order below. Every list is present, unique, ascending and at most 32 items. Machine permission `machine.connect` requires explicit private host CIDRs, service UUIDs, numbered ports and protocols `tcp` or `udp`. Setup permits only `setup.redeem` and empty destination lists. A PAT permits only the following bytes.

```json
{"version":1,"permissions":["peer.status.read"],"cidrs":[],"services":[],"ports":[],"protocols":[]}
```

5. Prepare the offline `issuance` file in [agent.go](agent.go). It contains `binding`, `grant`, the recipient's raw public `recipient` key in base64url, `pepperFile` with a dedicated random 32-byte verifier key and a fresh protected `output` path. For machine use empty strings for recipient and pepper. Run `credential-agent -config /secure/commission.json -action provision` exactly once. The output contains public proof and scope commitments, a keyed verifier and, where applicable, an encrypted one-recipient delivery. Keep the verifier with its private service. Distribute only the delivery envelope to the verified recipient. Never send plaintext, verifier or private material to the remote authority. The server requires `verifier`, `keyID` UUID and `pepperFile` for setup and PAT. Machine uses empty strings for all three.
6. Enroll the exact [CLI sponsorship bindings](../../tools/issuer-sync/README.md#optional-cli-sponsorship) for machine, setup and PAT when using independent automation. The offline credential approval and the reader disclosure must name the same sponsor, peer class, policy digest, grant and revision. Get a signed, current disclosure for each credential before importing. An authenticated terminal peer event arriving before import also blocks that peer. Do not create an artificial user login to make the sponsor eligible.
7. Submit only the approved opaque commitments and enrollment metadata to the independent authority. Require the actual policy digest, two votes and the protected activation evidence. Complete all signatures and database approval before proceeding. Install the same reviewed file bytes at the designated owner. Use the offline protected path for one import per approved duty. Verify the inventory and private negative tests before enabling its matching service. Never operate both hosts as owners of one credential.

```sh
credential-gateway -config /etc/netbranch/deployment.json -family machine -review
credential-gateway -config /etc/netbranch/deployment.json -family machine -import
credential-gateway -config /etc/netbranch/deployment.json -family machine
```

## Client and recovery

Install one `ClientProfile` per device and family, mode 0600, in an endpoint-owned 0700 directory. Specify `version` 2, identical `grant` and `binding`, private numeric `address` and `source`, `gatewayLeaf` pin, device PEM `certFile` and `keyFile`, `caFile`, raw 32-byte `peerFile` where needed, `recipientFile` containing the separate raw delivery private key and the encrypted `delivery` where needed. Machine uses a null delivery and empty recipient file, PAT an empty peer file. Give each new operation its own absent `journal` path in a protected durable directory. Keep the same journal throughout recovery.

```sh
credential-agent -config /secure/setup.json -action setup_redeem
credential-agent -config /secure/machine-enroll.json -action machine_enroll
credential-agent -config /secure/machine-connect.json -action machine_connect
credential-agent -config /secure/pat.json -action pat_access
credential-agent -config /secure/pat.json -action status
```

The agent writes and syncs an exclusive operation marker before sending a consuming proof. A failed delivery, timeout, lost response or restart must not cause an automatic new grant or retry. A local `pending` or `unconfirmed` disposition blocks further use. Query the same owner using the same protected identity, credential, revision, action and operation ID. Readback discloses disposition only. Treat missing or conflicting evidence as unresolved. Freeze the credential, reconcile both durable journals and audit receipts, then retire and re-review a new ID when needed. A remote receipt alone never completes a local effect.

With an unresolved operation, the original gateway can ask the private authority for a signed disposition through `/private/credential-status`. The authenticated status call performs this lookup without a second consuming request. The local result remains `pending` or `unconfirmed`. A missing or mismatched receipt grants nothing. The read-only `credential_v2.owner_history` view joins the exact outgoing request digest, normalized owner commitment, proof digest and signed lookup bytes. Check the client and signing pins against independently held enrollment records. An owner approval in this view is independent of the local business outcome and cannot extend access. A missing original submission record prevents recovery.

With the restricted read login, examine `credential_v2.inventory` and `credential_v2.history` in UTC. For approved suspension, revocation, replacement or loss, the separate custodian inserts the credential UUID and reason into `credential_v2.retired`. Reasons are `suspended`, `revoked`, `replacement` or `lost`. These are terminal. Retire both sides of a compromised pair and withdraw the remote policies. Verify short epochs disappear, the connection fails, credentials are rejected and the audit event is durable before authorizing a successor. Withdraw the peer and stop the service on ambiguity. After a restore, block service until both journals, terminal floors and the live issuer head have been reconciled. Retain audit data under the site's restricted retention policy.

## Wire and testing

See [openapi.yaml](openapi.yaml). Single-use challenges last at most 30 seconds. An operation includes a fresh UUID and a separate random 32-byte nonce. The request commitment uses length-framed SHA-256 fields in order, as implemented by `Grant.intent`, with domain `netbranch/credential/v1`, label `request`, method, route, target UUID, revision, action, decimal zero and the hex SHA-256 of an empty payload. It excludes all transport secrets. The authenticated device signs the challenge, intent and device leaf commitment. The gateway additionally verifies possession of the machine's X25519 peer key. Every effect requires a signed authority response for the exact operation within five seconds or an earlier policy cutoff. Credentials never enter URL parameters or reusable sessions.

Compile `./management/server/workload` with `go test -c`. Run its executable only in the disposable Debian guest. Run `-test.run '^TestReviewCustody$'` with root-owned private test inputs. Run the remaining suite as the guest postgres OS account with `-private-v2-db` and a private NIC. It creates and removes fresh random databases and temporary NOLOGIN roles. Optional `-private-v2-vectors` and `-private-v2-live` require sealed synthetic interoperability fixtures. No approval data, real site configuration or private keys belong in the repository.

## Cancellation and single-use effects

After obtaining a signed decision, check `POST /private/credential-check` immediately before a local effect. Before delivery require a second snapshot under the same operation, credential, epoch, intent and decision, but a different nonce. Neither check is retried. The authenticated answer must advance the durable sequence, carry the original revision and leave a positive interval within the two-second maximum. The tighter local and writer deadlines also apply. Gaps are allowed only for complete authoritative snapshots. Incremental messages are never merged into them.

A terminal answer retires the credential under the grant lock even if the requester has disconnected. A later active answer cannot clear it. An ambiguous operation remains spent. Read status under the original private identity and review the retained receipt. A valid machine result establishes only the reviewed enrollment or short-lived eligibility. It creates no general-purpose network route or service listener.

## Measuring the complete private client

Build the native caller on the host from this tree. It lives in `native_client_test.go` and `live_test.go` and cannot start in the installed daemon.

From the checkout root run the [host build and metadata check](../../../docs/qemu/go-tests.sh). This invokes `go test -c` for the package and four related regression suites. The approved executable from this replay is `workload.test` with SHA-256 `d36034ff43f935affc806afd589a34d86c94e79a3d88102ddf962439ea281742`. A new binary needs a fresh independent approval.

```bash
set -euo pipefail
umask 077
out=$(mktemp -d)
compiler=$(realpath "$(command -v go)")
bash docs/qemu/go-tests.sh build "$compiler" "$out"
bash docs/qemu/go-tests.sh verify "$compiler" "$out"
sha256sum "$out/workload.test"
```

Transfer the approved binary to a new root-owned private directory on executable storage in the guest, such as `/root/qualification`. Use mode 0700 for both directory and binary. The image mounts `/run` with `noexec`. Check the digest against a separately approved inventory before executing. In the guest, `./workload.test -test.list '^TestLiveCredential$'` must print exactly that test name. Discovery does not run an action. A bare `go test` cannot qualify this path because the live fixture is opt-in.

Use the paired issuer's lifecycle supervisor in a disposable, time-synchronized Debian QEMU guest. Give it the independently verified executable with `--consumer`. It prepares isolated PostgreSQL instances, approved credentials and TLS duties and invokes `TestLiveCredential` using `-private-v2-db`, `-private-v2-live` and `-private-native-series`. The last flag needs a supervising process on stdin. Never run this fault series on an enrolled site.

Ten independent starts each exercise nine native actions through `Act`. The caller loads protected device files, obtains a real challenge, submits the proof to the HTTPS gateway and checks the returned result. It measures status separately and confirms the spent challenge cannot cause a second decision. Each positive call must have two live checks. During executor withdrawal a challenge issued before the fault remains subject to its original 30-second limit. The caller verifies refusal of new challenges and independent refusal by the issuer, with an inactive sponsor and current feed. This negative check cannot dispatch an operation. A terminated database connection and a lost signed reply are separate observations. No request is retried to improve timing.

| Field | Interval in microseconds |
| --- | --- |
| `total_us` | Entry to return of the native action, including local files, TLS, signing, gateway work and client validation. Fault probes have their own scope. |
| `client_first_us` | Request written to first response byte for challenge and action respectively. This does not measure completion of client response headers. |
| `tls_write_us`, `headers_us` | Issuer connection through request write, then write completion through complete response headers. Only the latter is compared to the two-second issuer header limit. |
| `body_us`, `verify_us`, `exchange_us` | Issuer body read, response checks and total exchange. These overlap the native action measurement. |
| `check_headers_us` | Complete headers for the independent checks before effect and before disclosure. |
| `status_us` | Historical readback following the action. A lost reply includes reconciliation and confirmation that a new challenge is refused. |

A successful issuer header interval ends after the complete headers pass validation. On a 503 the caller stops at the status line and charges refusal and teardown to the header measurement. Report those durations separately. Rebooting clears the guest page cache and the QEMU translation cache. The host filesystem cache can remain warm.

Report cold and warm phases separately. Preserve incomplete starts, failures, deadlines and the operation commitments alongside the successful distribution. A single guest characterizes this integration path. It cannot establish a remote site's tail latency, admission authority or packet cutoff.

### Database and test isolation

The gateway limits transaction-local lock waits to 400 ms and disables JIT in these short transactions. It reuses generic plans for repeated, indexed lookups. Every call still reads current rows. Challenge issuance checks the operation ID, outstanding operations and prior one-time use independently. The pending operation, submission and outbox entry are written by one statement. Its final insert must report exactly one row. Only an acknowledged commit permits the remote call.

Keep the duty's request pool independent of the reader and test owner teardown. Otherwise a retiring reader or owner can evict the session between first and warm use. The fixture uses a disposable local PostgreSQL test custodian and isolated namespaces. The production executor uses a scoped login and remote TLS. Exercise role restrictions and membership separately before commissioning. The test measures device-to-gateway and gateway-to-issuer TLS, including durable journal creation. It does not measure a remote executor database round trip.

For independent cold starts, stop the client guest cleanly between cycles, retain the disk and external journal commitment, then verify the next boot ID, NTP, artifact hashes and all previous journal entries. Never reboot in the middle of a timed request. Use the [QEMU lab runbook](../../../docs/qemu-lab.md) for hardware and launch options.
