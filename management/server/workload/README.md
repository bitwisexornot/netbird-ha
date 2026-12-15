<!-- README.md|management/server/workload/README.md|rev 2.0.0 -->

# Private credentials

This optional service admits one deliberately small set of operations on separate private hosts. The normal Dashboard, human login, peer registration, proxy registration and service identities cannot use these credentials. Leave `credentialFile` and `credentialSHA256` absent from the deployment when the prerequisites below are missing. No listener is then expected. Never publish these hosts through a shared ingress or reverse proxy.

| Family | Device request | Authority service | Purpose | Maximum approval |
| --- | --- | --- | --- | --- |
| machine | `POST /private/v2/machine` | TCP 9546 | Enroll one named device and peer once, then request a new connection epoch | 24 hours |
| setup | `POST /private/v2/setup` | TCP 9547 | Redeem a prerequisite for one linked machine | 15 minutes |
| pat | `GET /private/v2/peer-status/{target}` | TCP 9548 | Read only whether the owner's named peer currently qualifies for service | 1 hour |

A PAT returns one eligibility bit. No list, administrator action, enrollment or delegation is available. A setup result grants no packet access. The machine service records enrollment and short connection epochs. **No unattended tunnel or general mesh access is enabled.** The machine transport here is private HTTP/1.1 over TLS 1.3 with an independent X25519 peer challenge. A future packet consumer must independently prove the exact peer and machine, check `credential_v2.machine_epochs` against the writer, match the exact current rights digest, and enforce every destination and deadline even during process death or partition. A readback receipt is never usable as a ticket. Do not substitute a human peer, automation flag or legacy setup key.

## Prepare the writer and service accounts

1. Verify the approved deployment, independently signed archive, both installations, the two protected configuration digests and migration records. Install generation 2 Management authority and issuer state. Check the CLI stream has an acknowledged live head, a complete sponsor projection and current mapped entitlements. Stop all writers when taking the reviewed backup and applying the schema. Reconcile any existing active or pending identities first. Quarantine old setup and personal-token records under restricted custody, retain opaque evidence and verify rejection on every human route. No old credential may be imported.
2. Use separate, dedicated non-owner PostgreSQL logins for import, one executor per family, retirement and read-only audit. Deny inherited roles, role switching, superuser, schema creation, replication and row-security bypass. Remove public create privileges. The schema owner alone installs `schema.sql` once on the Management writer. It adds a persistent peer family constraint to `public.peers` and a withdrawal trigger to `public.issuer_fence`. Invalid historical peer encodings must be investigated before migration. Keep peers and tombstones together across restore.
3. With a protected psql service profile containing verified TLS parameters, run the commands below as the migration custodian. Repeat the second invocation with a different executor for each approved family. Login names shown are examples. Supply backup, audit and approval evidence through the site's protected procedures.
4. Verify each login has only the specified grants, cannot write another executor's rows or approvals, and cannot inherit the import or retirement grants. Review `roles.sql` and `schema.sql` together. The importer can stage approved rows, the executor verifies a keyed secret and updates its own reservations, and the retirement login can only append a terminal state. An independent read login sees only inventory and history. Local challenge verification and effect execution remain in one trusted service per family.

```sh
psql -X -v ON_ERROR_STOP=1 'service=nbha_migration' -f management/server/workload/schema.sql
psql -X -v ON_ERROR_STOP=1 'service=nbha_migration' \
  -v importer=nbha_private_import -v executor=nbha_machine \
  -v custodian=nbha_private_retire -v reader=nbha_private_read \
  -f management/server/workload/roles.sql
```

## Protected files and signatures

Use absolute, clean paths. Keep configuration under `/etc/netbird-ha`, with no symlinks or group-writable ancestors. Configure no environment overrides. The gateway rejects ambient PostgreSQL variables. Keep shared public evidence and approvals owned by root, mode 0640, group-readable only by their assigned service principals. Set private service directories to 0700. Per-duty keys, tags, device private profiles and DSNs require mode 0600 or stricter with only their consuming principal able to read them. Prevent access from the other family users, the Dashboard and peers. Keep import DSNs offline. All JSON fields shown in the corresponding structs are required unless explicitly tagged `omitempty`. Use UTF-8, exact case, no duplicates or extras. Digests are lowercase hexadecimal SHA-256 of the original bytes. Public key byte strings use canonical unpadded base64url unless specified otherwise.

| File | Contract and custody |
| --- | --- |
| `/etc/netbird-ha/deployment.json` | Reviewed deployment profile with `credentialFile` pointing to `/etc/netbird-ha/credentials/site.json` and `credentialSHA256` pinning those exact bytes. The database marker pins the deployment. Preserve those bytes in each installed service copy. |
| `/etc/netbird-ha/credentials/site.json` | `enrollment` in [activation.go](activation.go). Set `version` to 2. Supply `archiveSHA256`, `releaseFile`, `releaseKey`, `reviewKeys`, `boundaries` and `boundarySHA256` for both A and B, plus one `duties` entry mapping each enabled family to one owning `arm`, absolute `file` and `sha256`. Pin the four independent raw 32-byte Ed25519 public keys only after checking them out of band. |
| Release and boundary documents | Preserve original bytes and detached 64-byte signatures. Both arms reference the same signed release policy, approved artifacts, generation, migration, account, stream and enrollment revision. Every arm and duty requires separate Management key, mTLS identity, service identity, response signer, authority database enrollment, grant and policy. N1, N2 and N3 evidence authorize machine, setup and PAT respectively. N4 is also required whenever several families are selected. Setup requires machine on the same owner. Validate the independent network allocation and refusal tests offline. |
| `/etc/netbird-ha/credentials/{family}/duty.json` | `duty` in [gateway.go](gateway.go). Include `grant`, `executor` login, `postureSHA256`, owning `arm`, independent `issuerGrantSHA256` and real `issuerPolicySHA256`, separate `reviewOperationA` and `reviewOperationB` UUIDs, fresh `ownerStepUpSHA256` and the family-specific fields below. The site's signed reference covers every byte. |
| `executionDSN`, `importDSN` | Different absolute file paths. Each contains one PostgreSQL URL using an explicit user, host, port and database with `sslmode=verify-full` and `sslrootcert`. Pin an approved server name and CA. Provide the client's own `sslcert` and `sslkey` or `passfile` where appropriate. TLS 1.3 and a writable server are required. Only the offline import environment should have the import secret. |
| `transport` | `Config` in [transport/client.go](../issuerstate/transport/client.go). Use the exact private numeric address and port, source IP, DNS host including port, CA, numbered CRL and minimum CRL number, service-specific client certificate and key, leaf pins and independent response signing public key in hex plus its SHA-256. `signerFile` is the separate raw 32-byte Management signing seed. |
| Listener | Set `listen` to one private numeric IP and port matching the approved origin, `source` to the sole private device address, `certFile` and `keyFile` to the gateway PEM pair, `leafSHA256` to its DER pin, `clientCAFile` to the device issuer. Use a separate random raw 32-byte `challengeFile`. The device certificate needs clientAuth, the configured Ed25519 key and exact leaf fingerprint. |

The release requires detached signatures from `release` and `migration`. Each boundary and the site require `migration`, `credential-reviewer-a` and `credential-reviewer-b`. Sign the contract domain, slash, exact role name, one NUL byte and the unchanged file bytes with Ed25519. The release and boundary domains are their literal `contract` fields. Use `netbird-ha/credential/v1/site` for the site. Append `.<role>.sig` to each signed path. Keep private signing keys offline. A release or changed trust set requires new review. Independent endpoint probes and live writer checks still apply. When placement is configured, grant the private service group read-only access to the root-owned observation file. Startup and use require a fresh healthy observation for the installed allocation.

## Issue and commission

1. Obtain a fresh human step-up for this exact purpose and intended recipient. Record original staging time, owner, specific local ACL target, predecessor or absence, device posture and expiry. Separate request, review and signing duties. Prior stages and pending review remain offline and convey no entitlement. The independent authority also requires an active factor and two current approvals for its original database-computed policy digest. A local signature cannot stand in for a remote vote.
2. The recipient generates an Ed25519 identity and a separate X25519 peer key for machine or setup. Use the same approved device and peer for a linked pair. For setup and PAT create a separate X25519 delivery key. Keep private material on the endpoint. Validate all public values and custody independently. File-based keys require a protected host. Do not enable the service where non-exportable keys are mandatory.
3. Build `Grant` and `Binding` as defined in [policy.go](policy.go). Use fresh distinct UUIDs for credential, sponsor, account alias and target. Bind `localAccount` to the exact retained account identifier. For PAT, `localTarget` is the actual peer ID owned by that sponsor. Use the canonical private HTTPS DNS origin including explicit port, exact method and route from the table. Supply the device's raw Ed25519 public key, DER leaf pin and raw peer public key where applicable. `verifierBinding` is 32 independent random public-reference bytes in hex, unrelated to any secret. `stagedMS` is the original staging time in UTC milliseconds. Neither approval retry nor connection extends `expiresMS`. `leaseCapMS` is 1–5000 for machine and zero otherwise. Use empty strings for absent link, local target or peer. Linked credential IDs must be reciprocal.
4. The duty field `rightsFile` identifies the reviewed original file. Its format is Go compact JSON with no trailing newline, in the exact field order below. Every list is present, unique, ascending and at most 32 items. Machine permission `machine.connect` requires explicit private host CIDRs, service UUIDs, numbered ports and protocols `tcp` or `udp`. Setup permits only `setup.redeem` and empty destination lists. A PAT permits only the following bytes.

```json
{"version":1,"permissions":["peer.status.read"],"cidrs":[],"services":[],"ports":[],"protocols":[]}
```

5. Prepare the offline `issuance` file in [agent.go](agent.go). It contains `binding`, `grant`, the recipient's raw public `recipient` key in base64url, `pepperFile` with a dedicated random 32-byte verifier key and a fresh protected `output` path. For machine use empty strings for recipient and pepper. Run `credential-agent -config /secure/commission.json -action provision` exactly once. The output contains public proof and scope commitments, a keyed verifier and, where applicable, an encrypted one-recipient delivery. Keep the verifier with its private service. Distribute only the delivery envelope to the verified recipient. Never send plaintext, verifier or private material to the remote authority. The server requires `verifier`, `keyID` UUID and `pepperFile` for setup and PAT. Machine uses empty strings for all three.
6. Submit only the approved opaque commitments and enrollment metadata to the independent authority. Require the actual policy digest, two votes and the protected activation evidence. Complete all signatures and database approval before proceeding. Install the same reviewed file bytes at the designated owner. Use the offline protected path for the single import. Verify the inventory and private negative tests before enabling its matching service. Never operate both hosts as owners of one credential.

```sh
credential-gateway -config /etc/netbird-ha/deployment.json -family machine -import
credential-gateway -config /etc/netbird-ha/deployment.json -family machine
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

With the restricted read login, examine `credential_v2.inventory` and `credential_v2.history` in UTC. For approved suspension, revocation, replacement or loss, the separate custodian inserts the credential UUID and reason into `credential_v2.retired`. Reasons are `suspended`, `revoked`, `replacement` or `lost`. These are terminal. Retire both sides of a compromised pair and withdraw the remote policies. Verify short epochs disappear, the connection fails, credentials are rejected and the audit event is durable before authorizing a successor. Withdraw the peer and stop the service on ambiguity. After a restore, block service until both journals, terminal floors and the live issuer head have been reconciled. Retain audit data under the site's restricted retention policy.

## Wire and testing

See [openapi.yaml](openapi.yaml). Single-use challenges last at most 30 seconds. An operation includes a fresh UUID and a separate random 32-byte nonce. The request commitment uses length-framed SHA-256 fields in order, as implemented by `Grant.intent`, with domain `netbird-ha/credential/v1`, label `request`, method, route, target UUID, revision, action, decimal zero and the hex SHA-256 of an empty payload. It excludes all transport secrets. The authenticated device signs the challenge, intent and device leaf commitment. The gateway additionally verifies possession of the machine's X25519 peer key. Every effect requires a signed authority response for the exact operation within five seconds or an earlier policy cutoff. Credentials never enter URL parameters or reusable sessions.

Compile `./management/server/workload` with `go test -c`. Run its executable only in the disposable Debian guest. Run `-test.run '^TestReviewCustody$'` with root-owned private test inputs. Run the remaining suite as the guest postgres OS account with `-private-v2-db` and a private NIC. It creates and removes fresh random databases and temporary NOLOGIN roles. Optional `-private-v2-vectors` and `-private-v2-live` require sealed synthetic interoperability fixtures. No approval data, real site configuration or private keys belong in the repository.
