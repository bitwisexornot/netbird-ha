<!-- COMMISSIONING.md|docs/COMMISSIONING.md|rev 4.1.0 -->
# Commission an empty NetBranch site

Start with empty, dedicated databases. Set `eventDSNFile` to the separate event writer secret. If access logs have their own database, set `accessLogDSNFile` to the corresponding protected provisioning secret. Otherwise leave that field out and use the primary for access logs. Keep all three endpoints consistent with the runtime HA file. Store every maintenance secret offline after commissioning. Each service uses its own restricted database credentials.

The reviewed plan binds the selected stores and their current database identities. The tool creates the current tables and peer uniqueness indexes directly. Management verifies the signed site receipt, peer constraints, event and access tables on startup and refuses missing state. The online service cannot convert an older database. Only `status` confirms a completed deployment after response loss.

Start with an empty Management database and a separate events database. An installed site is never input to this procedure. Do not point a new deployment at a populated store, replace its receipts with an empty schema or delete a signer floor. Stop on any uncertainty about ownership or an earlier writer.

## Before any listener starts

1. Use [native build and deployment](BUILD_DEPLOY.md). Prepare the server, clients, portal guard and tools from the same source. Check digests against the artifacts that each role will actually run.
2. Select an isolated Management network and an overlay range. Fix one issuer, two HTTPS portal origins, the issuer CA, the exact publication URL and current signed keyset floor. Follow [trust enrollment](IDENTITY_TRUST.md). Review the issuer, tenant, organization, deployment and both stream identifiers together. Do not reuse commissioning keys as token signers.
3. Prepare the authority database, per-role service accounts and separate maintenance credentials. Use PostgreSQL 17.11 or later, UTF-8, SCRAM, durable commits, a writable primary and verified TLS. Store only protected references on disk. The signing identities for identity review, network review and custody must be independent. Keep the offline keys off the replicas.
4. Put the reviewed [deployment](../infrastructure_files/native/deployment.example.json), protected database connection file, commissioning input, review keys and detached signatures on the maintenance host. Use a root-controlled directory with mode `0700` and files `0600`. Do not send secrets through flags. The example below illustrates the shape only. Replace IDs, assign a fresh operation, and set a future Unix expiry within the next 24 hours.

```json
{
  "deploymentFile": "/etc/netbranch/deployment.json",
  "dsnFile": "/etc/netbranch/admin.dsn",
  "eventDSNFile": "/etc/netbranch/events-admin.dsn",
  "operationID": "540c7186-1e29-4caa-861f-8bc2d62ebe64",
  "expires": 0,
  "accounts": [
    {
      "id": "site01",
      "owner": "354e83a7-f319-4476-a9af-32af8da27d45",
      "users": [],
      "sshUsers": ["operator"],
      "vncUsers": ["operator"],
      "icmp": false
    }
  ]
}
```

## Approve the exact plan

Use the maintenance account. The `plan` output includes the target database identity and the deployment, schema and trust commitments. Retain the final newline. Confirm every tenant and account owner before signing. A role name or OS account is never proof of the host administrator grant.

```sh
umask 077
cd /etc/netbranch
tool=/srv/netbranch-build/bin/netbranch-commission
"$tool" -config "$PWD/commission.json" -trust "$PWD/trust.json" -action plan > plan.json
```

The three Ed25519 signatures each cover the ASCII prefix `netbranch/commission/`, the respective duty name (`identity`, `network`, `custodian`), one zero byte, and the exact plan. Present the detached signatures once on the same target. Keep the reviewed plan and hash in independent custody.

```sh
"$tool" -config "$PWD/commission.json" -trust "$PWD/trust.json" -action apply -signatures "$PWD/signatures.json"
"$tool" -config "$PWD/commission.json" -trust "$PWD/trust.json" -action status
```

A lost response requires `status` with the **same** files, operation and database. A confirmed result must equal the planned SHA-256. Do not submit a second decision to find out what happened. Investigate any absence or disagreement with the database owner before allowing service.

## Bind the services

Install [protected service profiles](../infrastructure_files/native/INSTALLER.md). Use separate credentials for each issuer reader and its database role. Verify the authenticated [feed](ISSUER_STATE.md) and positive and negative state before placing traffic. Prepare the same peer-signing key and store selector on each Management replica. Configure different Signal instance IDs, a common envelope key and independent TLS leaf keys. Enforce peer authentication at Signal and Relay.

An initial owner record is a local binding, not a password or a network lease. Obtain explicit directory roles, independently reviewed policies and a new attended sign-in. Verify host-key checks, revocation and tenant separation before permitting host access. Keep private resource and workload listeners unreachable until their own application and credential proofs are available.
