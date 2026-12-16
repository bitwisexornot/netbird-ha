<!-- IDENTITY_TRUST.md|docs/IDENTITY_TRUST.md|rev 4.0.0 -->

# Enroll the third-party identity service

This fork has a single human identity contract. The Dashboard signs in at its own HTTPS origin. Native clients sign in at a second, independently enrolled origin. Each origin has one fixed audience, an independent service grant and a separate TLS identity. Both portals must issue under one approved issuer, public signing set and organization. Neither the external token nor a user-supplied Management URL can select a tenant, sign-in origin or key endpoint.

Existing deployments need an offline configuration review, a [principal migration](../management/tools/principal-migrate/README.md) and a coordinated cluster fingerprint transition. Do not use an old Management, Combined, Dashboard or client build against the migrated site. Place retired provider data, session keys and credentials under separate offline custody before the change.

## Enroll one site

Use [identity.example.json](../infrastructure_files/native/identity.example.json) as the complete ten-field object. In Combined YAML put it under `server.identity`. In [standalone Management JSON](../infrastructure_files/native/management.example.json) put it under `Identity`. The profile is embedded in the service file. The separate identity file below is an input to the offline converter.

```yaml
server:
  deploymentFile: /opt/netbird-ha/service-config/deployment.json
  managementHAConfigFile: /etc/netbird-ha/secrets/management-ha.yaml
  identity:
    version: 1
    issuer: https://auth.example
    jwksURL: https://console.example/.well-known/jwks.json
    caFile: /etc/netbird-ha/trust/issuer.pem
    dashboardOrigin: https://console.example
    clientOrigin: https://login.example
    tenant: site-one
    refreshSeconds: 240
    maxStaleSeconds: 300
    peerLeaseSeconds: 900
```

This fragment needs the rest of the service settings. Both launchers require the [protected Management database and Redis profile](../infrastructure_files/native/management-ha.example.yaml), including a single-node deployment. The [generation-two deployment](ISSUER_STATE.md) is mandatory alongside the public identity profile. Use `ManagementHAConfigFile` and `DeploymentFile` for standalone JSON. Supply an explicit canonical unicast IP plus port for each service listener. Collect Management metrics on the local IPv4 loopback interface. Keep the primary PostgreSQL and activity databases distinct. Omit a separate cache Redis URL. Preserve the existing 32-byte datastore encryption key as standard base64. An existing encrypted site cannot recover its data from a newly generated key.

| Field | Contract |
|---|---|
| `version` | Integer 1. Reject incomplete or unknown identity settings. |
| `issuer` | In a paired deployment use exactly `https://` followed by a lowercase DNS name with at least two labels and an alphabetic final label of 2–63 characters. An optional decimal port must be 1–65535 without leading zeros. Limit the complete identifier to 128 ASCII bytes. Omit credentials, paths, trailing slash, query and fragment. An explicit `:443` is part of the signed issuer identifier. Preserve the exact spelling everywhere. |
| `tenant` | Use 1–512 visible ASCII bytes and map exactly one reviewed external organization to the local tenant. MCP requires a tenant of 1–128 ASCII letters, digits or characters from `_.:-`. |
| `dashboardOrigin`, `clientOrigin` | Two distinct canonical HTTPS origins. Lowercase DNS host or canonical IP literal, optional explicit non-default port, no credentials, slash, query or fragment. The audience is fixed to `netbird-dashboard` or `netbird-cli` by route. |
| `jwksURL` | One HTTPS origin followed exactly by `/.well-known/jwks.json`. It can be a separate approved public mirror. |
| `caFile` | Absolute clean path to a PEM bundle containing only trusted CA certificates. Every verifier needs trust for the server names it contacts. No discovery, public client certificate or automatic redirect. |
| `refreshSeconds`, `maxStaleSeconds` | Integers satisfying `1 <= refreshSeconds < maxStaleSeconds <= 300`. Verified admissions trigger refresh on demand. The hard deadline runs from the beginning of a successful fetch. |
| `peerLeaseSeconds` | Integer 15–3600. Further limited by the signed expiry and local policy. A new login generation alone cannot extend an existing tunnel lease. |

The generic token verifier accepts opaque issuers for standalone use. Before pairing an existing site, check the identity profile, deployment, feed scopes, resource policies and MCP trust against the same signed issuer. The examples use `https://auth.example`. Changing a signed identifier requires a reviewed migration and fresh credentials. Never trim or rewrite an existing token to make it match.

Sign in through the enrolled portal, using `POST /session` on `dashboardOrigin` for the browser or `clientOrigin` for native enrollment. The issuer identifies the signer and supplies no login route. The Dashboard and native gateways use separate service identities and origins. The native gateway requires a fresh one-time code.

### File ownership and credentials

Keep absolute paths under administrator-controlled directories. Avoid symlinks, writable path components and user-provided trust roots. The following placement matches the [native installer](../infrastructure_files/native/INSTALLER.md).

| Location | Access and contents |
|---|---|
| `/etc/netbird-ha/server.yaml` | Root-owned `0600` source. The installer prepares the service copy as `root:nbha-server` mode `0640`. A standalone service needs a similarly protected JSON file readable only by its owner and service group. |
| `/etc/netbird-ha/trust/issuer.pem` | Public CA bundle, root-owned `0644`, parent `0755` or stricter with service traversal. Never include a private key. All Management nodes must load identical trust bytes. |
| `/etc/netbird-ha/secrets/management-ha.yaml` | Service-owned `0400` or `0600`. Give its referenced DSN and Redis URL files the same protections. Use one nonempty line per secret file. Require verified TLS and the approved CA for remote PostgreSQL. |
| `/etc/netbird-ha/migration/` | Root-owned `0700` scratch directory. Store private source copies, the approved `identity.json`, mapping records and conversion candidates as distinct regular files with mode `0600`. Keep these out of the web root, source distribution and support bundle. |
| Linux native client | Enroll `/etc/netbird-portal/portal.json` with `managementOrigin`, the canonical expected `subject` UUID and the same `identity` object using a client-local CA path. Use root ownership through the path with no group or other writes. Limit read access to the authorized local account. The client's private `.netbird-portal` directory in its home holds the issuer epoch record. |
| Windows and Android client layouts | Windows resolves `NetBird-Portal` from the ProgramData and LocalAppData known folders for enrollment and private state respectively. Restrict writes to the designated administrators and enforce per-user state ACLs. The Android binding expects the app's private `no_backup` directory, private `portal.json` and CA files, and an `epochs` directory. These layouts do not establish platform qualification. |

## Review an existing configuration offline

Install Debian or Ubuntu packages `python3` and `python3-yaml` for the [converter](../infrastructure_files/native/convert_identity.py). Run it on a protected copy of the previous service file. The source and profile must have mode `0400` or `0600`. The tool accepts one Combined YAML or standalone JSON document, an independently approved profile, and a Management HA reference. Omit `--management-ha` if the existing service already contains the approved path.

```sh
python3 -IB infrastructure_files/native/convert_identity.py \
  --kind combined \
  --config /etc/netbird-ha/migration/old-server.yaml \
  --profile /etc/netbird-ha/migration/identity.json \
  --management-ha /etc/netbird-ha/secrets/management-ha.yaml
```

For standalone, change the kind to `standalone` and select the protected old Management JSON file. A successful dry run reports operation names, field paths and mandatory manual reviews. Exit 2 indicates a blocker. Resolve incompatible stores, stale cache selectors, conflicting identity profiles or unrecognized fields before retrying. Leave the original file and databases untouched.

For a machine-readable candidate, repeat with `--candidate /etc/netbird-ha/migration/identity.patch.json`. This writes a **new**, exclusively created `0600` JSON Patch in a caller-owned `0700` directory. The patch removes retired provider settings and adds only the approved profile and a missing HA file reference. It never copies datastore keys, application secrets, provider credentials or session state. It cannot modify the service, databases or live network. Review the patch against the exact source used for planning. For YAML, apply the operations to the decoded document in an isolated editor and reserialize as one YAML document. Preserve unrelated service settings. Do not install the patch file as a configuration.

Configuration conversion cannot establish principal ownership. The [offline migration owner](../management/tools/principal-migrate/README.md) must independently review bindings, group sources, unresolved identities, suspensions, invitations, service accounts and all existing owners. Check the [cluster transition tool](../management/tools/identity-cutover/main.go) against the approved change before starting any new replica. Refuse mixed software or trust generations. Keep the standalone JSON document within 1 MiB. A second value, a repeated member or two case-equivalent keys at any depth cause rejection. Validate the complete configuration with the matching binary in isolation. Only the service performs all nested-field, secret-content, datastore, certificate, key publication and current policy checks.

## Verification boundaries and operations

Management fetches the public signing keys over TLS 1.3 with a verified server name and dedicated CA pool. The request has no service credentials, proxy from the process environment or redirects. The total timeout is ten seconds. Require an untransformed response with no redirect location or cookie. An HTTP Age header must be absent or a single zero. A downstream cache must revalidate at the source. Validate a JSON body of at most 128 KiB, including the terminating LF. The configured public mirror must preserve the five publication headers defined in [publication.go](../shared/auth/jwt/publication.go), exact issuer, signing purpose, version 1, canonical positive signed 64-bit epoch and lowercase SHA-256 over those exact bytes. TLS authenticates the server. The digest detects byte disagreement.

Accept 1–256 strictly ordered unique key IDs with ES256 signing keys on P-256 and fixed-width 32-byte coordinates. A malformed publication suspends new admissions. Transient provider unavailability allows an already verified snapshot only through its original hard deadline. Requests for unrecognized keys share a bounded refresh and a 30-second cooldown. Failed fetches have a five-second cooldown. Stage a replacement public key at every mirror before using it to sign. Retain the previous public key through the last approved lifetime unless emergency policy requires withdrawal.

Each Management admission checks the issuer epoch and digest against PostgreSQL `authority_site`. A lower epoch, different bytes at the same epoch or a lost authority connection prevents admission. Secure the client epoch record and its parent. A stale `.lock` directory after an interrupted file update requires operator reconciliation with the highest confirmed issuer epoch before recovery. Never discard it and silently trust an older key set. A restarted verifier must fetch fresh authenticated keys. Keep system clocks synchronized. Investigate a clock refusal before restarting.

The verifier accepts only a compact ES256 credential of at most 7,168 bytes. It checks the protected header, unique JSON names, canonical unpadded encoding, signature, immutable issuer, canonical subject and generation UUIDs, scalar route-specific audience, integer times, a 15–3,600 second signed lifetime, preferred username and a distinct string array of up to 64 groups. Names and email are optional display data. The CLI requires a [peer commitment](ISSUER_STATE.md#withdrawal-scope). Other audiences reject that field. Directory order carries no privilege. Management sorts a copy, refuses duplicates and checks the complete mapped generation against the local policy. No name, label or email confers local ownership. An approved principal binding and current account policy are separate checks.

**Withdrawal limit.** Signature validation alone cannot observe remote logout. The paired reader consumes generation retirement and a correlated peer event to end only the matching lease. Local erasure of the credential is independent of remote session revocation. Until a terminal record arrives, short map horizons and the original lease expiry bound access. Verify actual packet denial independently.

## Repeat the focused guest checks

Inside full-system Debian 13 QEMU, provision Python 3, PyYAML and the public CA package. The offline tests use a temporary configuration tree, a synthetic datastore key and one local trust certificate. No live service or deployment credentials are needed.

```sh
python3 -IB infrastructure_files/native/test_convert_identity.py
```

Compile `./shared/auth/jwt` as an amd64 race-enabled Go test binary with the matching fork toolchain and the guest ABI. Record its digest before transfer and after arrival. In the guest run the complete binary with `-test.v -test.timeout 15m`. The local TLS fixture covers strict claims, route isolation, publication validation, failed refresh, rotation, rollback, file protection and concurrency. Qualify real third-party TLS, two enrolled origins, PostgreSQL admission, peer lifecycle and actual packet withdrawal separately.
