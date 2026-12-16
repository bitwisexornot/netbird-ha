<!-- site_networks.md|infrastructure_files/native/site_networks.md|rev 4.1.0 -->
# Signed site network inventory

Use `site_networks.py` to commission service networks without colliding with existing NetBranch overlays. Each named location points to a reviewed Management account. A campus with 64 locations on one tenant can declare all 64 names on a single source. They share the same observed overlay pair. A second independent account must have disjoint IPv4 and IPv6 networks. The downstream allocator chooses and durably reserves **one separate service prefix per location** outside every observed overlay and every other reserved range.

This is a read-only snapshot of occupied overlay space. Nothing in this command assigns peer addresses, updates Management, grants access or advertises a route. Before advertising a service subnet, its owner must also check local LANs, container networks, VPNs, appliance ranges, existing routes and other tenant reservations. Keep an authoritative site-to-prefix ledger. Append locations without reassigning old prefixes when names sort differently. Do not reuse a location key after decommissioning. Route each reserved prefix through approved gateway peers with explicit source groups, destination services, firewall policy and a return path. An inventory by itself establishes neither reachability nor permission.

For direct-only endpoint policy, [commission a dedicated TLS service front](SERVICE_FRONTS.md) on the destination peer. Use a one-way TCP rule for the approved callers and port. A signed inventory helps identify address conflicts. The service requires its own signed approval and an independent check of the live LAN path.

## Commission the observer

Use Python 3 with `python3-cryptography`, `/usr/bin/psql` from PostgreSQL 17 or later and a dedicated local user such as `nb_site` with its own primary group, no login shell and no administrative memberships. Install the script as a root-owned read-only file in `/usr/local/libexec/netbranch/`. The independent Python utility and its tests are distributed under [BSD-3-Clause](site_networks.LICENSE).

A database administrator creates a dedicated reader on each relevant Management primary. Adjust the database name to the deployment. Do not grant write access, membership of another role, or an exception to row-level security.

```sql
BEGIN;
CREATE ROLE nb_site LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
ALTER ROLE nb_site SET default_transaction_read_only=on;
GRANT CONNECT ON DATABASE netbranch TO nb_site;
GRANT USAGE ON SCHEMA public TO nb_site;
GRANT SELECT (id,network_net,network_net_v6,network_serial) ON public.accounts TO nb_site;
GRANT SELECT (singleton,version,tenant) ON public.authority_site TO nb_site;
GRANT SELECT (id,active,deployment_id,organization_id,config_digest)
  ON public.authority_deployment TO nb_site;
COMMIT;
```

Use peer authentication on `/run/postgresql` with a server owned by `postgres`. For a remote primary, set `host` to its lower-case DNS name and add `caFile` and `passFile` absolute paths under `connection`. Protect the CA as root-owned and the PostgreSQL password file as `nb_site` mode `0400`. Use an exact host, port, database and user entry. Set a unique SCRAM secret through a protected commissioning channel and restrict server access to the observer. The client requires TLS 1.3 with full hostname verification, SCRAM-SHA-256 and channel binding for remote connections. It ignores ambient PostgreSQL connection settings.

Keep the profile and key under `/etc/netbranch/site-networks/`, owned by root with group `nb_site` and mode `0750` for the directory. Use `root:nb_site` mode `0640` for the profile. Generate a separate Ed25519 signing key once. Retain the 32-byte raw private seed as `nb_site:nb_site` mode `0400`. Distribute its 32-byte raw public key through a separate authenticated channel and pin it before importing any snapshot. The following root command refuses to overwrite an existing seed.

```sh
install -d -o root -g nb_site -m 0750 /etc/netbranch/site-networks
install -d -o nb_site -g nb_site -m 0750 /var/lib/netbranch-inventory
cd /etc/netbranch/site-networks || exit 1
/usr/bin/python3 -IB <<'PY'
import os, pwd
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
user = pwd.getpwnam("nb_site")
os.umask(0o077)
seed = os.urandom(32)
with open("seed", "xb") as out:
    out.write(seed)
    out.flush()
    os.fsync(out.fileno())
    os.fchmod(out.fileno(), 0o400)
    os.fchown(out.fileno(), user.pw_uid, user.pw_gid)
key = Ed25519PrivateKey.from_private_bytes(seed).public_key()
with open("public.key", "xb") as out:
    out.write(key.public_bytes(Encoding.Raw, PublicFormat.Raw))
with open("allocation-exporter.der", "xb") as out:
    out.write(key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo))
PY
sha256sum allocation-exporter.der
```

For an allocator using X.509 SubjectPublicKeyInfo, install `allocation-exporter.der` through its trusted commissioning path and pin the digest of the complete 44-byte file. The raw key and DER key encode the same verifier. Their file digests differ. Never transfer the seed.

All ancestor directories must be root-owned, without group or other write permissions. Only the immediate inventory output directory belongs to the exporter. Use a local filesystem with directory locking, atomic rename and directory sync. Symlinks and hard-linked input files are refused. Keep the inventory private to the authorized allocator because it describes the internal topology.

## Enroll sources and publish

An illustrative `/etc/netbranch/site-networks/profile.json` follows. Replace all identifiers and the nonzero configuration digest from the approved active deployment record. Review the tenant and account independently. Never derive these pins from an untrusted export.

```json
{
  "revision": 1,
  "previousSHA256": null,
  "lifetimeSeconds": 900,
  "keyFile": "/etc/netbranch/site-networks/seed",
  "destination": "/var/lib/netbranch-inventory/sites.json",
  "sources": [
    {
      "deploymentID": "7e884328-ad32-4ff8-b8ef-c3acbb35a51d",
      "organizationID": "bc91e140-80c3-4d8c-a941-1839ee32d9c5",
      "tenant": "example",
      "accountID": "example-account",
      "configSHA256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      "locations": ["east", "north", "west"],
      "connection": {
        "host": "/run/postgresql",
        "port": 5432,
        "database": "netbranch",
        "user": "nb_site"
      }
    }
  ]
}
```

```sh
runuser -u nb_site -- /usr/bin/python3 -IB /usr/local/libexec/netbranch/site_networks.py \
    --config /etc/netbranch/site-networks/profile.json
```

Each source uses one repeatable-read, read-only transaction on an active primary. The site must use version 2 enforcement. The observer checks the enrolled deployment digest and identifiers against the live rows, rejects a privileged writer, and decodes the persisted Go `net.IPNet` address and mask. It accepts canonical private or shared IPv4 prefixes through `/30` and locally assigned `fd00::/8` IPv6 prefixes of length 48–120. Both families are mandatory. The observation budget is half the requested lifetime or 60 seconds, whichever is less. Independent primaries do not share a transaction, so revalidate before making any routing change.

List each deployment and account pair once. Use 1–256 unique location identifiers total, up to 63 lower-case ASCII characters starting with a letter and ending with a letter or digit. Internal hyphens and digits are allowed. Keep the same identity, source and networks for an existing location. Regressions in account serials, incomplete observations and collisions fail before replacement. No partial inventory is published.

Every refresh requires a root-controlled profile update. Set `previousSHA256` to the lowercase SHA-256 of the exact previous file, including the final newline, and increment `revision` by one. Retain the signed predecessor in place. Automation should pin the last accepted digest in an independent durable store, compare the exporter result with that record, and submit the next reviewed profile before expiry. A successful run prints the location count and digest only. Following interruption verify the signature and digest of the actual file before deciding whether the next revision is needed. Never delete a predecessor to bypass a refusal, weaken identity checks during failover or reset a consumer floor.

## Import contract

The file is a JSON object with exactly `payload` and `signature`, capped at 160 KiB. Canonical encoding uses ASCII, sorted object keys, no whitespace and one trailing LF on the whole envelope. The signature is 128 lower-case hexadecimal characters encoding Ed25519 over `b"netbranch/site-networks\x00" + canonical(payload)`, without a trailing LF in the signed bytes.

The payload contains only `kind` equal to `netbranch.site-networks`, `revision`, `issued`, `expires` and `sites` sorted by `site`. Timestamps are integer Unix seconds with lifetime 30–3600 seconds. Each entry contains exactly `site`, `deploymentID`, `organizationID`, `tenant`, `accountID`, `serial` and `networks`. The latter is the ordered pair of canonical IPv4 then IPv6 CIDRs. Revisions are positive integers up to 9007199254740991. Account serials use the same bound and allow zero.

Validate canonical bytes, duplicate keys, signature, time, identities, expected site set, serials and persisted revision before consumption. Multiple locations sharing a source must agree on all source facts. Reject overlaps between independent sources. On an expired or missing observation, suspend new allocation and routing changes. Existing policy enforcement remains the responsibility of Management and the site gateways.

## Verification

Run `python3 -B test_site_networks.py -v` from this directory inside a disposable guest. For the live PostgreSQL exercise supply an enrolled one-source profile and a second, nonoverlapping account on the same Management primary. Run as root only inside QEMU. The exercise uses a separate signing key and output under `/run` and executes the observer as `nb_site`.

```sh
python3 -B test_site_networks.py --config /etc/netbranch/site-networks/profile.json \
    --second-account another-account
```
