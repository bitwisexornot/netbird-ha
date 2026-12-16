<!-- placement.md|infrastructure_files/native/placement.md|rev 3.0.0 -->
# Independent placement and local witness

Use this procedure when a protected deployment shares a site with another network product. Keep each product in its own guest on each arm, with its own NICs, administrators, routing policy, DNS authority, service identities, firewall manager and storage. A container, an extra network namespace or a service-only process on a shared host cannot establish this boundary. Record shared hypervisor dependencies separately. Neither peer reads the other's mutable configuration. The NetBranch observer only reads the local kernel. It never modifies another service's routing or firewall rules.

## Prepare the host

1. Install Debian 13 packages `python3`, `python3-cryptography`, `iproute2` and `nftables` from your verified distribution. Reserve a dedicated `netbranch-placement` group. Grant Management read-only membership for allocation and observation readback. Do not make the service account a writer.
2. Install `placement.py` at `/usr/libexec/netbranch/placement.py` as root, mode 0644. Install `placement.service` under `/etc/systemd/system` as root, mode 0644. Verify these files against the reviewed release. Use `systemctl daemon-reload`. Leave the observer stopped while commissioning.
3. Create `/etc/netbranch/placement` and `/run/netbranch-placement` owned by `root:netbranch-placement`, mode 0750, and `/var/lib/netbranch-placement` owned by root, mode 0700. Keep all ancestors root-owned without group or other write permissions. Use mode 0640 with the placement group for `allocation.toml`. Keep all other input files root-owned mode 0600. Do not use links. Service start recreates the runtime directory after reboot.
4. Verify clock synchronization. Run `sudo /usr/bin/python3 -I -B /usr/libexec/netbranch/placement.py inventory` from the initial network namespace. Protect this output as site-sensitive. The snapshot records the machine, namespace, kernel interfaces, addresses, policy rules, routes, resolver digest, listening transport endpoints and service UIDs, firewall table names and tool digests. If a socket's process lives in another namespace, stop and investigate. A dual-stack wildcard reserves both families. A process or system unit carrying either former table or mark override must be corrected.
5. Capture inventories independently before installation, after starting the reviewed service set in isolation and again after first peer login or route refresh. Compute SHA-256 over the exact stdout bytes, including the final LF. Use an admission-denied commissioning network and verify both start orders. Never make a positive observation manually. Rehearse a cold restore before signing a placement.

## Reserve the site

Have both site operators exchange the measured address and ownership inventories. Use the independent site planner to assemble the private, two-arm allocation TOML. Never copy the other application's keys or executable files. Embed no credentials. Require the original approved schema, pair, owner, generation UUID, increasing revision, exact UTC validity window, station and physical identity for each arm, four distinct guest and machine identities and the original integration, cold, running and refresh pins. Select `isolated-guests`. The alternative `routed-classic` requires a separate routing peer and an explicit RFC1918 ingress, plus independent route and end-to-end subscriber TLS review. An overlay or wildcard address cannot represent that ingress.

The NetBranch domain must reserve numeric table 7120, priorities 105 and 110, and mark value 113920 with mask 4294967040. The deployed filter table name is `netbranch`. A managed tunnel also reserves `netbranch_lease_` followed by the first 24 hex characters of SHA-256 of the UTF-8 interface name. Table and mark values are fixed in this release. Reject conflicting declarations. Include the actual observed interface and port, firewall and resolver ownership, approved zones, DHCP segments, LAN and exit route prefixes, and the available pools `100.64.0.0/10` and `fd00::/8`. The allocator fills bytes 1 through 7 at random beneath the ULA prefix. Preserve `10.240.0.0/20`, `10.64.0.0/13` and `10.255.0.0/18` for the other infrastructure. Neither a split DNS child zone nor a more-specific overlay route may intercept the other product. An unqualified default route is rejected.

Inventory IPv4 and IPv6 wildcard and exact binds, service UID, namespace of creation, advertised port translations, split DNS, DHCP, UDP and TCP 53, STUN, TURN, relay and tunnel ranges, HTTPS, NTP, certificate status and database dependencies. Review both the return path and the forward path for every control and application endpoint. Bind the original TOML bytes in `allocation.toml`. Provision two different Ed25519 SPKI public keys as `allocation-network.der` and `allocation-security.der`. Require detached 64-byte signatures in `allocation.toml.network.sig` and `allocation.toml.security.sig` from independent custodians. Each signs the ASCII contract identifier from the approved document, a slash, its exact lowercase role, one NUL and the original bytes. No line ending conversion is safe after signing.

## Export the measured NetBranch owner

Prepare `intent.json` separately on each guest. The exact fields are shown here with inert placeholders. Supply all required paths before use.

```json
{
  "arm": "A",
  "operation": "c5f6d42a-49b4-47e6-8f3f-5219c980b8b4",
  "sequence": 1,
  "state": "disabled",
  "applicationGeneration": "24825ce9-8923-412e-aa33-d81a0f4c4703",
  "tunnel": "wt0",
  "tenantNetworks": ["100.66.0.0/16", "fd20:820:4152:8200::/64"],
  "coldSHA256": "<measured before installation>",
  "runningSHA256": "<measured with reviewed services>",
  "refreshSHA256": "<measured after login>",
  "paths": [
    {
      "role": "management",
      "source": "192.168.40.11",
      "destination": "192.168.40.10",
      "interface": "ens4",
      "table": 254,
      "mark": 0,
      "protocol": "tcp",
      "port": 443,
      "next_hop": ""
    }
  ]
}
```

Include entries for `dashboard`, `cli`, `gateway`, `authority`, `audit`, `ntp`, `crl`, `database`, `dns` and `management`. Use additional entries for each issuer, backend, return path or underlay dependency. The empty next hop means on-link. A dedicated control guest with no local tunnel or routing-peer reservation may use an empty `tunnel`. Keep the infrastructure endpoints reachable independently of any tunnel whose admission depends on this witness. Keep operational state outside the public tree.

Run the script with `export` using the same isolated Python invocation. Save its exact output as `owner.json`. Have the two custodians independently check the digest, guest identity, application generation, explicit sequence and operation UUID, hashes and network claims. Sign the same framing as the allocation with domain `netbranch.placement.v1` and the exact output bytes. Store `owner.json.network.sig` and `owner.json.security.sig` in the same directory. No private signing key belongs on the target guest.

## Activate and recover

1. Use `cold` on the clean target before installing services. Use `commission` with the disabled signed state, then `receipt` to confirm the recorded operation. If acknowledgment is lost, read back the original operation UUID and digest. Replaying that exact request is safe.
2. Keep site ingress drained. Start the reviewed services locally. Issue a new owner operation with increased sequence and state `active` for the same allocation. Export, review and sign again, then use `commission`. Verify `receipt` on each arm. Commission the independent peer with its own tools. Neither receipt replaces the other.
3. Pin the deployment fields `placementFile` to `/etc/netbranch/placement/allocation.toml`, `placementSHA256` to the raw document SHA-256 and `placementWitness` to `/run/netbranch-placement/current`. Use `systemctl enable --now placement.service` after both approved observations. The observer checks approvals and the active receipt on every cycle. It verifies the measured refresh hash and route lookups before atomically publishing an observation. The validity window starts before the probes run and lasts at most five seconds. An error, stale observation or missing reader closes affected Management admission. Failed writes cannot prolong a previous observation.
4. Verify `running` and `refresh` after installation, first login, restart, DNS and uplink changes, privilege changes and restore. A changed inventory requires a reviewed replacement. Never train the observer automatically on a drifted host. Check actual service traffic, resolver choice, route symmetry and independent firewall protection. The observer is local evidence only. It cannot attest availability or policy on another guest.
5. Before changing the allocation, commission a new signed `disabled` operation against the original allocation. Confirm withdrawal on both sides and drain existing streams. Commission the replacement disabled generation with an increased revision, new UUID, distinct operation and higher sequence. Restore the approved network and repeat active commissioning. Back up the ledger independently. In case of lost or ambiguous ledger state, retain the evidence, withhold admission and reconcile the original operation with both custodians before restoring an entire signed generation.

## Verification limits

The local witness measures names, ownership, endpoints and kernel routing state. It cannot prove packet reachability through a different guest, physical fault independence, every firewall rule, or the meaning of a forwarded application protocol. Inventory evidence includes the exact reviewed fixture configuration. Confirm actual site listeners, lease-controlled traffic and both directions of TLS independently. The unsigned example above cannot activate admission.

## Optional paired observation

See the [signed site observation protocol](../../docs/SITE_OBSERVATION_V1.md) for the optional per-arm publisher, enrollment profile, signature, delivery and receiver rules. The local admission witness works without a publication profile.

## Private pull endpoint

The optional `placement-pull.service` sends only the local arm's original, signed positive record. A third party vendor can implement a receiver without any shell access, write access or access to the local signing seed. Keep the listener absent until its owners approve the allocation, TLS identities, network ACLs, recipient and order of activation.

1. Install `placement_pull.py` beside `placement.py` in `/usr/libexec/netbranch/`, both root-owned mode 0644. Install the unit as `/usr/lib/systemd/system/placement-pull.service`, mode 0644. Inspect the locked `netbranch-pull` account and the `netbranch-placement` group, assigning unique nonzero IDs under site change control. The program loads protected TLS materials as root, clears supplementary groups and drops to these IDs before binding. The service group may read public observations only. Keep private keys and other configuration inaccessible to that UID.
2. Allocate one `netbranch` socket with role `placement-pull`, protocol `tcp`, dedicated RFC1918 address on a protected underlay, its interface and namespace, `dual=false`, the service UID and `first=last` above 1023. Declare the private control front's distinct RFC1918 address in `advertised` and its unprivileged TCP port in `advertised_first`. The site owns transparent forwarding and both return paths. Allow only enrolled receivers. The public edge must never route here.
3. Install a private issuer chain, server certificate chain with the receiver-facing DNS SAN and unencrypted PEM key under `/etc/netbranch/placement/` as `pull-ca.pem`, `pull-cert.pem` and `pull-key.pem`. Use root mode 0600. Verify client-auth EKU, unique keys, certificate lifetimes and custody. Keep the signed observation profile and key separate.
4. Place a closed JSON object at `/etc/netbranch/placement/pull.json` containing `version` (integer 1), `host` (lowercase DNS name), `address` and `port` (exact bind), `observationSHA256` (lowercase hex SHA-256 of the original `observation.json`) and `clients` (one to four distinct SHA-256 hashes of allowed DER client leaves). Have each existing network and security owner sign the original file using domain `netbranch.placement-pull.v1`, slash, role, a zero byte and the complete file. Keep `pull.json.network.sig` and `pull.json.security.sig` beside it as raw Ed25519 signatures, root mode 0600.
5. Complete the cold check with the listener stopped. Run `python3 -IB /usr/libexec/netbranch/placement_pull.py check`, reload systemd and start the unit behind closed ingress before measuring running state. Complete active commissioning and start the signer. Restart the pull service on any trust change. For a compromised recipient, close the ACL and stop the service before reissuing approvals. A missing or unavailable signer withholds positive responses within the record's original five-second window.

Use a new mutually authenticated TLS 1.3 connection for each pull with the enrolled SNI. Send exactly `GET /placement/A HTTP/1.1\r\nHost: host:port\r\nConnection: close\r\n\r\n` using the assigned arm, actual DNS name and advertised port. A successful response is `HTTP/1.1 200 OK`, then `Content-Length`, `Content-Type: application/json`, `Cache-Control: no-store` and `Connection: close` in that order with CRLF and one empty line. Enforce the 2048-byte limit, exact length, no redirects, complete signature checks, freshness and durable replay protection. The service accepts at most eight simultaneous authenticated requests and 32 per monotonic second. Treat non-200 replies, wrong pins, silence and excess bytes as unavailable. Renew after fresh approvals on either side. Never queue, re-sign or extend a record.
