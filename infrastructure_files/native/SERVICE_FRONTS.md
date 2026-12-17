<!-- SERVICE_FRONTS.md|infrastructure_files/native/SERVICE_FRONTS.md|rev 4.1.0 -->
# Publish one TLS service on a direct peer

Use a service front when an enrolled Linux peer should expose one approved TCP application to a limited group of other peers. The listener accepts connections on the peer's exact overlay address. Its outgoing socket uses an independently verified LAN address and device to reach a single backend. The original TLS bytes, SNI, certificate verification and application authorization pass between the client and the backend. The backend sees the front host's LAN source address.

```mermaid
flowchart LR
  P["Enrolled client"] -->|"WireGuard and one TCP policy"| L["Destination peer on wt0"]
  L -->|"Fixed LAN source and destination"| A["TLS application"]
```

There is no route advertisement or IP forwarding. The client cannot select another destination. This model works with a direct-only endpoint policy. It does not make a subnet reachable. The front checks the start of a TLS ClientHello before opening the LAN connection. It has no TLS keys and cannot authenticate a user, inspect a request path or enforce a virtual host. Use a dedicated backend socket with no unrelated virtual hosts. Keep certificate checks, hostname verification and application authorization enabled. An application requiring a resource decision must retain its own enforcement point.

## Prepare the host and authorization

1. Use a Debian 13 or Ubuntu 26.04 Linux peer running systemd with Python 3.11 or later, `python3-cryptography` and `iproute2`. [Verify the host clock](time-sync/README.md) before commissioning. Keep the time server, management connection and every service required for initial sign-in reachable independently. Avoid a dependency on the tunnel that is about to be established.
2. Check the [signed site inventory](site_networks.md), local routes, DNS ownership, listener reservations, source address and backend return path. The overlay listener must already exist on the up interface. Record the machine identity from the host's own `/etc/machine-id`. Use independent machine identities for replicas.
3. Create one enabled, unidirectional TCP accept rule in Management. Scope its source to the approved callers and its destination to the exact front peer and listening port. Verify that broader policies cannot grant additional access. Do not use a wildcard peer group for convenience. Keep the peer firewall and online deadline enforcement active. The source subnet check in the listener alone cannot identify an approved caller.
4. Limit host egress to the selected backend service and permit its replies. At the backend, allow the commissioned LAN source on that service only. Keep unapproved clients away from the backend directly. An IP allowlist cannot replace application authentication.
5. Use a scoped DNS view for authorized peers. For the example below, clients open `https://portal.apps.example.test:8443`. Resolve this name to the enrolled peer address in their service view and verify the server certificate for `portal.apps.example.test` against the enrolled CA. Keep the backend's enrolled origin and port consistent with the client. Verify the selected address from the actual client process. Do not route the destination peer's own bootstrap traffic through itself.

## Install and prepare the contract

From a verified source checkout, run the installer once as root.

```sh
sudo sh infrastructure_files/native/install-front.sh
```

The installer creates the unprivileged `nb-front` account and group, installs `service_front.py`, `underlay.py` and `placement.py` under `/usr/libexec/netbranch/`, and installs `/etc/systemd/system/netbranch-front@.service`. It reloads the unit definitions. No service starts during installation. Conflicting installed files require operator review.

The following is an illustrative `portal.json`. Substitute all site values before approval, including the absolute Unix expiry in seconds. Assign a short lifetime appropriate to the service. Use the exact bytes that each reviewer approved.

```json
{
  "name": "portal",
  "service": "dashboard",
  "machine": "00112233445566778899aabbccddeeff",
  "generation": 1,
  "previous": "0000000000000000000000000000000000000000000000000000000000000000",
  "expires": 1800000000,
  "overlay": "100.90.34.0/24",
  "interface": "wt0",
  "listen": "100.90.34.18",
  "port": 8443,
  "target": 8443,
  "path": {
    "interface": "enp2s0",
    "source": "192.168.44.10",
    "destinations": ["192.168.44.11"],
    "zone": "apps.example.test",
    "zones": ["overlay.example.test"],
    "routes": ["100.64.0.0/10", "fd00::/8"]
  }
}
```

Use the exact field set. Duplicate names, floating-point values and unknown fields are refused. Limit the UTF-8 document to 65,536 bytes. `name` is the instance name and filename stem. Both `name` and `service` start with a lowercase letter and contain at most 48 lowercase letters, digits or hyphens.

| Field | Required relationship |
| --- | --- |
| `overlay`, `interface`, `listen` | Canonical IPv4 prefix inside `100.64.0.0/10`, length 10 through 30. The host address and prefix must match the interface. Network and broadcast addresses are refused. |
| `port`, `target` | TCP listener 1024–65535 and backend 1–65535. Both exclude 22, 53, 2375, 2376, 3306, 5432, 5433, 5900, 6379, 22022 and 25900. |
| `path.interface` | A different, up Ethernet device. Supported kinds include VLAN, bond, bridge and veth. Verify the actual LAN path and its ownership. |
| `path.source`, `path.destinations` | Distinct canonical RFC 1918 addresses outside the declared reservations and the fixed exclusions `10.240.0.0/20`, `10.64.0.0/13` and `10.255.0.0/18`. A front requires exactly one backend. |
| `path.routes` | Up to 1,024 unique canonical excluded network prefixes. Include both complete overlay reservations shown above and every other range that the LAN path must avoid. |
| `path.zone`, `path.zones` | Lowercase, multi-label DNS zone and up to 256 independently managed zones. Reject equal zones and parent or child overlap. Supply the full reviewed inventory. |

The [underlay checker](underlay.py) can separately validate a `path` object supplied on standard input. It accepts one to sixteen destinations for independent checks. It tests each kernel route from the requested source, requires the specified interface, main table and unencapsulated unicast routing, and returns the SHA-256 of its normalized plan. It neither contacts the application nor configures DNS, routing or firewall policy. This checksum is distinct from the digest of the signed front profile.

```sh
python3 -IB -c 'import json,sys; print(json.dumps(json.load(sys.stdin)["path"]))' < portal.json |
  python3 -IB /usr/libexec/netbranch/underlay.py
```

## Sign and commission

Use two independent Ed25519 approval keys, one for network operations and one for security. Each approver checks the entire document and its SHA-256 independently. Each signs its own ASCII context, one zero byte and the original file bytes. The signing contexts are `netbranch.service-front/network` and `netbranch.service-front/security`. Preserve every byte including whitespace and any final newline. The signed object is the profile, never the normalized underlay digest.

Example for the network reviewer on an independent signing workstation with an existing protected PEM key and OpenSSL 3.

```sh
umask 077
sha256sum portal.json
(printf 'netbranch.service-front/network\000'; cat portal.json) > network-review.bin
openssl pkeyutl -sign -rawin -inkey network.pem -in network-review.bin -out portal.json.network.sig
openssl pkey -in network.pem -pubout -outform DER -out allocation-network.der
```

The security reviewer repeats the procedure on a separate workstation with `security` replacing `network` in the context and filenames. Verify both public keys through independent trusted channels. Keep signing keys and intermediate review files off the service host.

| Directory | Contents |
| --- | --- |
| `/etc/netbranch-fronts/` | `portal.json`, the two 64-byte raw signatures `portal.json.network.sig` and `portal.json.security.sig`, and distinct 44-byte Ed25519 SPKI public keys `allocation-network.der` and `allocation-security.der`. These trust anchors apply to every instance in this directory. |
| `/var/lib/netbranch-fronts/` | Root publishes the durable `portal.json` receipt with generation and SHA-256 under an exclusive lock. Preserve it across reboots. |

Both directories use `root:nb-front` mode 0750. Use `root:nb-front` mode 0640 for the five inputs and the receipt. Use regular, single-link files in root-controlled directories without symbolic links. Stage the approved inputs privately. Check existing trust anchors before provisioning another instance. The following public key installation applies only to a fresh host.

```sh
sudo install -o root -g nb-front -m 0640 allocation-network.der allocation-security.der /etc/netbranch-fronts/
sudo install -o root -g nb-front -m 0640 portal.json portal.json.network.sig portal.json.security.sig /etc/netbranch-fronts/
sudo python3 -IB /usr/libexec/netbranch/service_front.py apply portal
sudo systemctl enable --now netbranch-front@portal.service
sudo systemctl status netbranch-front@portal.service
sudo ss -lntp 'sport = :8443'
```

Compare the printed digest with the independently approved file hash. Generation 1 uses a 64-zero predecessor. Reapplying an identical receipt is safe. A successor must increment by exactly one and set `previous` to the last accepted full-profile SHA-256 in lowercase hexadecimal. Stop the service while commissioning a changed approval, replace the three instance files and repeat the signed apply and start. Keep a separate receipt for each machine and instance. Never delete an accepted generation to work around a failed verification.

## Verify operation and withdrawal

- Confirm the listener shows only the commissioned address and device. From an approved peer make a real TLS request to the enrolled hostname. Check the actual local and remote addresses, trust chain and application response. Check refusal from an unauthorized peer and after removing the TCP rule. Keep an independent administrative path during these trials.
- The service limits concurrent sessions to 64. It allows five seconds for the initial TLS prefix and LAN connection, ten seconds for each write drain and 180 seconds for each idle read. Application deadlines and authentication lifetimes apply independently.
- The service requires a verification less than three seconds old before connecting to the backend and before forwarding each chunk in either direction, and maintains an independent 200 ms deadline watchdog. Denied transfers abort instead of flushing pending writes. The absolute approval cutoff is enforced using both wall and boot time. The service periodically checks both interface indices, addresses, approval, receipt, path and wall time against elapsed boot time. Loss of the path, a replaced interface, approval expiry or a clock divergence of one second or more stops the process and its sessions. The listener permits a clean restart after prior TCP connections enter TIME_WAIT, but does not share its port with a concurrent listener. The unit retries a failed service after ten seconds, subject to systemd rate limits. Recheck synchronization, approvals and current policy after tunnel recreation or a power cut. Inspect `journalctl -b -u netbranch-front@portal.service`.
- To withdraw the service, remove the Management permission, stop and disable the unit with `sudo systemctl disable --now netbranch-front@portal.service`, withdraw the scoped DNS record and remove the matching LAN firewall allowance. Confirm that open connections have closed and new connections fail. Preserve the receipt and audit records.

The front and underlay utilities are covered by the repository's [BSD 3-Clause license](../../LICENSES/BSD-3-Clause.txt).
