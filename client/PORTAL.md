<!-- PORTAL.md | client/PORTAL.md | rev 4.1.0 -->
# Native client enrollment

This fork requires its own Management protocol and an enrolled third party vendor portal for users. Use a current matching daemon and native client together. The upstream desktop, mobile apps, browser peers and older forks cannot perform this sign-in. A successful cryptographic verification establishes token identity. Management still checks the local binding, authorization, replay state and peer key.

## Provision a workstation

Enroll one managed user per workstation. The operator must supply an approved issuer and subject UUID out of band. That UUID identifies the account even after the display name or email changes. Multiple local profile names do not create additional identities. Do not switch a shared workstation between user accounts by editing this file during a session.

On Linux install the following **public trust metadata** as root. Use a directory owned by root with mode 0755 and files owned by root with mode 0644. The desktop user needs read access. Use ordinary files directly beneath this directory, with one hard link each. Every component through the root directory must be free of symlinks and group or other write permissions. Keep private peer material in the separate daemon profile directory, accessible only to its owner.

```sh
sudo install -d -o root -g root -m 0755 /etc/netbranch-portal
sudo install -o root -g root -m 0644 approved-ca.pem /etc/netbranch-portal/ca.pem
sudo install -o root -g root -m 0644 approved-profile.json /etc/netbranch-portal/portal.json
```

Replace every example value with the approved site record. The file is plain JSON. The Management HTTPS origin must match the local profile, including any non-default port. The two interactive origins must be distinct. The public key feed is selected independently. No origin contains a path, user information, query or fragment. Use the exact commissioned HTTPS DNS issuer, at most 128 bytes. The CA file and enrollment must be distinct files in the same approved directory. Use a dedicated CA certificate bundle. Do not install a signing key, password, factor, session token or client certificate here.

```json
{
  "managementOrigin": "https://console.example",
  "subject": "9e7bc25a-3298-45a4-a0a4-817c5c285eff",
  "identity": {
    "version": 1,
    "issuer": "https://console.example",
    "jwksURL": "https://console.example/.well-known/jwks.json",
    "caFile": "/etc/netbranch-portal/ca.pem",
    "dashboardOrigin": "https://console.example",
    "clientOrigin": "https://login.example",
    "tenant": "site-one",
    "refreshSeconds": 240,
    "maxStaleSeconds": 300,
    "peerLeaseSeconds": 900
  }
}
```

The management transport needs independent OS trust for its HTTPS certificate. The client only uses the enrolled CA bundle for the key feed and portal. Renew certificates before expiry and provision replacement roots through the same managed installation process. Maintain synchronized clocks. Protect the per-user issuer epoch directory `~/.netbranch-portal` with mode 0700. The daemon and foreground process each keep their own rollback floor. Restore these files with the authoritative publication history during recovery.

### Linux

Set up the service before giving the workstation to a user. On a new host choose a dedicated local group containing the one approved account, provision its protected portal files, then run the service with that group. The following example assumes an existing local user and group named `vpnuser`. It starts with automatic connection off and a dedicated root-owned profile. The service generates WireGuard, SSH and peer-signing keys and stores its identity receipt alongside the profile. Run the provisioning block as root. Never overwrite an existing profile, its identity receipt or the operation journal during recovery.

```sh
set -eu
umask 077
id vpnuser >/dev/null
getent group vpnuser >/dev/null
install -d -m 0700 /var/lib/netbranch
test ! -e /var/lib/netbranch/default.json.identity
set -C
cat >/var/lib/netbranch/default.json <<JSON
{
  "ManagementURL": {"Scheme":"https","Host":"console.example:443"},
  "Owners": ["uid:$(id -u vpnuser)"],
  "DisableAutoConnect": true,
  "DisableClientRoutes": true,
  "DisableServerRoutes": true,
  "DisableDNS": true,
  "ServerSSHAllowed": false,
  "ServerVNCAllowed": false,
  "RemoteJobsAllowed": false
}
JSON
netbranch service install --allow-group vpnuser
netbranch service start
```

The example is for a direct host-only network with independently managed DNS. A service manager can instead supervise `netbranch service run --allow-group vpnuser`. Check that the Unix socket is owned by root and that group, mode 0660. Install the Management and Signal trust roots in the OS trust store. Never place private trust material in the world-readable portal directory.

As the enrolled user run `netbranch up --management-url https://console.example` from a controlling terminal or connect from the desktop. The terminal hides all fields. The desktop requires the distribution's root-owned `/usr/bin/zenity`. Verify the displayed origin and subject before entering the username, password and required current, previously unused 6–10 digit authenticator code. Keep leading zeros. Native sign-in requires the code even if other applications allow a password alone. A rejected or expired submission requires a new approval with a new current code. No headless fallback reads credentials from standard input. There is no browser callback, device polling or pasted bearer mode.

Use a local unlocked systemd-logind session with a working system bus. The client checks the active user UID, local terminal or graphical session, lock state and suspend preparation during sign-in. Remote and background sessions cannot supply approval. Only a sessionless graphical application can use the local user’s own active graphical display. Replacing the profile or CA during sign-in invalidates the handoff. Canceling the Linux terminal prompt flushes pending input and restores terminal settings. A service account, boot automation or headless machine cannot approve a human extension. Provision separate machine credentials through the commissioned infrastructure service.

The daemon uses the system Unix socket. It checks the kernel caller identity, active profile owner, process ID, random operation handle, intended action, peer key fingerprint, endpoint and two-minute expiry. Before asking for credentials, the foreground process checks the native-v3 operation, its peer commitment and its deadline. It has at most 110 seconds to submit. A fresh socket, even from a reused PID, cannot consume the original operation. Profile changes, disconnect and logout discard pending operations. The local web gateway cannot substitute a forwarded identity for a direct caller. Passwords and factors stay out of daemon requests. The short-lived capability goes to Management inside the authenticated peer envelope.

### Windows

Install `portal.json` and the PEM file under the Windows ProgramData known folder in `NetBranch-Portal`. Set `caFile` to the absolute local PEM path, escaping backslashes in JSON. Grant ownership, full control and change permissions only to LocalSystem and Administrators. Give ordinary users read access only. Use a private `NetBranch-Portal` subdirectory in the enrolled user's LocalAppData known folder for epoch state. Use a local fixed volume with no reparse components. The client checks the pipe owner and serving PID. The daemon checks the connecting SID, process and matching token session. Use the active local console. Network-logon tokens cannot approve a handoff. The credential dialog disables persistence. Both prompts must name the same user. A canceled, expired or changed approval must be restarted. User-scope DPAPI wraps peer secrets under the service or interactive profile owner. Do not move a protected profile across Windows users.

Windows 11 portal and daemon paths remain source-reviewed. A production deployment of the direct endpoint policy requires a signed Windows Filtering Platform callout with fail-closed deadlines, exact per-peer address enforcement, boot and interface binding, local readback and independent rejection after user-mode service death. No qualified Windows driver is included. Keep mixed fleets off this mode and reject unsupported endpoints on mandatory-policy sites. Release requires isolated offline testing of the complete service, interactive and elevated users, pipe access, account switch, secure desktop, upgrade, restart, suspend, uninstall, clock changes and recovery.

### Android and other clients

The [Android integration](android/app-integration/README.md) includes a patch against an independently pinned upstream Android client. It requires rebuilt Java bindings. Native credential input belongs to the foreground Activity. The mobile service receives a callback, while local private material uses Android Keystore wrapping. Television enrollment and interactive iOS remain unavailable. For Linux hosts and scoped browser sessions see [Host access](../docs/Host_Access.md). The native CLI grant cannot authorize a shell, temporary peer or desktop. This user-only client refuses machine enrollment and never converts a machine setup key into a human identity.

## Session behavior and recovery

Version 4 requires a peer-bound CLI origin. The daemon derives a public commitment from its active WireGuard key. The desktop and CLI receive only that commitment in the single-use operation handle. The Android foreground application and in-process CLI derive the same value from their own profile. The JSON login body contains exactly `username`, `password`, `totp` and `peer_sha256`. Compute the last field as lowercase hexadecimal SHA-256 over the ASCII bytes of `netbranch/resource-peer`, one NUL byte and the 32 raw public key bytes. Never hash the base64 text. A missing, zero, uppercase, malformed or mismatched peer commitment is refused. Dashboard and proxy credentials cannot carry this field.

The foreground owner makes a single login write. It verifies the CLI audience, ES256 signature, issuer, subject, signed peer commitment and expiration before submitting a capability. The daemon and Management verify the same binding independently against the original peer identities. Rejection never sends the password or factor again. On a challenge, submit a complete new form deliberately. A dashboard, shell or browser token cannot substitute for a CLI bearer.

Successful registration or extension keeps the approved CLI generation active at the issuer. The client discards its bearer immediately and clears its mutable session buffer. No refresh credential is persisted. A failed peer submission requests retirement of its generation once, including after an ambiguous failure. If that logout is unconfirmed, reconcile the portal and the peer journal separately. Only the foreground password submission to `POST /session` allows 28 seconds for response headers and 30 seconds total including verification. TLS negotiation has its own three-second limit. Earlier caller cancellation always wins. Key publication headers and logout remain independently bounded.

A CLI generation retirement withdraws the matching lease. The site also verifies the accompanying peer withdrawal and ignores it for an unrelated or superseding generation. Dashboard logout cannot end a CLI session. Use `netbranch login --extend` during a live session for new foreground approval. A Sync message may shorten the original peer deadline. Only a successful explicit renewal can advance it.

Management may need time to observe a fresh, independently published grant. Registration and extension have a maximum 25-second submission budget, further bounded by the remaining foreground session and the signed credential deadline. The publication check grants no permission. Management rechecks authority before writing. A disconnected or slow portal must never trigger automated submission of a second bearer. Proof-only reconnects keep the shorter 10-second request budget.

### Short online policy deadlines

Sites requiring live authorization issue a separate policy deadline in authenticated Management messages. The generation-two client enforces the earlier of this horizon and the underlying peer lease. A map-free heartbeat may refresh the shorter limit after successful policy application. It cannot supply an initial map, resurrect an expired client or increase the underlying lease. Management may send the same map revision again only with matching contents. The client starts each process with fresh authenticated policy and ignores disk snapshots as a source of permission.

These sites require a Linux tunnel in the host network namespace, a firewall, CAP_NET_ADMIN and kernel nftables support for timed sets and packet time comparisons. Netstack, disabled-firewall, Windows and mobile configurations refuse this mode. Keep the protected table `netbranch_lease_<first 24 lowercase SHA-256 digits of interface name>` reserved. Its independent input, output and forwarding hooks start closed. The client withholds traffic while applying a new map and requires successful route, DNS and ACL updates before opening the interface. The table cannot grant traffic denied by a regular ACL. Both a kernel timeout and the absolute deadline constrain packets after a daemon crash. An elapsed budget uses CLOCK_BOOTTIME and the client checks for wall clock divergence. Shutdown leaves a closed table for the next authenticated startup. Preserve it during service restarts. Retire it only after controlled withdrawal, interface removal and confirmation of ownership.

Direct-mode startup begins with the kernel gate closed. It allows up to 30 seconds to obtain the first current map, capped by the approved human expiry. This interval grants no packet access. A current Sync still has to authorize the exact map and endpoint grants. Direct mode reports connected only after the map is installed and Management acknowledges its encrypted receipt. If the online deadline expires before the human deadline, the engine closes the gate, tears down the old interface and can attempt up to three consecutive fresh proof-only starts. No approval is resubmitted. Recovery always requires a new authenticated map. An explicit withdrawal or unsafe clock change cannot reactivate the old gate.

A wall-clock step up to five seconds ahead of elapsed boot time consumes the corresponding remaining budget. The client retains the smallest wall, monotonic and suspend-aware allowances. It rejects backward boot movement, rollback beyond one second of measurement tolerance and larger discontinuities. It never adds the correction to the deadline.

A committed extension and an installed map have distinct lifetimes. If a fresh extension commits while the old map expires, the new approval can be used only through a fresh peer login and map. Confirm `netbranch status` before sending traffic. An interruption after an unconfirmed submission still requires receipt reconciliation.

The default cutoff covers the whole local tunnel. An interactive extension, including recovery from a lost reply, can renew the human lease without extending an existing network policy. A current authenticated Sync must refresh the policy independently.

The optional [direct Linux policy](internal/leaseguard/README.md) couples the existing gate to exact peer keys and host addresses, separate source and destination deadlines, and a fresh encrypted acknowledgment for each applied map or heartbeat. The writer binds the current offer to the account serial, boot and connection, exact expanded map, issuer epoch and acknowledged withdrawal floor. Traffic for an uninstalled or withdrawn peer stays closed. Forwarding is denied in this mode. An acknowledgment reports local application and provides no remote attestation. Require site-specific packet measurements across suspend, recovery, partition and failover before relying on a hard site-wide revocation deadline.

### Interrupted approval

Before sending registration or renewal the peer owner creates a private `<peer digest>.pending/<operation UUID>.json` under its epoch directory. The daemon owns this directory for daemon operations. Android uses its private `no_backup/epochs` directory. The record contains the operation UUID, action, management origin, public peer key, server public key, issuer and account digest, signed deadline, deterministic request digest without the bearer and a keyed generation digest. A domain-separated local MAC binds this record to the peer key. There is no bearer, password, factor or private key. On Unix the directory and file modes are 0700 and 0600. On Windows retain the private inherited ACL described above.

After a lost reply the client asks Management for the exact receipt using the original key over the encrypted `ReceiptStatus` RPC. No second credential write occurs. A valid committed live result publishes `<peer digest>.pending.committed` with authenticated deadlines before clearing the marker. Retain this file and its private parent. Publication flushes file data, verifies exact readback and uses directory synchronization on Unix or write-through replacement on Windows. A modified receipt blocks further approval. A terminal record cannot by itself authorize traffic. The next native login also checks for an interrupted operation before prompting. A connection using an existing lease sends neither a bearer nor a mutation UUID.

An unknown, expired, inconsistent or unreadable result blocks further approval. Preserve the marker and have the identity administrator verify the original operation UUID, authoritative peer binding, lease, account and audit history. If a live receipt can still be read, let the matching client reconcile it. If it cannot, require documented administrator reconciliation and withdrawal of any remaining grant before moving the marker to a protected incident archive. Do not delete the marker as a retry mechanism.

Use `netbranch down` to stop the local connection, then `netbranch up` to reconnect within the original lease. A restart rechecks the installed enrollment and reconciles the peer journal before requesting its map. Use `netbranch logout` for a separate explicit peer withdrawal. On a Linux host commissioned for SSH or VNC, a privileged operator must run `sudo netbranch logout`. An unprivileged attempt is refused locally and does not disconnect that host. The local user can still request `netbranch down` to stop a connection under their control. Acknowledged withdrawal leaves the peer binding reserved and requires a fresh approval before rejoining. A remote outage triggers local teardown of the active connection. If Management acknowledgment is missing, have the administrator confirm withdrawal. A previously authorized peer can remain eligible until withdrawal or its original deadline.

Create a protected backup of the original client profile, peer keys, adjacent `.identity` public-key receipt and epoch state before upgrading. New client profiles generate keys locally and persist a fingerprint. Start upgrades from an independently validated, complete identity. Recommission any unsupported profile offline before connecting. Corrupt or missing keys on a pinned profile, a conflicting receipt or a missing profile with a surviving receipt require explicit recovery. Preserve the damaged files, restore the matching protected originals and verify the peer binding before reconnection. Loss of the profile **and** receipt is not detectable locally. Revoke orphaned peer records before authorizing another enrollment. Do not remove the receipt to bypass recovery.

## Verification scope

On separate Debian Trixie QEMU guests, the 4.0.0 client and matching Management services exercised real portal login, refusal of missing and prior-step factors, peer-bound registration, reconnect, authenticated map installation, kernel host rules, foreground extension and bidirectional IPv4 and IPv6 ICMP over WireGuard. With forced relay, issuer withdrawal of one user stopped packet delivery in both directions. The other client retained its original lease and lost the grant to that peer. Explicit logout then withdrew its lease. The reconnect loop stops on a rejected peer proof so the next interactive login can obtain fresh approval. The guest tests also cover cancellation on a pseudo-terminal, session lock and background refusal, operation pairing, receipt integrity, policy expiry and independent peer deadlines. The isolated packet tests include writer exit and wall-clock cutoff. Qualification does not establish physical workstation lock behavior, operating-system suspend guarantees, Windows or Android data-plane compatibility, or a deployment-wide maximum revocation latency.
