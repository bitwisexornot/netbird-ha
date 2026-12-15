<!-- PORTAL.md | client/PORTAL.md | rev 2.1.0 -->
# Native client enrollment

This fork requires its own Management protocol and an enrolled third party vendor portal for users. Use a current matching daemon and native client together. The upstream desktop, mobile apps, browser peers and older forks cannot perform this sign-in. A successful cryptographic verification establishes token identity. Management still checks the local binding, authorization, replay state and peer key.

## Provision a workstation

Enroll one managed user per workstation. The operator must supply an approved issuer and subject UUID out of band. That UUID identifies the account even after the display name or email changes. Multiple local profile names do not create additional identities. Do not switch a shared workstation between user accounts by editing this file during a session.

On Linux install the following **public trust metadata** as root. Use a directory owned by root with mode 0755 and files owned by root with mode 0644. The desktop user needs read access. Use ordinary files directly beneath this directory, with one hard link each. Every component through the root directory must be free of symlinks and group or other write permissions. Keep private peer material in the separate daemon profile directory, accessible only to its owner.

```sh
sudo install -d -o root -g root -m 0755 /etc/netbird-portal
sudo install -o root -g root -m 0644 approved-ca.pem /etc/netbird-portal/ca.pem
sudo install -o root -g root -m 0644 approved-profile.json /etc/netbird-portal/portal.json
```

Replace every example value with the approved site record. The file is plain JSON. The Management HTTPS origin must match the local profile, including any non-default port. The two interactive origins must be distinct. The public key feed is selected independently. No origin contains a path, user information, query or fragment. The issuer string must match exactly. Use a dedicated CA certificate bundle. Do not install a signing key, password, factor, session token or client certificate here.

```json
{
  "managementOrigin": "https://management.example.org",
  "subject": "9e7bc25a-3298-45a4-a0a4-817c5c285eff",
  "identity": {
    "version": 1,
    "issuer": "https://identity.example.org",
    "jwksURL": "https://console.example.org/.well-known/jwks.json",
    "caFile": "/etc/netbird-portal/ca.pem",
    "dashboardOrigin": "https://console.example.org",
    "clientOrigin": "https://login.example.org",
    "tenant": "example",
    "refreshSeconds": 240,
    "maxStaleSeconds": 300,
    "peerLeaseSeconds": 900
  }
}
```

The management transport needs independent OS trust for its HTTPS certificate. The client only uses the enrolled CA bundle for the key feed and portal. Renew certificates before expiry and provision replacement roots through the same managed installation process. Maintain synchronized clocks. Protect the per-user issuer epoch directory `~/.netbird-portal` with mode 0700. The daemon and foreground process each keep their own rollback floor. Restore these files with the authoritative publication history during recovery.

### Linux

Run `netbird up --management-url https://management.example.org` from a controlling terminal or connect from the desktop. The terminal hides all fields. The desktop requires the distribution's root-owned `/usr/bin/zenity`. Verify the displayed origin and subject before entering the username, password and required current, previously unused 6–10 digit authenticator code. Keep leading zeros. Native sign-in requires the code even if other applications allow a password alone. A rejected or expired submission requires a new approval with a new current code. No headless fallback reads credentials from standard input. There is no browser callback, device polling or pasted bearer mode.

Use a local unlocked systemd-logind session with a working system bus. The client checks the active session, lock state and suspend preparation during sign-in. Canceling the Linux terminal prompt flushes pending input and restores terminal settings. A service account, boot automation or headless machine cannot approve a human extension. Provision separate machine credentials through the commissioned infrastructure service.

The daemon uses the system Unix socket. It checks the kernel caller identity, active profile owner, process ID, random operation handle, intended action, peer key fingerprint, endpoint and two-minute expiry. Before asking for credentials, the foreground process checks the generation-two operation and its deadline. It has at most 110 seconds to submit. A fresh socket, even from a reused PID, cannot consume the original operation. Profile changes, disconnect and logout discard pending operations. The local web gateway cannot substitute a forwarded identity for a direct caller. Passwords and factors stay out of daemon requests. The short-lived capability goes to Management inside the authenticated peer envelope.

### Windows

Install `portal.json` and the PEM file under the Windows ProgramData known folder in `NetBird-Portal`. Set `caFile` to the absolute local PEM path, escaping backslashes in JSON. Grant ownership, full control and change permissions only to LocalSystem and Administrators. Give ordinary users read access only. Use a private `NetBird-Portal` subdirectory in the enrolled user's LocalAppData known folder for epoch state. Use a local fixed volume with no reparse components. The client checks the pipe owner and serving PID. The daemon checks the connecting SID, process and matching token session. Use the active local console. Network-logon tokens cannot approve a handoff. The credential dialog disables persistence. Both prompts must name the same user. A canceled, expired or changed approval must be restarted. User-scope DPAPI wraps peer secrets under the service or interactive profile owner. Do not move a protected profile across Windows users.

The native Windows portal package was cross-compiled only. Release requires isolated offline testing of the complete service, interactive and elevated users, pipe access, account switch, secure desktop, upgrade, restart, suspend, uninstall, clock changes and recovery.

### Android and other clients

The [Android integration](android/app-integration/README.md) includes a patch against an independently pinned upstream Android client. It requires rebuilt Java bindings. Native credential input belongs to the foreground Activity. The mobile service receives a callback, while local private material uses Android Keystore wrapping. Television enrollment, interactive iOS, browser peer construction and token-based SSH are unavailable. This user-only client refuses machine enrollment and never converts a machine setup key into a human identity.

## Session behavior and recovery

The foreground owner makes a single login write. It verifies the CLI audience, ES256 signature, issuer, subject and expiration before submitting a capability. Rejection never sends the password or factor again. On a challenge, submit a complete new form deliberately. A dashboard, shell or browser token cannot substitute for a CLI bearer.

The native session makes one login request and one logout attempt after the peer operation. If logout cannot be confirmed, reconcile the portal separately, including after a successful peer write. The desktop and CLI never store a refresh credential. Use `netbird login --extend` during a live session for new foreground approval. A Sync message may shorten the original peer deadline. Only a successful explicit renewal can advance it.

### Short online policy deadlines

Sites requiring live authorization issue a separate policy deadline in authenticated Management messages. The generation-two client enforces the earlier of this horizon and the underlying peer lease. A map-free heartbeat may refresh the shorter limit after successful policy application. It cannot supply an initial map, resurrect an expired client or increase the underlying lease. Management may send the same map revision again only with matching contents. The client starts each process with fresh authenticated policy and ignores disk snapshots as a source of permission.

These sites require a Linux tunnel in the host network namespace, a firewall, CAP_NET_ADMIN and kernel nftables support for timed sets and packet time comparisons. Netstack, disabled-firewall, Windows and mobile configurations refuse this mode. Keep the protected table `netbird_lease_<first 24 lowercase SHA-256 digits of interface name>` reserved. Its independent input, output and forwarding hooks start closed. The client withholds traffic while applying a new map and requires successful route, DNS and ACL updates before opening the interface. The table cannot grant traffic denied by a regular ACL. Both a kernel timeout and the absolute deadline constrain packets after a daemon crash. An elapsed budget uses CLOCK_BOOTTIME and the client checks for wall clock divergence. Shutdown leaves a closed table for the next authenticated startup. Preserve it during service restarts. Retire it only after controlled withdrawal, interface removal and confirmation of ownership.

The default cutoff covers the whole local tunnel. An interactive extension, including recovery from a lost reply, can renew the human lease without extending an existing network policy. A current authenticated Sync must refresh the policy independently.

The optional [direct Linux policy](internal/leaseguard/README.md) couples the existing gate to exact peer keys and host addresses, separate source and destination deadlines, and a fresh encrypted acknowledgment for each applied map or heartbeat. The writer binds the current offer to the account serial, boot and connection, exact expanded map, issuer epoch and acknowledged withdrawal floor. Traffic for an uninstalled or withdrawn peer stays closed. Forwarding is denied in this mode. An acknowledgment reports local application and provides no remote attestation. Require site-specific packet measurements across suspend, recovery, partition and failover before relying on a hard site-wide revocation deadline.

### Interrupted approval

Before sending registration or renewal the peer owner creates a private `<peer digest>.pending/<operation UUID>.json` under its epoch directory. The daemon owns this directory for daemon operations. Android uses its private `no_backup/epochs` directory. The record contains the operation UUID, action, management origin, public peer key, server public key, issuer and account digest, signed deadline, deterministic request digest without the bearer and a keyed generation digest. A domain-separated local MAC binds this record to the peer key. There is no bearer, password, factor or private key. On Unix the directory and file modes are 0700 and 0600. On Windows retain the private inherited ACL described above.

After a lost reply the client asks Management for the exact receipt using the original key over the encrypted `ReceiptStatus` RPC. No second credential write occurs. A valid committed live result publishes `<peer digest>.pending.committed` with authenticated deadlines before clearing the marker. Retain this file and its private parent. Publication flushes file data, verifies exact readback and uses directory synchronization on Unix or write-through replacement on Windows. A modified receipt blocks further approval. A terminal record cannot by itself authorize traffic. The next native login also checks for an interrupted operation before prompting. A connection using an existing lease sends neither a bearer nor a mutation UUID.

An unknown, expired, inconsistent or unreadable result blocks further approval. Preserve the marker and have the identity administrator verify the original operation UUID, authoritative peer binding, lease, account and audit history. If a live receipt can still be read, let the matching client reconcile it. If it cannot, require documented administrator reconciliation and withdrawal of any remaining grant before moving the marker to a protected incident archive. Do not delete the marker as a retry mechanism.

Use peer logout to withdraw the network session separately from portal logout. A remote outage triggers local teardown of the active connection. If Management acknowledgment is missing, have the administrator confirm withdrawal. A previously authorized peer can remain eligible until withdrawal or its original deadline.

Create a protected backup of the original client profile, peer keys, adjacent `.identity` public-key receipt and epoch state before upgrading. New client profiles generate keys locally and persist a fingerprint. A legacy profile with an intact WireGuard and SSH key but no signing key can acquire that additional key once. Corrupt or missing keys on a pinned profile, a conflicting receipt or a missing profile with a surviving receipt require explicit recovery. Preserve the damaged files, restore the matching protected originals and verify the peer binding before reconnection. Loss of the profile **and** receipt is not detectable locally. Revoke orphaned peer records before authorizing another enrollment. Do not remove the receipt to bypass recovery.

## Verification scope

Debian Trixie QEMU tests exercised TLS 1.3 login, one-shot factor handling and logout, cancellation on a pseudo-terminal, operation pairing, receipt integrity, disconnected lease expiry and real bidirectional WireGuard packet cutoff. An isolated kernel trial confirmed IPv4 and IPv6 denial in both directions at the earlier of two peer cutoffs on one WireGuard interface. The second peer continued to communicate. A separate test covered writer exit and wall-clock expiration. These results cover guest fixtures. They leave site enrollment, desktop lock behavior on a physical workstation, Windows and Android device behavior, and measured full-chain withdrawal latency unqualified.
