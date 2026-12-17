<!-- Host_Access.md|docs/Host_Access.md|rev 4.2.0 -->
# Host access on Linux

The issuer administrator owns the dedicated `host-admin` role. The network administrator controls which hosts and local accounts the corresponding group may reach. A general administrator entitlement, a routing policy or membership in the overlay grants no shell or desktop authority. Both servers default to off.

## Commissioning

1. Enroll the Linux peers with the tenant's protected identity profile. Install `/etc/netbranch-portal/portal.json` and `/etc/netbranch-portal/ca.pem` as regular root-owned files, mode 0644, inside a root-owned directory mode 0755. Use the exact profile owner subject on each machine. These are public trust anchors. Never put a private key, password, authenticator seed, bearer or setup key in either file. The native daemon stores secret profile state under `/var/lib/netbranch` and the daemon and foreground caller keep separate private issuer epoch floors in their home directories under `.netbranch-portal`.
2. Assign the dedicated issuer role to the approved administrator. Map the same UUID to the reviewed group. In that tenant enable separate `netbranch-ssh` and `netbranch-vnc` accept policies from that group to the intended destinations. Use the exact local OS account names in the rule. An empty list grants all local users through the wildcard mapping. Leave root login and approval overrides off. Keep legacy `ssh_enabled` off.
3. On each Linux destination create the unprivileged OS account independently. For virtual desktops install the distribution's Xvfb, Xauthority utilities and an X11 desktop session. Attach requires an existing capturable console. Before initial startup the local administrator must explicitly enable each approved service. In the [protected profile example](../client/PORTAL.md) set `ServerSSHAllowed` and/or `ServerVNCAllowed` to `true` only on those destinations. The active profile owner can then use `netbranch up --allow-server-ssh --allow-server-vnc` to restate both commissioned flags or omit whichever is disabled. Profile ownership alone cannot turn either service on. Blocked inbound connections take precedence. Keep the kernel interface and firewall active.
4. Confirm the local credential prompt is for the enrolled HTTPS origin. When the SSH server is authorized, Management supplies the issuer, the single `netbranch-dashboard` audience, the enrolled JWKS location and a maximum token age of 600 seconds. An independent TLS 1.3 fetch using the enrolled CA must confirm publication headers, digest and epoch before the first bind. A fresh snapshot is maintained on the enrolled timer. Unknown keys and password failures cannot trigger an online lookup. An unavailable, stale or superseded snapshot refuses new passwords.

A sample local trust file follows. Substitute the actual enrolled origins, tenant, account and timing parameters.

```json
{
  "managementOrigin": "https://control.example",
  "subject": "e0975117-79a2-4dde-b9e7-939df62cdf75",
  "identity": {
    "version": 1,
    "issuer": "https://dashboard.example",
    "jwksURL": "https://dashboard.example/.well-known/jwks.json",
    "caFile": "/etc/netbranch-portal/ca.pem",
    "dashboardOrigin": "https://dashboard.example",
    "clientOrigin": "https://cli.example",
    "tenant": "tenant-a",
    "refreshSeconds": 10,
    "maxStaleSeconds": 30,
    "peerLeaseSeconds": 3600
  }
}
```

## Connecting

On an already enrolled administrator workstation, use `ssh operator@host.example` with the generated NetBranch OpenSSH configuration. If the host-admin rule prevents even a TCP 22 probe before sign-in, the detector can still select the proxy using a mapped peer key from the privileged local daemon. A malformed banner or unregistered destination cannot trigger that exception. If the administrator's first host policy is also the only source of visibility of the destination, use the explicit ProxyCommand with the reviewed overlay address. The local `netbranch ssh proxy %h %p` process collects a fresh attended Dashboard login on the controlling terminal. It submits the signed token to the system daemon over the same authenticated, one-use local operation. The password and current factor remain in the foreground process. The daemon checks the active profile, subject, signed token and deadline. The proxy checks the target host key against the map before sending the Dashboard token as the SSH password. SSH does not register another native peer.

When a user enters a password and current factor in the native terminal, the client allows up to 28 seconds for the response headers on `POST /session` and 30 seconds total, including local verification. The same limit applies to the foreground Dashboard sign-in for SSH. Enter a fresh code near the start of its interval. An earlier caller deadline or cancellation still wins. A timeout leaves the outcome unknown. Reconcile the session at the issuer before starting another sign-in. The client never retries that submission automatically. TLS negotiation still has a three-second limit. Key publication, logout, token age and policy expiry retain their own shorter deadlines where applicable.

Before sending the Dashboard sign-in request, the native SSH client displays a fresh UUIDv4 operation reference on the controlling terminal. The reference is sent once in the `X-NetBranch-Operation-ID` header on the Dashboard JSON session request. The Dashboard gateway verifies the canonical UUIDv4 and forwards it exactly once. It refuses a duplicate reference or a reference on any other route, including the dedicated stop confirmation. The issuer commits the operation binding with the generation. It identifies one request and conveys no authority. The client never resends an ambiguous operation or uses the reference as a token. For a supervised diagnostic run, `netbranch ssh proxy --session-receipt %h %p` additionally displays the verified token identifier after successful authentication. No receipt is written into the SSH transport. The native client asks the portal to retire its own Dashboard session on close or target refusal. OpenSSH may hang up its ProxyCommand immediately after the command exits. The proxy catches the hangup and a broken output pipe and gives its own Dashboard logout up to five seconds, independent of the local SSH transport. A failed logout reports an unconfirmed outcome. A force-killed client cannot confirm logout. In either case, use the initial operation reference through the issuer's independently authenticated, tenant-scoped review and retirement process. The operator verifies the original operation and owner, checks the terminal disposition, retires only the corresponding Dashboard generation where necessary, and confirms both Management readers and the destination no longer carry that generation. A missing record is inconclusive while a request could still commit. Keep admission closed and reconcile without issuing another token or withdrawing the user's unrelated CLI generation.

For browser SSH or VNC, use the dedicated Dashboard routes. Browser access requires a temporary peer owned by the requesting Dashboard subject. The SSH password is the signed Dashboard bearer. A VNC request instead uses an in-page X25519 private key, its published public key and the authenticated Noise handshake. No bearer goes through VNC. The target desktop owner must approve the request. A Linux console owner can run `netbranch vnc-approval` before the request, review the displayed initiator, address, mode and login, and type `view` or `control` for that one request. Other responses deny it. The command accepts input only on a local controlling terminal. A missing subscriber, a lost foreground session or an unanswered prompt denies the connection.

The overlay redirects TCP 22 to 22022 for SSH and TCP 5900 to 25900 for VNC. Do not expose either listener as a public or LAN service. SSH requires an active Dashboard generation and a matching subject-to-local-user authorization. A newly issued generation may wait up to eight seconds for its map, within the handshake deadline. Subject and generation checks are repeated atomically at registration. Map withdrawal closes the affected connection, including multiplexed sessions and forwards. Removing a VNC key or assigning it to another subject closes the existing connection. If a local approval was still pending, restoring the key requires a new connection and fresh approval. A second login cannot reactivate a retired password. Dashboard withdrawal leaves the native CLI lease independent.

Local and remote SSH port forwarding default to disabled. If the destination operator explicitly enables remote forwarding, each authenticated SSH connection can open at most 64 listening sockets and serve at most 512 concurrent forwarded connections across those sockets. Only the SSH connection that opened a listener can cancel it. For a requested port of zero, use the allocated port returned by the server when canceling. Closing the SSH connection releases its listeners. Local forwarding has a separate limit of 512 concurrent channels per connection. Status lists active destinations once even when several channels use the same address.

## Withdrawing a commissioned host

Use `sudo netbranch logout` on a Linux destination with either remote-access service enabled. The root daemon requires a privileged local caller before requesting withdrawal from Management. A rejected local caller receives the elevated command and leaves the active connection intact. A failure after an authorized withdrawal starts still triggers local teardown. If the response is uncertain, reconcile the lease with Management. Confirm the destination left the active peer view and its local overlay listeners stopped. This operation retains the peer identity, so a later sign-in requires fresh approval. It does not target the administrator’s separate Dashboard session.

## Refusal diagnosis

- If the listener is absent, check local opt-in, host policy, kernel interface, overlay address and protected enrollment. Confirm that the issuer publishes signed ES256 P-256 keys with a matching digest and nondecreasing epoch. Never remove a persisted floor to recover access.
- If a shell is denied, check the subject UUID, current Dashboard generation, target host key and exact OS account. Do not use a human CLI credential, workload assertion, resource bearer, stop proof, SSH user key or setup key as a substitute.
- For a denied virtual desktop, check Xvfb availability, allowed OS account and a current local approval subscriber. Do not disable approval to troubleshoot a missing display. Browser RDP and generic interactive proxy access are separate and remain disabled.
