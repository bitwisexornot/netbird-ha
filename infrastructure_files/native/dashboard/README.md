<!-- README.md|infrastructure_files/native/dashboard/README.md|rev 4.2.0 -->

# Dashboard and public TLS gateway

Use this fork's browser export and clients together. The stock Dashboard, legacy callbacks and older authentication settings are incompatible. Move to a dedicated HTTPS origin under operator control. Remove old site workers and clear previous site data before cutover. Sign-in refuses to run under a controlling worker.

The browser talks only to the Dashboard origin. A dedicated third party vendor portal must already be enrolled for the site's tenant and the `netbranch-dashboard` audience. The separate native-client portal uses its own origin, service identity and grant. This repository ships neither portal nor any private authority code.

```mermaid
flowchart TD
  B["Browser"] --> G["Public TLS gateway"]
  N["Native client"] --> G
  G -->|"Exact session and key routes"| P["Dashboard portal"]
  G -->|"Verified loopback TLS"| T["Traefik"]
  T -->|"Static pages"| D["Dashboard export"]
  T -->|"API and gRPC"| M["Management"]
  T -->|"Signal streams"| S["Signal"]
  T -->|"One relay URL"| R["Relay"]
  N -->|"Interactive credentials"| C["Native portal"]
```

## Build on Debian or Ubuntu

Start from a clean checkout of this fork. Use Go 1.26.10, Python 3.11 or later with tar extraction filters, Git, Linux Node 24.24.0 and npm 11.21.3. Use normal Go optimization and production `-O2` for any C or C++ dependencies. Budget at most eight total build jobs. The browser build uses at most two CPUs by default. Allow several GiB of free RAM and writable disk beside the output directory.

```sh
git clone --branch v2.101.0 --depth 1 https://github.com/netbirdio/dashboard.git /srv/input/dashboard
mkdir -p /srv/netbranch-build
python3 infrastructure_files/native/dashboard/build.py \
  --source /srv/input/dashboard \
  --node-bin /srv/input/node-v24.24.0/bin \
  --public-config /srv/input/dashboard.json \
  --session-module /srv/netbranch-build/portal.mjs \
  --output /srv/netbranch-build/dashboard-out --jobs 2
go build -p 2 -trimpath -o /srv/netbranch-build/portalguard ./infrastructure_files/native/dashboard/portalguard
```

Prepare `/srv/input/dashboard.json` from [public.example.json](public.example.json) before building. Set the approved public HTTPS origin and protect the file against group and other writes. The build binds the exact origin and file SHA-256 to `licenses/versions.json`. Provision that same file byte for byte on the destination before installation. Both the installer and the static service reject a mismatch, including changes that only alter formatting.

The [donor commit](https://github.com/netbirdio/dashboard/tree/0c64760c60ceeea7320c824728519a5e1750dfcc) is `0c64760c60ceeea7320c824728519a5e1750dfcc`. Its tree must equal `e6c18a1fe5246014b6298c667ebe45f4e8737be6`. The build exports that object, applies the deterministic brand mapping, [upstream.patch](upstream.patch), [mcp-admin.patch](mcp-admin.patch), [host-access.patch](host-access.patch) and [native-enrollment.patch](native-enrollment.patch), removes disabled modules before compilation and verifies the patched package-lock SHA-256 `902991f0b1e7dbd6b2fd8452dc32accbfc94a0a4d1014aa7836f06e145d81afa`. The Next.js 16.5.1 [GitHub source pin](../sources.lock.json) and the npm registry tarball have different digests. The wrapper checks the npm tarball's SHA-512 separately and uses `npm ci` with lifecycle scripts disabled. The static export runs the explicit build and post-build commands. Inline application scripts become local files. Each HTML entry carries SHA-384 script integrity. The server adds the runtime configuration integrity hash.

Keep the exported `licenses/` directory with each release. It records the donor tree, npm and Node versions, package lock, patch digest, Dashboard license, authors, font and package notices. Only the locally compiled NetBranch client and the Go 1.26.10 runtime are published. The build records both SHA-256 hashes in `licenses/versions.json` and embeds SHA-384 integrity values in the host page code. Unrelated WebAssembly, RDP, identity callbacks and public reverse proxy routes remain unavailable.

## Device setup

The enrollment dialog directs operators to the [native client guide](../../../client/PORTAL.md). It displays the local trust paths and the attended terminal command. It cannot create setup credentials, display a copied secret, or install anything on another host. Distribution and version announcements are site responsibilities. The build replaces the upstream setup tabs and public cluster wizard with [local guidance](NativeEnrollment.tsx), suppresses remote release and announcement queries and directs static documentation links to this fork. A draft stays incomplete until an operator commissions the actual resource. Reserved `.invalid` placeholders have no authority to supply binaries, profiles or identity data.

## Browser host access

The administrator must sign in interactively on each host tab. The protected browser origin, Management API, Signal and relay WebSockets must share one host and port. Use a trusted TLS certificate. Keep the browser gateway on the public origin and Traefik on verified loopback. The static service listens only on loopback. A reverse proxy application cannot open a host session.

1. Enroll the Linux targets in the same tenant, enable their local SSH or VNC server flag and create an explicit `netbranch-ssh` or `netbranch-vnc` rule. Make the enrolled `host-admin` group a policy source. Review the permitted OS account names and keep root disabled. Leave the legacy SSH wildcard off.
2. Select the online peer in the Dashboard. Enter the OS account explicitly for SSH or choose VNC console or supported virtual session mode. The browser opens `/peer/ssh` or `/peer/vnc` on this origin. Page URLs contain no authentication secrets. Management checks role, tenant, credential generation and destination policy on the temporary-access POST.
3. The temporary peer uses a fresh tunnel key and one authorized rule. SSH targets TCP 22 and verifies the mapped SSH host key before password authentication with the Dashboard generation. VNC targets TCP 5900 and uses the session X25519 key generated in WebAssembly. The private half stays in the tab. The destination must approve desktop access. The viewer refuses password prompts and arbitrary third-party servers.
4. Use **Sign out** in the host tab. It revokes that generation and tears down its client, without ending a normal CLI tunnel. A host tab has no silent renewal. A new session requires interactive sign-in and a new temporary grant. A destination map withdrawal closes affected sessions even before token expiry. Management returns only the Dashboard origin for the browser’s Signal and relay sockets. Feature 2 in the encrypted Signal offer or answer tells the native peer to join the browser’s relay instance, independent of controller election. Configure its exact secure instance URL in the native relay list. The peer never uses a browser-supplied IP to dial that instance. The browser never accepts kernel endpoint policy. Its short map freshness timer operates separately from Linux kernel enforcement on managed peers.

If the first SSH connection cannot reach the target while its route is still coming up, wait for the target and relay to connect. **Try again** in that tab repeats the SSH handshake over the same temporary peer. It does not call temporary access again. Stop if authorization is denied or the server key cannot be verified. If the original temporary-access response was lost, have the administrator reconcile the peer and policy before requesting another session.

### Relay identity and draining sessions

Pin one secure relay instance behind the public `/relay` path. Ensure its advertised URL is in the native Management configuration and resolves to that same relay. The browser connects only to the Dashboard origin. The client rejects an attempt to leave its home instance after a reconnect. The content security policy independently limits WebSocket destinations. Do not rotate the relay identity or switch the public origin under active sessions.

Before changing a pin, stop admission of new temporary peers, sign out active host tabs and wait for Management to confirm withdrawal of temporary peers, policies and target sessions. Drain the old edge sockets. Commission the new relay, verify its TLS identity and URL, then deploy the signed site for the selected origin on a fresh edge. Sign in again and validate both host transports before opening access. The site signature covers the browser configuration and static export. Backend routing, TLS enrollment and relay identity remain separately protected infrastructure settings.

## Approve the static site

Package only the build output under the single root `site`. The operator's Ed25519 release key must be independent of identity, SSH and transport keys. Sign on the release host. Keep the private key off the edge. Deliver the public key to the edge by a separate trusted provisioning path as root-owned `/etc/netbranch/dashboard-release.pem`, mode `0644`. Verify its fingerprint independently. Never accept a replacement key extracted from a release.

```sh
cd /srv/netbranch-build
tar --transform='s|^dashboard-out|site|' -czf site.tar.gz dashboard-out
openssl pkeyutl -sign -rawin -inkey /secure/dashboard-signing.pem -in site.tar.gz -out site.sig
```

The installer verifies the detached signature over a private copy, rejects links, duplicate paths and oversize archives, verifies the browser assets and publishes the fresh site by rename. A missing or mismatched signature stops installation.

The static service verifies the browser module before opening its socket. It keeps the verified bytes and one gzip representation in memory, so reserve room for both in addition to the Python process. The module limit is 128 MiB. Do not install compressed sidecar files. The service negotiates only this public module, sends `Vary: Accept-Encoding`, and refuses requests that exclude both identity and gzip. The browser verifies the same decoded digest in both cases. The portal never compresses credential responses.

The static unit uses `Type=notify`. Its main process sends `READY=1` after checking the signed site binding, preparing both Wasm representations, binding the loopback listener and loading all response settings. Only the unit passes `--notify-ready`. This flag requires a working systemd notification socket. The manager supplies `NOTIFY_SOCKET` for local IPC. Keep it out of configuration files. Manual launches omit the flag and use no notification socket.

After instantiating the module, the page waits up to 30 seconds for both the tunnel constructor and the desktop key generator. An early exit or missing binding stops setup before temporary access. The wait does not extend any sign-in, host or network deadline. A temporary-access failure with an uncertain outcome requires checking Management for an existing browser peer before reconnecting.

## Protected settings and service identities

The examples use `console.example`. Substitute the reviewed public hostname consistently. A non-default listener port belongs in both public origins. Use DNS names and trusted certificates with the corresponding subject alternative names. Set the Dashboard origin in Management to exactly the same string. Do not include a trailing slash, URL credentials, query or fragment. Never add a password, bearer, client secret or private authority address to the browser file.

| Path on the edge node | Owner and mode | Contents |
| --- | --- | --- |
| `/etc/netbranch/dashboard.json` | `root:root 0644` | Copy [public.example.json](public.example.json). Its sole field is the canonical HTTPS origin. The unit receives a read-only snapshot through systemd `LoadCredential` and checks it against the signed manifest before opening its listener. |
| `/etc/netbranch/portalguard.json` | `root:root 0644` | Copy [portalguard.example.json](portalguard.example.json). It pins the public listener, private readiness socket, certificate, upstream IP literals, CA files and exact TLS names. Never publish it under the document root. |
| `/etc/netbranch/edge.json` | `root:root 0600` | Copy [edge.example.json](../edge.example.json). The Traefik endpoint must be loopback and match `traefik.address` in the guard profile. Adapt the combined or standalone service ports. |
| `/etc/netbranch/certs/fullchain.pem` | `root:root 0644` | PEM public leaf and intermediates for the Dashboard hostname. |
| `/etc/netbranch/certs/private.pem` | `root:root 0400` | Matching private key. The system manager supplies it to the gateway using `LoadCredential`. The unit stages a service-owned `0400` file in `/run/netbranch-portalguard/` (mode `0700`) so a systemd ACL granting the dynamic user read access cannot relax the gateway’s strict mode checks. The service manager removes that directory on stop. The Traefik preparer writes its own protected bundle. |
| `/etc/netbranch/certs/portal-ca.pem`, `edge-ca.pem` | `root:root 0644` | Trust anchors for the portal and Traefik respectively. Use only the designated CA for each hop. |
| `/opt/netbranch/service-config/traefik.tls.pem` | `root:nb-traefik 0640` | Generated key and certificate bundle. Preserve permissions on the generated route and server files. |

Keep public configuration and certificate ancestors root-owned and traversable by the isolated service accounts, typically `0755`. Place operator secrets in separate protected directories. The public key file and the private key file have different permissions. Never expose a parent directory through the static server. The gateway and Dashboard run as separate dynamic users. Their executables and the static export must be root-owned and read-only to the services.

## Deployment order

The signed site installer creates a fresh `/srv/netbranch` with mode `0755` even under a restrictive operator umask. It refuses a symlink, a group-writable or world-writable directory, and any ancestor the dynamic service user cannot traverse. It leaves pre-existing permissions intact. Keep protected credentials outside that directory.

1. Provision Management, Signal, Relay and the dedicated portal. The portal must accept the public Host and exact browser Origin even on its private verified TLS listener. Firewall its socket to the edge hosts. No browser route addresses the private authority. Configure separate issuer verification and key freshness limits in Management.
2. Install the pinned Traefik executable using the [native installer](../INSTALLER.md). Prepare its checked configuration with `sudo python3 infrastructure_files/native/services.py --profile /etc/netbranch/edge.json prepare` or merge the edge object into the selected service profile. Include the [runtime entries](../edge.runtime.example.json) in the installation profile after the local services.
3. Install the static export and units on the edge node. Use a fresh edge host. Include `portalguard` in the native binary profile so `/opt/netbranch/current/bin/portalguard` exists.
4. Wait for the Dashboard start job to succeed before activating Traefik and starting the public gateway. Stop deployment on any error. The gateway orders its startup after the Dashboard but its weak dependency still permits startup if the Dashboard fails. Keep the public listener blocked until the gateway health probe and authenticated end-to-end tests pass.

```sh
sudo install -d -m 0755 /usr/libexec/netbranch
sudo python3 -I infrastructure_files/native/dashboard/install_site.py /srv/netbranch-build/site.tar.gz /srv/netbranch-build/site.sig
sudo install -m 0755 infrastructure_files/native/dashboard/serve.py /usr/libexec/netbranch/dashboard-serve.py
sudo install -m 0644 infrastructure_files/native/dashboard/netbranch-*.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now netbranch-dashboard.service
sudo python3 infrastructure_files/native/install.py --config /etc/netbranch/install.json activate
sudo systemctl enable --now netbranch-portalguard.service
```

The public gateway owns TCP 443. Traefik listens on `127.0.0.1:18443` with TLS 1.3, its private ping uses `127.0.0.1:18081`, and the static server uses `127.0.0.1:19647`. For any non-loopback Management, Signal or Relay address, add an `edge.backend_tls` object as below. All three roles must then speak verified HTTPS including the readiness ports. Configure their listeners for TLS 1.3 and ALPN h2 for gRPC. Traefik verifies the CA and SNI. Enforce the minimum version on those backend services. Keep exactly one relay instance per advertised relay URL.

```json
{
  "ca_file": "/etc/netbranch/certs/backend-ca.pem",
  "management": "management.example",
  "signal": "signal.example",
  "relay": "relay.example"
}
```

The [version 2 gateway profile](portalguard.example.json) requires an explicit `role` and `replicas`. Provision a dedicated instance, TLS identity, portal listener and network budget for each role. Preflight rejects missing roles or invalid replica counts.

| Role | Portal routes | Other routes |
| --- | --- | --- |
| `dashboard` | `POST /session`, `POST /session/token`, `POST /session/logout`, `GET /.well-known/jwks.json` | Approved static assets, API and service endpoints via the checked loopback proxy. |
| `cli` | Factor-bearing `POST /session` with mandatory `peer_sha256`, `POST /session/logout`, `GET /.well-known/jwks.json` | Closed, including rotation, API and static pages. Supply the same complete transport schema and point the unused Traefik record at an isolated loopback endpoint. |

Use separate origin, socket, key, upstream and readiness addresses when preparing a second gateway. Both roles deny the private namespace. Portal requests connect directly to the configured IP and verify the declared TLS name. Redirects, login cookies, trusted incoming forwarding headers, credentials in URLs, discovery and automatic retries are disallowed.

Set `replicas` to the maximum number of active front ends sharing the portal's admission budget, including any simultaneous commissioning activity. Allowed values run from 1 through 5. Each process accepts at most `floor(5 / replicas)` login attempts per client IP and `floor(25 / replicas)` total per rolling minute. The portal enforces a separate 30-attempt limit. The gateway counters are local and reset on restart. Enforce a persistent shared admission limit at the upstream boundary when process restarts or direct access could invalidate the budget. Keep old replicas drained for a full interval when changing the count.

The gateway allows five seconds to read credentials. Only an interactive `POST /session` has a 26-second issuer deadline and a 27-second response deadline, with a 30-second browser limit. This accommodates password verification under load. Publication, renewal and logout retain the 10-second upstream and 12-second response budgets. The gateway handles these requests directly, outside the Traefik route graph. A missing deadline mechanism blocks the request. A partial write, failed flush or failed timeout reset ends the connection. Treat a lost login or rotation as uncertain. Start recovery at the owner and prevent automatic resubmission. The CLI role requires a numeric code of six to ten digits and still rejects rotation.

The private `GET /ready` on `127.0.0.1:18082` reports 204 after a successful TLS key-publication probe. It polls once per minute and never spends a login attempt. Verify the API and actual permissions separately. The static page, Management `GET /api/health/management` returning 204 and Traefik ping cannot establish a successful user login.

## Session and failure handling

Enter the username, password and optional numeric code only on the reviewed origin. Each submission clears the credential fields. Re-enter the complete form with a fresh code if challenged. The browser holds one generation in memory per tab. A page reload or restored page requires a new sign-in. Do not share tokens between tabs. The displayed clock is the conservative remaining access time. Renewal never extends the original one-hour wall. Signing out removes the local session even if remote revocation is unconfirmed. A previously issued token can remain acceptable to an offline verifier until its signed expiry.

The browser accepts one sign-in at a time and blocks further writes after an uncertain mutation. If a Management mutation has an unknown outcome, reconcile the request ID against the original service and read current state before attempting another write. There is no generic server-side result receipt for every existing Management mutation. The browser never automatically repeats those writes. Keep high-risk workflows that require exactly-once recovery gated until the target API has a durable receipt.

## Owner administration

Under **Settings → MCP access**, an enrolled account owner can inspect the current read policy, approved tools, catalog digest, profile and state deadlines, checkpoint, limits and stop record. The account and role are checked again in Management. An expired feed, changed account, loss of access or hidden tab clears the current view. A sibling view can signal invalidation using an origin-local broadcast channel. The message carries no state or credentials. Open other tenants in their own authenticated session.

Emergency suspension is the only supported change. The form clears on submission. The browser retires the old session and requests fresh interactive credentials with a numeric factor from the existing portal. It rejects a replacement for a different subject. Management separately requires a current owner and a Dashboard token issued within 60 seconds, the enrolled origin, matching account and exact profile digest. It recomputes the signed action commitment from the account, profile and operation. The issuing authority must require an unused current factor for that exact action and strip the proof on renewal. A recent login without the proof is refused. This control can only deny service. Grant issuance, changes to scope, reactivation and administrative tool mutations are unavailable from this panel. Independent review remains with the identity authority.

The stop applies to the account on all replicas sharing the primary. If the response is lost, do not repeat the operation or assume a failure. Check the latest account stop record against the database receipt and investigate the operation ID with the operator. Preserve the stop across promotion and restoration. When the state feed expires, the ordinary status read refuses and the panel clears tool information. The authenticated owner can still request the stop-only view with the single header `X-MCP-Stop-Only: 1` on the exact owner GET path. Only the pinned account, current and recorded profile commitments, stop time, receipt UUID and viewer attribution flag may be returned. After interactive sign-in the panel repeats this lookup and checks the account and commitment before submitting a stop. Authorization loss, an expired human session or a changed commitment prevents submission. An already authenticated owner may submit a deny-only stop on the exact owner route using the independently verified account and profile digest. This requires the same action-bound step-up, origin and primary database authorization. The request must exactly encode the compact JSON object `{"accountID":"APPROVED_ACCOUNT","profileSHA256":"PINNED_SHA256"}` and a fresh UUID v4 in `X-Request-ID`. Never use stale grant information to authorize access. If the binding cannot be confirmed, fence the private listener out of band. Follow the [private tool deployment and recovery procedure](../INSTALLER.md#private-management-tools).

The build applies [the owner settings patch](mcp-admin.patch) after the pinned donor changes, replaces the retired settings component with [MCPAdmin.tsx](MCPAdmin.tsx) and records both SHA-256 digests in the exported notices. It never enables the donor's MCP login or account management flows. The public gateway rejects all paths beginning with `/api/mcp` except the precise authenticated owner path `/api/mcp-admin`. The separate machine listener accepts no Dashboard credential.

### Receipt reconciliation

The Dashboard generates a UUID v4 for each submitted stop and passes it in `X-Request-ID`. While the view is authorized, it shows the submitted UUID and profile digest separately from the original receipt. Record the UUID in a restricted incident log before leaving the page. The browser keeps it only in the current view's memory. A missing reply never starts a second stop.

The stop-only GET returns `accountID`, `profileSHA256` for the current enrollment, `recordedProfileSHA256` for the original stop, `suspendedAt` as Unix seconds, `operationID` and `recordedByViewer`. Without a stop, the recorded digest and UUID are empty, the timestamp is zero and the flag is false. A profile rotation leaves the original stop in force. An exact receipt must match the account, original viewer, submitted digest and submitted UUID. A stop recorded by another owner or under a different UUID or digest remains effective but does not confirm the submitted request. No actor identity is returned.

Management returns 204 only when the transaction records that exact stop or finds its identical receipt. A conflict returns 409 without overwriting the original. Leave the listener fenced after response loss or conflict until the independent owner check and primary record agree. Never remove a receipt to make a retry succeed.

### Component qualification

Use `--admin-fixture /srv/netbranch-build/admin-fixture.js` with the host build above to prepare the isolated browser exercise using the locked Linux amd64 esbuild binary. Keep this generated test module outside the deployed export. Copy it and [admin_browser.py](admin_browser.py) into a disposable Debian Trixie QEMU guest. Run the following as an unprivileged guest user.

```sh
python3 admin_browser.py chromium /usr/bin/chromium /srv/netbranch-build/admin-fixture.js
python3 admin_browser.py firefox /usr/bin/firefox-esr /srv/netbranch-build/admin-fixture.js
```

This exercises the real settings component against an in-memory session double. It covers form focus and clearing, concurrent submissions, changed profile pins, stale-feed suspension, lost replies, conflicting actor, operation and profile receipts, cross-context invalidation, withdrawal of read access, expired state, account mismatch and credential redaction. A successful fixture cannot establish end-to-end issuer, browser keyboard, multi-tab or production TLS behavior. Run those gates separately before opening ingress.

## QEMU checks

Use separate runs for isolated fixtures and the commissioned authority. Build everything on the host before copying the binaries into the disposable guest. For the isolated gateway and browser checks, this release passed seven gateway tests, the Dashboard credential filter, four browser peer option checks, twelve compiled session checks and the Chromium owner component in a Trixie guest. The site installer rejected an invalid signature and installed the approved site. Those outcomes do not establish an interactive shell or a VNC desktop.

Run the following as an unprivileged user in a fresh Debian Trixie amd64 QEMU guest with Python 3, OpenSSL, Node 20.19 or newer, Chromium and a matching ChromeDriver. For this isolated fixture, build a separate export using a public configuration containing exactly `{"publicOrigin": "https://console.example:19443"}` without a trailing newline. Supply a copy of this source tree, the compiled gateway, that export and the optional guest-only module emitted by the build command. Keep that module outside the production document root. Use an isolated test subnet with no external credentials. Keep ports 19441–19445, 19448 and 19647 free. Do not run a live Dashboard service on these ports during the fixture. For the Firefox run, also install Firefox ESR, `python3-websocket` and `libnss3-tools`. Bind the fixture name `console.example` exclusively to `127.0.0.1` in this disposable guest. Use a separate browser profile and run one browser at a time. The fixture limits speculative processes and cache memory while keeping TLS verification and browser isolation enabled.

```sh
node infrastructure_files/native/dashboard/portal_test.mjs /srv/netbranch-build/portal.mjs
python3 -I infrastructure_files/native/dashboard/portal_smoke.py \
  --guard /srv/netbranch-build/portalguard --site /srv/netbranch-build/dashboard-out
python3 -I infrastructure_files/native/dashboard/portal_smoke.py \
  --guard /srv/netbranch-build/portalguard --site /srv/netbranch-build/dashboard-out --browser
python3 -I tests/integration/guest/v2_firefox.py \
  --dashboard "$PWD/infrastructure_files/native/dashboard" \
  --guard /srv/netbranch-build/portalguard --site /srv/netbranch-build/dashboard-out
```

The Node suite uses synthetic replies and the actual compiled session module to check deadlines, concurrent requests, generation changes and unknown outcomes. The Python fixture starts the real gateway and static server, two local TLS doubles, and optionally Chromium with a disposable profile pinned to the generated test certificate. It uses synthetic credentials and unsigned test data. It exercises HTTP routing and user interaction independently from issuer signature checks. Repeat deployment qualification through the actual Traefik release, enrolled vendor portal and Management with real policy fixtures in an isolated lab. Verify stream continuity, HA failover, key rotation, expired grants, other browser engines, stale tabs and effective traffic cutoff before production admission. Keep only sanitized counts and evidence. Do not archive browser profiles or record credentials.


### Real browser qualification

Use a second, fully enrolled site on an isolated QEMU network. Install the same signed export and services as above. Serve the private test hostname over TLS with the commissioned certificate. Verify the actual issuer publication and each edge service before using a sign-in factor. Provision the site owner and a different user through the authority. Commission host policies separately for the two Linux targets and leave the second tenant untrusted.

[The Chromium guest test](../../../tests/integration/guest/dashboard_browser.py) uses ChromeDriver with TLS validation and an isolated NSS database. Run as root only in the disposable guest. The browser runs as an unprivileged user. Stage the versioned Chromium fixture on the same filesystem as `/var/lib` and provision the guest marker recorded by [the QEMU driver](../../../tests/integration/guest/stage01.py). Use a root-owned `0600` JSON file in `/run` with `origin`, `username`, `password`, `caFile`, `factorFile` and `mode`. The origin must be the private HTTPS test site with an explicit port. Set `caFile` to the trusted test CA and `factorFile` to an absent fresh path in a root-only directory. Deliver a new factor to that path as a root-owned `0600` file only after the sign-in form requests it. Never use the production authority or print request headers. Delete both files after each trial.

* For `dashboard`, check the initial keyboard focus, sign-in and independent state in a second tab. Repeat with the other supported browser. Transfer owner rights while an old tab is idle, then check permission loss before approving a new action.
* For `ssh`, add `peerID` and `osUser` to the settings. Use a permitted non-root account. Require the interactive terminal to confirm the account through `id -un`.
* For `vnc`, supply `peerID` and `osUser` for the virtual session. Approve at the destination. Require a live, visible framebuffer and the connected viewer controls. Repeat without `osUser` on a host with an attached console.

```sh
python3 tests/integration/guest/dashboard_browser.py   --tools /opt/guest/browser --config /run/guest/browser.json
```

Observe each logout independently at Management and the destination. Confirm removal of that temporary peer, generated rule and live session while the unrelated native lease remains. Repeat a role withdrawal without signing out. Attempt the same operations with a nonmember and a second tenant. Require denial before allocation. Record only the issuer, publication epoch and digest, generation identifier, peer ID, user UUID and map serial in the restricted lab record. Never preserve the password, factor, bearer, private key, browser state or framebuffer.
