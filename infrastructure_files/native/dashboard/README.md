<!-- README.md|infrastructure_files/native/dashboard/README.md|rev 4.0.0 -->

# Dashboard and public TLS gateway

Use this fork's browser export and clients together. The stock Dashboard, the original HA callback setup and authentication settings from older releases are incompatible. Move to a dedicated HTTPS origin under operator control. Remove old site workers and clear previous site data before cutover. Sign-in refuses to run under a controlling worker.

The browser talks only to the Dashboard origin. A dedicated third party vendor portal must already be enrolled for the site's tenant and the `netbird-dashboard` audience. The separate native-client portal uses its own origin, service identity and grant. This repository ships neither portal nor any private authority code.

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
mkdir -p /srv/netbird-ha-build
python3 infrastructure_files/native/dashboard/build.py \
  --source /srv/input/dashboard \
  --node-bin /srv/input/node-v24.24.0/bin \
  --session-module /srv/netbird-ha-build/portal.mjs \
  --output /srv/netbird-ha-build/dashboard-out --jobs 2
go build -p 2 -trimpath -o /srv/netbird-ha-build/portalguard ./infrastructure_files/native/dashboard/portalguard
```

The [donor commit](https://github.com/netbirdio/dashboard/tree/0c64760c60ceeea7320c824728519a5e1750dfcc) is `0c64760c60ceeea7320c824728519a5e1750dfcc`. Its tree must equal `e6c18a1fe5246014b6298c667ebe45f4e8737be6`. The build exports that object, applies [upstream.patch](upstream.patch), removes disabled modules before compilation and verifies the patched package-lock SHA-256 `ba62a48404ec1c3853d8b46f8fb983913148345a7b18335525566e877f71ddb8`. The Next.js 16.5.1 [GitHub source pin](../sources.lock.json) and the npm registry tarball have different digests. The wrapper checks the npm tarball's SHA-512 separately and uses `npm ci` with lifecycle scripts disabled. The static export runs the explicit build and post-build commands. Inline application scripts become local files. Each HTML entry carries SHA-384 script integrity. The server adds the runtime configuration integrity hash.

Keep the exported `licenses/` directory with each release. It records the donor tree, npm and Node versions, package lock, patch digest, Dashboard license, authors, font and package notices. The former NetBird 0.85.1 browser client, Go 1.26.10 runtime and IronRDP 0.0.2 hashes remain in `excludedAssetsSHA256` for provenance. Those binaries are absent. Browser peer enrollment, SSH, RDP and VNC require an independent grant and remain disabled. The browser cannot publish applications. Operators can commission a separate [private resource proxy](../../../proxy/README.md) outside this edge. The public gateway below only serves this deployment's fixed endpoints.

## Protected settings and service identities

The examples use `console.example`. Substitute the reviewed public hostname consistently. A non-default listener port belongs in both public origins. Use DNS names and trusted certificates with the corresponding subject alternative names. Set the Dashboard origin in Management to exactly the same string. Do not include a trailing slash, URL credentials, query or fragment. Never add a password, bearer, client secret or private authority address to the browser file.

| Path on the edge node | Owner and mode | Contents |
| --- | --- | --- |
| `/etc/netbird-ha/dashboard.json` | `root:root 0644` | Copy [public.example.json](public.example.json). Its sole field is the canonical HTTPS origin. |
| `/etc/netbird-ha/portalguard.json` | `root:root 0644` | Copy [portalguard.example.json](portalguard.example.json). It pins the public listener, private readiness socket, certificate, upstream IP literals, CA files and exact TLS names. Never publish it under the document root. |
| `/etc/netbird-ha/edge.json` | `root:root 0600` | Copy [edge.example.json](../edge.example.json). The Traefik endpoint must be loopback and match `traefik.address` in the guard profile. Adapt the combined or standalone service ports. |
| `/etc/netbird-ha/certs/fullchain.pem` | `root:root 0644` | PEM public leaf and intermediates for the Dashboard hostname. |
| `/etc/netbird-ha/certs/private.pem` | `root:root 0400` | Matching private key. The system manager supplies it to the gateway using `LoadCredential`. The unit stages a service-owned `0400` file in `/run/netbird-portalguard/` (mode `0700`) so a systemd ACL granting the dynamic user read access cannot relax the gateway’s strict mode checks. The service manager removes that directory on stop. The Traefik preparer writes its own protected bundle. |
| `/etc/netbird-ha/certs/portal-ca.pem`, `edge-ca.pem` | `root:root 0644` | Trust anchors for the portal and Traefik respectively. Use only the designated CA for each hop. |
| `/opt/netbird-ha/service-config/traefik.tls.pem` | `root:nbha-traefik 0640` | Generated key and certificate bundle. Preserve permissions on the generated route and server files. |

Keep public configuration and certificate ancestors root-owned and traversable by the isolated service accounts, typically `0755`. Place operator secrets in separate protected directories. The public key file and the private key file have different permissions. Never expose a parent directory through the static server. The gateway and Dashboard run as separate dynamic users. Their executables and the static export must be root-owned and read-only to the services.

## Deployment order

1. Provision Management, Signal, Relay and the dedicated portal. The portal must accept the public Host and exact browser Origin even on its private verified TLS listener. Firewall its socket to the edge hosts. No browser route addresses the private authority. Configure separate issuer verification and key freshness limits in Management.
2. Install the pinned Traefik executable using the [native installer](../INSTALLER.md). Prepare its checked configuration with `sudo python3 infrastructure_files/native/services.py --profile /etc/netbird-ha/edge.json prepare` or merge the edge object into the selected service profile. Include the [runtime entries](../edge.runtime.example.json) in the installation profile after the local services.
3. Install the static export and units on the edge node. The example is for a fresh installation. On upgrades publish into a new directory, preserve the old tree and switch releases as a single change.
4. Start the Dashboard, activate Traefik with the installer, then start the public gateway. Keep the public listener blocked until the gateway health probe and authenticated end-to-end tests pass.

```sh
sudo install -d -m 0755 /usr/libexec/netbird-ha /opt/netbird-ha/dashboard
sudo install -m 0755 /srv/netbird-ha-build/portalguard /usr/libexec/netbird-ha/portalguard
sudo install -m 0755 infrastructure_files/native/dashboard/serve.py /usr/libexec/netbird-ha/dashboard-serve.py
sudo cp -R /srv/netbird-ha-build/dashboard-out /opt/netbird-ha/dashboard/out
sudo chown -R root:root /opt/netbird-ha/dashboard/out
sudo chmod -R u=rwX,go=rX /opt/netbird-ha/dashboard/out
sudo install -m 0644 infrastructure_files/native/dashboard/netbird-*.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now netbird-dashboard.service
sudo python3 infrastructure_files/native/install.py --config /etc/netbird-ha/install.json activate
sudo systemctl enable --now netbird-portalguard.service
```

The public gateway owns TCP 443. Traefik listens on `127.0.0.1:18443` with TLS 1.3, its private ping uses `127.0.0.1:18081`, and the static server uses `127.0.0.1:19647`. For any non-loopback Management, Signal or Relay address, add an `edge.backend_tls` object as below. All three roles must then speak verified HTTPS including the readiness ports. Configure their listeners for TLS 1.3 and ALPN h2 for gRPC. Traefik verifies the CA and SNI. Enforce the minimum version on those backend services. Keep exactly one relay instance per advertised relay URL.

```json
{
  "ca_file": "/etc/netbird-ha/certs/backend-ca.pem",
  "management": "management.example",
  "signal": "signal.example",
  "relay": "relay.example"
}
```

The [version 2 gateway profile](portalguard.example.json) requires an explicit `role` and `replicas`. Provision a dedicated instance, TLS identity, portal listener and network budget for each role. Replace a version 1 profile before deploying the new binary. Preflight rejects missing roles or invalid replica counts.

| Role | Portal routes | Other routes |
| --- | --- | --- |
| `dashboard` | `POST /session`, `POST /session/token`, `POST /session/logout`, `GET /.well-known/jwks.json` | Approved static assets, API and service endpoints via the checked loopback proxy. |
| `cli` | Factor-bearing `POST /session` with mandatory `peer_sha256`, `POST /session/logout`, `GET /.well-known/jwks.json` | Closed, including rotation, API and static pages. Supply the same complete transport schema and point the unused Traefik record at an isolated loopback endpoint. |

Use separate origin, socket, key, upstream and readiness addresses when preparing a second gateway. Both roles deny the private namespace. Portal requests connect directly to the configured IP and verify the declared TLS name. Redirects, login cookies, trusted incoming forwarding headers, credentials in URLs, discovery and automatic retries are disallowed.

Set `replicas` to the maximum number of active front ends sharing the portal's admission budget, including overlap during upgrades. Allowed values run from 1 through 5. Each process accepts at most `floor(5 / replicas)` login attempts per client IP and `floor(25 / replicas)` total per rolling minute. The portal enforces a separate 30-attempt limit. The gateway counters are local and reset on restart. Enforce a persistent shared admission limit at the upstream boundary when process restarts or direct access could invalidate the budget. Keep old replicas drained for a full interval when changing the count.

Portal requests have a five-second credential read budget and a twelve-second response budget around the upstream operation. A missing deadline mechanism blocks the request. A partial write, failed flush or failed timeout reset ends the connection. Treat a lost login or rotation as uncertain. Start recovery at the owner and prevent automatic resubmission. The CLI role requires a numeric code of six to ten digits and still rejects rotation.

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

Use `--admin-fixture /srv/netbird-ha-build/admin-fixture.js` with the host build above to prepare the isolated browser exercise using the locked Linux amd64 esbuild binary. Keep this generated test module outside the deployed export. Copy it and [admin_browser.py](admin_browser.py) into a disposable Debian Trixie QEMU guest. Run the following as an unprivileged guest user.

```sh
python3 admin_browser.py chromium /usr/bin/chromium /srv/netbird-ha-build/admin-fixture.js
python3 admin_browser.py firefox /usr/bin/firefox-esr /srv/netbird-ha-build/admin-fixture.js
```

This exercises the real settings component against an in-memory session double. It covers form focus and clearing, concurrent submissions, changed profile pins, stale-feed suspension, lost replies, conflicting actor, operation and profile receipts, cross-context invalidation, withdrawal of read access, expired state, account mismatch and credential redaction. A successful fixture cannot establish end-to-end issuer, browser keyboard, multi-tab or production TLS behavior. Run those gates separately before opening ingress.

## QEMU checks

For 3.0.0 the Trixie guest ran ten tests against the compiled session module including fresh owner confirmation, hidden-tab cancellation and subject changes. Four gateway tests covered the precise owner route, CLI isolation, quota and lifecycle. Two owner handler tests covered request boundaries and transactional checks on an isolated PostgreSQL primary. These checks used synthetic principals.

For the 2.1.0 baseline, the Trixie QEMU guest ran the installed gateway against a synthetic HTTPS portal and routing fixture. Health, TLS 1.3, publication freshness, static policy, exact paths, header filtering, framing, login quotas, renewal and logout passed. The CLI gateway fixture also verified origin and factor refusal plus aggregate local quotas across one through five declared replicas. A real upstream portal, a running Traefik cluster, persistent shared throttling and restart behavior require independent site tests.

The baseline donor patch SHA-256 is `1e29e62ebcd9565e37a95e7e1b37f1a923cd4784be8fb39d8da67cd2bfd6421f`. The baseline production export contained 42 HTML pages. In the Debian Trixie guest the production session module passed seven Node checks. Chromium 156.0.8078.79 passed the 1280 and 1440 desktop layout, keyboard, numeric factor, API header, storage, renewal and sign-out checks against the installed gateway. Firefox ESR 153.5.1 passed both desktop layouts, keyboard input, factor denial and acceptance, credential-field clearing, authenticated API access, foreground renewal, separate tabs, storage and logout using a test CA and BiDi. These use isolated fixtures. They cannot certify a site's real issuer, stream liveness or grant state.


Run the following as an unprivileged user in a fresh Debian Trixie amd64 QEMU guest with Python 3, OpenSSL, Node 20.19 or newer, Chromium and a matching ChromeDriver. Supply a copy of this source tree, the compiled gateway, the complete export and the optional guest-only module emitted by the build command. Keep that module outside the production document root. Use an isolated test subnet with no external credentials. Keep ports 19441–19445, 19448 and 19647 free. Do not run a live Dashboard service on these ports during the fixture. For the Firefox run, also install Firefox ESR, `python3-websocket` and `libnss3-tools`. Bind the fixture name `console.example` exclusively to `127.0.0.1` in this disposable guest. Use a separate browser profile and run one browser at a time. The fixture limits speculative processes and cache memory while keeping TLS verification and browser isolation enabled.

```sh
node infrastructure_files/native/dashboard/portal_test.mjs /srv/netbird-ha-build/portal.mjs
python3 -I infrastructure_files/native/dashboard/portal_smoke.py \
  --guard /srv/netbird-ha-build/portalguard --site /srv/netbird-ha-build/dashboard-out
python3 -I infrastructure_files/native/dashboard/portal_smoke.py \
  --guard /srv/netbird-ha-build/portalguard --site /srv/netbird-ha-build/dashboard-out --browser
python3 -I tests/integration/guest/v2_firefox.py \
  --dashboard "$PWD/infrastructure_files/native/dashboard" \
  --guard /srv/netbird-ha-build/portalguard --site /srv/netbird-ha-build/dashboard-out
```

The Node suite uses synthetic replies and the actual compiled session module to check deadlines, concurrent requests, generation changes and unknown outcomes. The Python fixture starts the real gateway and static server, two local TLS doubles, and optionally Chromium with a disposable profile pinned to the generated test certificate. It uses synthetic credentials and unsigned test data. It exercises HTTP routing and user interaction independently from issuer signature checks. Repeat deployment qualification through the actual Traefik release, enrolled vendor portal and Management with real policy fixtures in an isolated lab. Verify stream continuity, HA failover, key rotation, expired grants, other browser engines, stale tabs, rollback and effective traffic cutoff before production admission. Keep only sanitized counts and evidence. Do not archive browser profiles or record credentials.

Rollback requires a coordinated return to the previously qualified browser export, gateway, upstream configuration and compatible identity data. Drain active sessions, withdraw public access, stop the gateway, restore all matched files from protected backup and recheck readiness and identity policy before reopening traffic. Never enable legacy sign-in paths alongside this deployment.
