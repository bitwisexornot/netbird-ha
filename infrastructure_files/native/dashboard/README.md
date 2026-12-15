<!-- README.md|infrastructure_files/native/dashboard/README.md|rev 2.0.0 -->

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
| `/etc/netbird-ha/certs/private.pem` | `root:root 0400` | Matching private key. The system manager exposes a private read-only copy only to the gateway using `LoadCredential`. The Traefik preparer writes its own protected bundle. |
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
| `cli` | Factor-bearing `POST /session`, `POST /session/logout`, `GET /.well-known/jwks.json` | Closed, including rotation, API and static pages. Supply the same complete transport schema and point the unused Traefik record at an isolated loopback endpoint. |

Use separate origin, socket, key, upstream and readiness addresses when preparing a second gateway. Both roles deny the private namespace. Portal requests connect directly to the configured IP and verify the declared TLS name. Redirects, login cookies, trusted incoming forwarding headers, credentials in URLs, discovery and automatic retries are disallowed.

Set `replicas` to the maximum number of active front ends sharing the portal's admission budget, including overlap during upgrades. Allowed values run from 1 through 5. Each process accepts at most `floor(5 / replicas)` login attempts per client IP and `floor(25 / replicas)` total per rolling minute. The portal enforces a separate 30-attempt limit. The gateway counters are local and reset on restart. Enforce a persistent shared admission limit at the upstream boundary when process restarts or direct access could invalidate the budget. Keep old replicas drained for a full interval when changing the count.

The private `GET /ready` on `127.0.0.1:18082` reports 204 after a successful TLS key-publication probe. It polls once per minute and never spends a login attempt. Verify the API and actual permissions separately. The static page, Management `GET /api/health/management` returning 204 and Traefik ping cannot establish a successful user login.

## Session and failure handling

Enter the username, password and optional numeric code only on the reviewed origin. Each submission clears the credential fields. Re-enter the complete form with a fresh code if challenged. The browser holds one generation in memory per tab. A page reload or restored page requires a new sign-in. Do not share tokens between tabs. The displayed clock is the conservative remaining access time. Renewal never extends the original one-hour wall. Signing out removes the local session even if remote revocation is unconfirmed. A previously issued token can remain acceptable to an offline verifier until its signed expiry.

The browser accepts one sign-in at a time and blocks further writes after an uncertain mutation. If a Management mutation has an unknown outcome, reconcile the request ID against the original service and read current state before attempting another write. There is no generic server-side result receipt for every existing Management mutation. The browser never automatically repeats those writes. Keep high-risk workflows that require exactly-once recovery gated until the target API has a durable receipt.

## QEMU checks

The current patch SHA-256 is `1e29e62ebcd9565e37a95e7e1b37f1a923cd4784be8fb39d8da67cd2bfd6421f`. The release build produced 42 HTML pages. In the Debian Trixie guest the production session module passed seven Node checks. Chromium 156.0.8078.79 passed keyboard, numeric factor, API header, storage, renewal and sign-out checks. Firefox ESR 153.5.1 passed keyboard input, factor denial and acceptance, credential-field clearing, authenticated API, separate tabs, storage and logout using a test CA and BiDi. Renewal was exercised in Chromium. The role test covered CLI-only routes, factor requirements and divided quotas. These use isolated fixtures. They cannot certify a site's real issuer, stream liveness or grant state.


Run the following as an unprivileged user in a fresh Debian Trixie amd64 QEMU guest with Python 3, OpenSSL, Node 20.19 or newer, Chromium and a matching ChromeDriver. Supply a copy of this source tree, the compiled gateway, the complete export and the optional guest-only module emitted by the build command. Keep that module outside the production document root. Use an isolated test subnet with no external credentials. Keep ports 19441–19445 and 19647 free. Do not run a live Dashboard service on these ports during the fixture.

```sh
node infrastructure_files/native/dashboard/portal_test.mjs /srv/netbird-ha-build/portal.mjs
python3 -I infrastructure_files/native/dashboard/portal_smoke.py \
  --guard /srv/netbird-ha-build/portalguard --site /srv/netbird-ha-build/dashboard-out
python3 -I infrastructure_files/native/dashboard/portal_smoke.py \
  --guard /srv/netbird-ha-build/portalguard --site /srv/netbird-ha-build/dashboard-out --browser
```

The Node suite uses synthetic replies and the actual compiled session module to check deadlines, concurrent requests, generation changes and unknown outcomes. The Python fixture starts the real gateway and static server, two local TLS doubles, and optionally Chromium with a disposable profile pinned to the generated test certificate. It uses synthetic credentials and unsigned test data. It exercises HTTP routing and user interaction independently from issuer signature checks. Repeat deployment qualification through the actual Traefik release, enrolled vendor portal and Management with real policy fixtures in an isolated lab. Verify stream continuity, HA failover, key rotation, expired grants, other browser engines, stale tabs, rollback and effective traffic cutoff before production admission. Keep only sanitized counts and evidence. Do not archive browser profiles or record credentials.

Rollback requires a coordinated return to the previously qualified browser export, gateway, upstream configuration and compatible identity data. Drain active sessions, withdraw public access, stop the gateway, restore all matched files from protected backup and recheck readiness and identity policy before reopening traffic. Never enable legacy sign-in paths alongside this deployment.
