<!-- infrastructure_files/native/dashboard/README.md | rev 1.0.0 -->
<!-- Copyright 2024-2027 Brian Verre, All Rights Reserved. -->

# Native NetBird Dashboard

This build uses Dashboard `v2.101.0`, commit `0c64760c60ceeea7320c824728519a5e1750dfcc`, and source tree `e6c18a1fe5246014b6298c667ebe45f4e8737be6`. The checked patch pins Next.js `16.5.1` in both npm manifests and retains the static Next export. The attached Next.js framework source ZIP remains an independent input. The npm package resolves to the registry tarball and must match its own SHA-512 integrity. [Dashboard source](https://github.com/netbirdio/dashboard/tree/0c64760c60ceeea7320c824728519a5e1750dfcc) · [Next.js registry metadata](https://registry.npmjs.org/next/16.5.1)

## Build the static export

Pre-acquire the donor Git object, Linux Node `v24.24.0` and npm `11.21.3`. Preserve the npm cache for the patched `package-lock.json`, including matching platform packages. Prepare the npm cache outside deployment by applying `upstream.patch` to a scratch donor checkout with `git apply --unidiff-zero`, then running `npm ci --ignore-scripts` against the registry from that scratch checkout. The build wrapper reads the pinned source object from a local repository and verifies the complete updated lock SHA-256 before offline installation. `postbuild.js` moves inline scripts into separate JS files and puts a same-origin public-configuration script before the generated application bundles.

Stage `netbird.wasm` at the root of the asset directory from the pinned NetBird `v0.85.1` [browser-client distribution](https://pkgs.netbird.io/wasm/client/v0.85.1). The donor's `wasm_exec.js` has the exact Go 1.26.10 runtime SHA-256. Stage the four [IronRDP v0.0.2 release assets](https://github.com/netbirdio/IronRDP/releases/tag/v0.0.2) under `ironrdp-pkg/` and the upstream `LICENSE-MIT` and `LICENSE-APACHE` texts under `ironrdp-notices/`. The IronRDP notices come from commit `2b9cff51ddfaf0415ce3a284aaf3bbf5e36b949e`. `build.py` checks every asset digest before copying and preserves Dashboard, npm, font, Go, NetBird, and IronRDP license notices in the export.

```sh
python3 infrastructure_files/native/dashboard/build.py \
  --source /srv/input/dashboard.git \
  --assets /srv/input/dashboard-assets \
  --node-bin /srv/input/node-v24.24.0/bin \
  --npm-cache /srv/input/dashboard-npm-cache \
  --netbird-license /srv/input/netbird-0.85.1/LICENSE \
  --go-license /srv/input/go1.26.10/LICENSE \
  --output /srv/staging/dashboard-out \
  --jobs 2
```

## Deploy behind Traefik

Install the reviewed export read-only at `/opt/netbird-ha/dashboard/out`, with files readable by the unprivileged service and directories traversable. Install `serve.py` at `/usr/libexec/netbird-ha/dashboard-serve.py`. Copy and edit `public.example.json` as a root-owned `/etc/netbird-ha/dashboard.json`. The service requires read access to that file. It contains only public browser configuration. Management and Signal use the Dashboard's HTTPS origin through Traefik. The `oidcAuthority` may specify a separate HTTPS issuer origin when its OIDC endpoints use that origin. Update the public file and restart the service to apply a new origin or public client.

Register `<publicOrigin>/nb-auth` and `<publicOrigin>/nb-silent-auth` with the OIDC public client. Use authorization code with PKCE. Keep secret-bearing settings in Management or the identity provider. The static server refuses unknown fields in the public file. Both callback paths explicitly serve the root HTML export. Extensionless routes resolve to exported HTML, and absent paths return 404. The server serves Go and IronRDP WASM as `application/wasm` and sends a no-store policy on the runtime configuration and nonhashed files.

Install `netbird-dashboard.service` under `/etc/systemd/system/`, then run `systemctl daemon-reload` and `systemctl enable --now netbird-dashboard.service`. The included unit uses a non-login dynamic user and listens only on `127.0.0.1:19647`. Set the Traefik public service profile's `dashboard` endpoint to `127.0.0.1:19647`. Traefik checks `GET /` and routes Dashboard requests below Management API, gRPC, OIDC, and Relay routers. Verify local readiness at `http://127.0.0.1:19647/` before switching the public edge profile.

The native CSP permits scripts from this origin, allows WebAssembly compilation, and limits identity requests and frames to configured origins. It blocks inline JavaScript and service workers. The pinned Dashboard disables the OIDC worker in its provider. The native export removes the unused worker configuration templates and retains this login mode. The QEMU browser fixture checks same-origin HTTPS OAuth callback, authenticated account and peer views, denied inline JavaScript, absent worker registrations, static 404 and WASM initialization. A successful WASM initialization establishes adapter compatibility and does not establish an SSH session to a peer.

## Stage the browser fixture

Pre-acquire [Chrome for Testing headless shell](https://storage.googleapis.com/chrome-for-testing-public/159.0.8154.59/linux64/chrome-headless-shell-linux64.zip) and [ChromeDriver](https://storage.googleapis.com/chrome-for-testing-public/159.0.8154.59/linux64/chromedriver-linux64.zip), both `159.0.8154.59` for `linux64`. The browser dependency lock records verified package SHA-256s and versions from Debian trixie `main/binary-amd64/Packages`, SHA-256 `2efd6103f013081f8118f4c9f228739bc97bff2e4e1de496f80458c7e72a24ac`, authenticated by the Debian archive’s signed `InRelease`. The fixture uses the reserved `.test` origin and locally generated test credentials. Production installation does not need a browser or these packages.

```sh
python3 infrastructure_files/native/dashboard/prepare-browser.py \
  --chrome-zip /srv/input/chrome-headless-shell-linux64.zip \
  --driver-zip /srv/input/chromedriver-linux64.zip \
  --debs /srv/input/debian-dashboard-browser \
  --output /srv/staging/dashboard-browser
```

The browser launcher runs these binaries only inside the disposable QEMU guest. It imports the guest CA into an ephemeral Chromium NSS database and uses an unprivileged account with the Chromium sandbox flag disabled inside the QEMU isolation boundary. The fixture reports only named results and version data.

Run the layered browser fixture with [the single-guest topology](../../../tests/integration/qemu/stage06-dashboard.example.json). Stage the reviewed Combined binary and archived Traefik at `bin/netbird-server` and `bin/traefik`. Under `dashboard/`, stage `out/`, `browser/`, and `serve.py`. Stage the native `edge.py` under `native/`, the digest-pinned GeoLite inputs under `geo/`, and the Stage 06 edge and Dashboard fixture scripts with their shared guest helpers under `guest/`. Use `python3 guest/stage06_edge.py build-inputs stage06-credentials` to prepare a disposable certificate and fixture input directory before the runner snapshots the staging tree.

```sh
python3 tests/integration/qemu/run.py \
  --image /srv/input/debian-13-genericcloud-amd64.qcow2 \
  --image-sha256 003af4aaabaa9d85652a235b56ee2a15c8cfc2eb8f2c933d4d4223358e7e0bf0 \
  --topology tests/integration/qemu/stage06-dashboard.example.json \
  --artifacts /srv/staging/dashboard-lab \
  --output /srv/evidence/stage06-dashboard \
  --accel tcg
```

This lane qualifies the actual login and browser rendering behind Traefik with one Combined backend and embedded Dex. The two-replica peer lane qualifies Management and Signal load balancing, session failover and traffic paths independently.
