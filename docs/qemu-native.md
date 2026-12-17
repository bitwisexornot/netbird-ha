<!-- qemu-native.md|docs/qemu-native.md|rev 4.2.0 -->
# Native clients, live authority and replica loss in QEMU

Use this procedure with [the shared QEMU runbook](qemu-lab.md) for the host prerequisites, firmware, guest control, drive placement, Debian image preparation and separate Ubuntu profile. This run uses Debian 13 amd64. All compilation finishes before boot. The checks below run on installed programs in the guests. They are acceptance criteria. See [qualification](QUALIFICATION.md) for the actual coverage of a release.

This exercise cuts the **Management, Signal and Relay guest A**. PostgreSQL, Redis, the external issuer and both issuer readers stay powered. A separate writer promotion needs an independent witness, fencing and database recovery review. Neither exercise proves physical network or site independence.

## Allocate the guests

The table shows the original plan. For the reduced replay select the [recovery profiles](qemu/recovery-profiles.tsv) with `--recovery` and follow the [reduced allocation](qemu-lab.md#reduced-memory-profile-for-the-recovery-trial). Use the ordinals from [profiles.tsv](qemu/profiles.tsv). Give each new role the same approved RFC1918 IPv4 `/24` using [the network file](qemu-lab.md#create-a-new-overlay). A role's ordinal is its last octet. Pass `--network-file PATH` before the role when preparing a new seed. The documentation default `192.0.2.0/24` cannot be used to commission private services. Keep the switch isolated and use the selected addresses consistently in the clock, access lists and endpoint profiles. The example DNS names below are placeholders. Issue certificates with the chosen names and provision the same names, ports, CA roots and origins in every consuming profile.

| Role | Ordinal | vCPUs | RAM MiB | TCG cache MiB | Host CPUs at launch | Responsibility |
| --- | ---: | ---: | ---: | ---: | --- | --- |
| Z | 26 | 2 | 600 | 128 | 2,6 | Internal NTP reference |
| X | 24 | 2 | 1000 | 384 | 5–8 | Independently provisioned issuer, two portal roles and two signed feeds |
| D | 4 | 2 | 768 | 256 | inherited | Management and event databases, Redis, two supervised readers |
| A | 1 | 2 | 640 | 256 | inherited | First replica and first Relay URL |
| B | 2 | 2 | 640 | 256 | inherited | Surviving replica and second Relay URL |
| H | 8 | 2 | 1024 | 256 | 1,4 | Administrator peer, TLS edge, signed Dashboard, browser, canary |
| E | 5 | 2 | 680 | 128 | 5,7 | First Linux destination, later directory endpoint |
| F | 6 | 2 | 680 | 128 | 6,8 | Second Linux destination, later directory endpoint |
| L | 12 | 2 | 640 | 128 | inherited | Separate tenant and independent negative control |

The nine roles allocate 6,672 MiB of guest RAM and up to 1,920 MiB of translation caches. Leave additional headroom for QEMU, the switch and the host. CPU numbers assume nine available logical CPUs numbered 0–8. Apply the listed masks with `taskset -c` to the corresponding QEMU processes. Inherited means no additional mask. Record any remapping. For the second native preflight, D used 0–1, A used 2–3, B used 4–5 and H, E, F, X and Z shared 6–8. L inherited the host mask. A restart can change the mask. Verify all vCPU threads again after reboot. The five-guest observer timing comparison uses different assignments as recorded in [observer scheduling](qemu-lab.md#reproduce-the-observer-scheduling-comparison).

Prepare each **new** role with [prepare.sh](qemu/prepare.sh) using a verified, powered-off dependencies-only backing image. The 9 GiB virtual size is per sparse overlay. Use a new machine identity, cloud-init instance, key material and stream assignments for a fresh site. Do not clone an enrolled machine. For an occupied site preserve each original disk, seed, identity, address reservation and durable state. Do not recreate a seed to recover a reader or a peer.

Use these settings alongside the shared command template. Keep the serial channel and the switch controller accessible only to the lab owner.

| Item | Setting |
| --- | --- |
| Emulator | `qemu-system-x86_64 -nodefaults -no-user-config -machine q35 -cpu max -display none -no-reboot -parallel none` |
| Firmware and execution | QEMU firmware directory via `-L`, SeaBIOS `bios-256k.bin` via `-bios`, `-accel tcg,tb-size=N -smp V -m M` from the role table |
| Boot | Direct Debian kernel and matching initrd. Use the append string below. |
| Disk | `-drive file=disk,format=qcow2,if=virtio,cache=writeback,discard=unmap` in the role directory |
| Seed | `-drive file=seed,format=raw,if=virtio,readonly=on` with the NoCloud `cidata` volume |
| Entropy and observation | `-device virtio-rng-pci -serial file:serial -daemonize -pidfile pid` with independent role files |
| Private control | `-device virtio-serial-pci -chardev pipe,id=ctrl,path=ctrl -device virtserialport,chardev=ctrl,name=org.lab.control` with a protected FIFO pair and a separately provisioned in-guest handler |
| Switch | `-netdev socket,id=lan,fd=N` using an inherited connected socket descriptor from the isolated switch, plus `-device virtio-net-pci,netdev=lan,mac=MAC,romfile=`. Use the unique MAC written by the preparation tool. |

```text
root=/dev/vda1 console=ttyS0,115200n8 rw net.ifnames=0 systemd.mask=systemd-networkd-wait-online.service systemd.mask=apt-daily.timer systemd.mask=apt-daily-upgrade.timer
```

The guest control channel is separate from the network under test. The NoCloud seed alone gives no administrative access. Arrange the protected console or handler before startup. Keep the host and control channel out of the application data path. Use no host forwards, NAT, public bridge or second guest NIC. Match the NIC by MAC and rename it `lab0`. Use the shared UTC host-backed RTC setting `-rtc base=utc,clock=host`. Leave unrelated overlays stopped. Never run two machines holding the same address, key or writer role.

## Compile, inventory and distribute

Use [native build and deployment](BUILD_DEPLOY.md) and the [Dashboard build](../infrastructure_files/native/dashboard/README.md). Work from the repository root on a compatible Linux amd64 builder. The build script requires an absolute, absent output directory. The commands use an adjacent, private example directory. Keep it outside the checkout. Complete the signed static export and any required third-party runtime packages before boot.

```sh
set -eu
umask 077
out="$(dirname "$PWD")/native-artifacts"
infrastructure_files/native/build.sh "$out"
(cd "$out" && sha256sum -c SHA256SUMS)
(cd "$out" && sed 's|  bin/|  |' SHA256SUMS | LC_ALL=C sort -k2 | sha256sum)
mkdir "$out/tests"
bash docs/qemu/go-tests.sh build "$(realpath "$(command -v go)")" "$out/tests"
GOOS=js GOARCH=wasm CGO_ENABLED=0 go build -mod=readonly -p 2 \
  -trimpath -buildvcs=false -ldflags='-s -w' \
  -o "$out/peer.wasm" ./client/wasm/cmd
(cd "$out" && sha256sum tests/*.test peer.wasm > checks.sha256)
```

The release build uses Go 1.26.10 with the normal optimizer, stripped symbols, the release version, and `-O2 -g0` for native compiler inputs. Use up to eight jobs for the release programs. The recovery run used seven for Go tests. The second checksum command normalizes the installed `bin/` paths into the basename order of the 17-entry lab manifest. Its initial RC.3 digest before the SSH dependency correction was `55f65620a71c92ba459a39e709170937fd0b5a325673da925077a04d227de78e`. Retain the original path-bearing manifest for installation. The Go test helper only compiles and verifies executables. Run those with their fixtures on an isolated regression guest, outside the timed trial. Compare the independently built Wasm digest to the module inside the signed export and on H. Bind the public browser configuration byte for byte. Sign the archive under a single `site` root with a separately held Ed25519 release key. Deliver the verification key by an independent channel.

Copy only each role's approved payloads, configuration templates and scripts. Check each role's files against an independently reviewed subset of the manifest before installation, after installation and after any recovery. Keep private keys and runtime credentials out of the image, seed, binaries and distribution inventory.

## Commission in dependency order

### 1. Establish time and the external identity boundary

Boot Z first. Allow UDP 123 only from the isolated LAN. Verify `chronyc tracking` and the selected reference. A local isolated reference can establish agreement between guests without proving external UTC accuracy. Verify host UTC independently before testing expiry. Provision each client clock with Z as its sole lab source. Check every guest at boot and after a restart.

```sh
set -eu
test "$(systemd-detect-virt --vm)" = qemu
cat /proc/sys/kernel/random/boot_id
ip -br address show dev lab0
timedatectl timesync-status
test "$(timedatectl show -p NTPSynchronized --value)" = yes
```

Use the client clock checks on timesyncd guests and the chrony checks on Z. Measure offsets, delay, leap state and uncertainty. Stop if time is unreliable. Never change clocks to fit an approval.

X is an external dependency. Obtain two attended interactive portals, separate private feed identities and their issuer approvals from the authority operator. No identity server, operator credentials or site enrollment is bundled here. Bind the issuer's approved pathless HTTPS origin literally. The following port mapping is a lab choice.

| Path | Recipient and verification |
| --- | --- |
| Dashboard and key publication | `https://console.example.test:18443` via H. Proxy only the permitted portal paths to X's separate verified HTTPS listener on 18443. |
| Native user login | `https://cli.example:18444` to the independently enrolled native portal on X. |
| Dashboard withdrawal | D's Dashboard reader to the dedicated mTLS service on X, TCP 18445. |
| CLI withdrawal | D's CLI reader to a distinct mTLS service on X, TCP 18446. |
| Database and coordination | A/B to D, verified PostgreSQL on TCP 5432 and TLS Redis on TCP 6379. Restrict both to approved identities and addresses. |
| Native control | H's TCP pass-through for `management.example:18080` and `signal.example:18081` to A/B. Preserve TLS SNI and HTTP/2. |
| Native relay | Two independently named `rels://` endpoints on A and B, TCP 18082. Pin one relay instance per advertised URL. |

Commission the addresses used for each role's lookups explicitly. H resolves the issuer hostname locally to its gateway on 127.0.0.1. A, B, E, F and L reach the enrolled publication on X with the same issuer name, verified CA and exact key document. The browser on H always uses the protected Dashboard origin. The CLI name resolves to X. The native Management and Signal names on client peers resolve to H. Relay names resolve independently to A and B. Never redirect an end user to a private feed. Follow [identity trust](IDENTITY_TRUST.md). Require separate CLI and Dashboard audiences, approvals, reader signing identities, leaf certificates, streams and operation records. Both token verifiers use the same enrolled key publication. Check the key epoch and digest, active organization, current grant intervals, feed deadlines and remaining test budget. Expired or disputed authority requires an independently reviewed decision. It never permits changing a floor or extending a human session.

The [Chromium guest driver](../tests/integration/guest/dashboard_browser.py) requires an HTTPS origin under `.test` with an explicit port. For this lab, set the issuer and Dashboard origin to `https://console.example.test:18443` and the key URL to `https://console.example.test:18443/.well-known/jwks.json`. Before signing or enrolling anything, verify that the browser configuration, certificates, gateway profile, portal, Management, reader scopes and client trust records agree on the names and ports they consume. Keep the CLI portal distinct.

Confirm that the issuer permits the actual source addresses selected by each client, including L. Verify the source route and the issuer's access list before using a factor. Keep tenant isolation in place. Any additional source address needs its own approval and an exclusive reservation. In this retained deployment L kept ordinal 12. A separately reserved /32 at ordinal 25 was the preferred source on the host route to X only. The usual holder of 25 stayed powered off for the full reservation. On a fresh deployment commission L’s own address and omit the additional route.

### 2. Establish D and prove reader recovery

Install the distribution PostgreSQL 17 server and client packages on Debian with their matching dependencies. The reference package is `17.12-0+deb13u1`. Confirm the server's actual version, durable settings, UTF-8, SCRAM, writer identity and `verify-full` TLS from each replica. Use separate Management and events databases and separate Redis ACLs for Management and Signal. Read back the authorized timeline and external checkpoint on a previously promoted database.

For a fresh database run the [offline commissioning procedure](COMMISSIONING.md) once on the reviewed target. Establish separate identity, network and custody signatures over the exact plan. Verify the operation using `status`. Bind the first account to one owner and one ordinary member. Give the owner an independently reviewed host-admin role. Assign the second account a different owner. Configure separate overlay pools and no cross-account policy. A restored D must already match its original receipts.

Install the verified `issuer-sync` executable on D. Follow [reader operation](ISSUER_STATE.md) for initial enrollment. Each runtime role owns its protected configuration, database reference, mTLS material, private signing key and trusted floor. Use a root-owned directory accessible only to the role and mode 0600 on private files. Separate offline initialization from runtime duty. For example, after provisioning the dedicated `nbs_cli` and `nbs_dashboard` units, use the following checks as root.

```sh
set -eu
for reader in nbs_cli nbs_dashboard
do
    profile="/etc/netbranch/$reader/config.json"
    runuser -u "$reader" -- /usr/local/bin/issuer-sync -config "$profile" -action probe
    systemctl start "$reader.service"
    systemctl is-active --quiet "$reader.service"
    runuser -u "$reader" -- /usr/local/bin/issuer-sync -config "$profile" -action ready
    systemctl show -p MainPID -p NRestarts -p ExecMainStatus "$reader.service"
done
```

Each unit runs `-action run` with its own profile, UID and database role. Use `Type=exec`, `UMask=0077`, `Restart=on-failure`, `RestartSec=2`, `RestartPreventExitStatus=2`, `TimeoutStopSec=30`, `NoNewPrivileges=true`, `PrivateTmp=true`, `ProtectHome=true` and `ProtectSystem=strict`. Validate the writer and consumer cursors, digests, acknowledged checkpoint, epoch, pending operation count and remaining authorization time together. A running PID alone cannot establish readiness.

Before enrolling clients, isolate only the CLI reader UID's PostgreSQL connection for at least 20 seconds on the disposable D guest. Install an independent timed cleanup before introducing the fault. Confirm the CLI stream loses readiness, the stale backend exits and Dashboard remains current. Remove the precise temporary rule. Require the CLI reader to recover through a fresh database connection with the same supervisor PID, no restart, intact configuration and trusted floor, and matching signed history. Never repair this test by changing a cursor, replaying an earlier disk or restarting the reader manually.

### 3. Activate clean replicas A and B

Use fresh overlays for both replicas. Disable any dependency image's unused local PostgreSQL cluster on these two guests. Verify that no local server can be selected. Prepare `/etc/netbranch/install.json`, `postgresql.json` and `runtime.json` following the [native installer](../infrastructure_files/native/INSTALLER.md). In the example the artifact directory is `/srv/netbranch-build` and the installation root is `/opt/netbranch-release`. Use release `4.2.0`. Include the required server payload and select the three standalone tools `netbranch-management`, `netbranch-signal` and `netbranch-relay`. Do not activate a second Combined listener.

Install separate reviewed systemd units and restricted service accounts. Set Management's approved store selector, event store, issuer, deployment profile, CA and peer-proof signer consistently on both replicas. Use distinct TLS leaves and Signal instance IDs. Signal needs the same protected envelope key on both replicas. Signal and Relay require peer proofs and only their verification key. Bind service listeners to the approved address on ports 18080, 18081 and 18082. Keep metrics private. Use the matching addresses in the runtime readiness profile.

Run from the copied native installer directory as root on each guest, serially.

```sh
set -eu
test "$(systemd-detect-virt --vm)" = qemu
config=/etc/netbranch/install.json
python3 -B install.py --config "$config" check
python3 -B install.py --config "$config" dry-run
python3 -B install.py --config "$config" prepare
python3 -B install.py --config "$config" activate
current=/opt/netbranch-release/current
test -L "$current"
readlink -f "$current"
for name in management signal relay
do
    systemctl is-active --quiet "netbranch-$name.service"
    cmp "/srv/netbranch-build/bin/netbranch-$name" "$current/bin/netbranch-$name"
done
cmp /srv/netbranch-build/bin/netbranch-server "$current/bin/netbranch-server"
```

Confirm the running executable behind each service PID, the TLS certificate fingerprint of each replica, Management health and Signal's Redis readiness. Verify an authenticated application call on each replica. An open TCP port cannot demonstrate application health. If activation is interrupted, reconcile the installer transaction before trying another generation.

### 4. Install the signed edge on H

Provision the [Dashboard settings and units](../infrastructure_files/native/dashboard/README.md#protected-settings-and-service-identities) and the [edge profile](../infrastructure_files/native/edge.example.json). Reserve distinct sockets for the external address, loopback proxy and static service. The static server binds `127.0.0.1:19647`. The verified internal HTTPS proxy uses `127.0.0.1:17443`, with readiness on `127.0.0.1:17081`. The isolated test gateway uses `0.0.0.0:18443` with readiness on `127.0.0.1:19445`. Restrict access to the intended test clients by firewall, including after the overlay comes up. Do not deploy that wildcard on a public interface. Bind the separate native TCP pass-through listeners to H's LAN address only.

For native TCP pass-through, select Management and Signal by exact SNI. Enable TLS passthrough to A and B, a 2-second dial timeout, 10-second keepalive and 100-millisecond termination delay. Probe each target at 1-second intervals in both healthy and unhealthy states with a 600-millisecond timeout. Keep the TLS and authenticated health probes independent of that connection check. The browser edge routes to both Management and Signal replicas and pins its single secure relay URL to B's relay instance. Verify backend SNI, trust chains and the relay readiness endpoint on TCP 19000. Both native relay URLs remain advertised.

The following commands assume a fresh site, approved configuration, independent release verification key at `/etc/netbranch/dashboard-release.pem`, prepared edge payloads and units. Run from the copied native installer directory on H as root.

```sh
set -eu
install -d -m 0755 /usr/libexec/netbranch
install -m 0755 dashboard/serve.py /usr/libexec/netbranch/dashboard-serve.py
install -m 0644 dashboard/netbranch-*.service /etc/systemd/system/
python3 -I dashboard/install_site.py /srv/netbranch-build/site.tar.gz /srv/netbranch-build/site.sig
sha256sum /srv/netbranch/site/netbranch.wasm
systemctl daemon-reload
systemctl start netbranch-dashboard
```

On the first start, check that the static unit uses `Type=notify` and `NotifyAccess=main`. Immediately after the job succeeds, issue a local GET to `http://127.0.0.1:19647/` without waiting or retrying. Require a 200 response and compare the decoded `/netbranch.wasm` response digest with the independent host build. Confirm that the same invocation remains active with zero automatic restarts. Activate the edge only when these checks pass.

```sh
set -eu
python3 -B install.py --config /etc/netbranch/install.json activate
systemctl start netbranch-portalguard
```

Verify the site and runtime configuration hashes separately. Test the protected origin with TLS 1.3, the enrolled CA, exact hostname and no redirects. Require HTTP 200 for `/`, `/peer/ssh`, `/peer/vnc` and `/.well-known/jwks.json`. Check the HTML contains the runtime configuration module. Require 204 from `/api/health/management` and 404 for `/peer/rdp`, `/oauth2`, `/nb-auth`, `/nb-silent-auth` and `/.well-known/openid-configuration`. Check each required publication header exactly once, correct issuer and purpose, positive epoch, matching SHA-256 and public ES256 P-256 signing keys. Refuse rollback or changed bytes at the same epoch.

### 5. Enroll H, E, F and L

Use [native enrollment](../client/PORTAL.md) and [host access](Host_Access.md). Install the kernel WireGuard and nftables prerequisites, iputils, a working time client, approved trust roots and a restricted local daemon owner. On E and F also provision the reviewed non-root OS user, Xvfb, Xauthority utilities and an X11 session. Keep host SSH off the overlay listener ports. The client needs a real Linux kernel interface and firewall. Never disable endpoint enforcement to get a browser peer online.

On a new client guest, provision the dedicated local owner and group. Follow the [Linux owner profile example](../client/PORTAL.md#linux) only through creation of the root-owned `/var/lib/netbranch/default.json` with mode `0600`. Set `ManagementURL.Host` to `management.example:18080`, matching the public profile's `managementOrigin` of `https://management.example:18080`. Set `DisableDNS` to `false` on H and `true` on L, E and F. Set both server flags to `true` only on E and F.

Use the commands below as root to install the executable, public profile and service once. Require distinct peer keys. Preserve existing profiles, trust floors and pending-operation journals on retained peers.

```sh
set -eu
install -m 0755 /srv/netbranch-build/bin/netbranch /usr/local/bin/netbranch
install -d -m 0755 /etc/netbranch-portal
install -m 0644 approved-ca.pem /etc/netbranch-portal/ca.pem
install -m 0644 approved-profile.json /etc/netbranch-portal/portal.json
netbranch service install --allow-group vpnuser
netbranch service start
systemctl is-active --quiet netbranch
```

The public JSON binds the exact Management origin, user UUID, issuer and CA, JWKS URL, audience-specific portal origins, tenant and timing limits. The private profile binds the owner UID. Verify the root-owned daemon socket allows only the approved group. Use the reviewed host-admin group as source for separate `netbranch-ssh` and `netbranch-vnc` policies to E and F. Set the exact local user list. Keep legacy SSH, root access, forwarding and approval bypasses disabled. Authorize the initial ICMP paths only within the first account.

Perform a separate interactive sign-in on each guest as its profile owner. Require a fresh factor for each submission. E and F share a user in this trial but have independent keys and operations. A consumed factor cannot be reused. Store no password or token in a command line.

| Guest | Identity | Interactive command |
| --- | --- | --- |
| L | Second account owner | `netbranch up --management-url https://management.example:18080 --disable-dns` |
| H | First account owner and approved host administrator | `netbranch up --management-url https://management.example:18080 --force-relay` |
| E and F | Ordinary member of the first account | `netbranch up --management-url https://management.example:18080 --allow-server-ssh --allow-server-vnc --disable-dns` |

Verify native CLI audience and per-peer commitments. Compare Management's peer ID, subject, account, generation, revision, deadline and advertised addresses with the local daemon, kernel route, interface and packet counters. Keep an independent record of the original daemon PIDs, peer keys and receipt counts. Resolve any pending operation before proceeding.

## Rehearse the two preflight checks

On a fresh Trixie guest, copy [dashboard_ready.py](../tests/integration/guest/dashboard_ready.py) to the private test directory. Run it as root after the signed install and daemon reload, before starting the static service. Supply the SHA-256 of the independently compiled uncompressed module. This performs the first start and immediate HTTP check described above. Verify the two pinned installed files against the reviewed source before commissioning a different revision. The static check does not exercise an interactive browser.

Run [test_cut_marker.py](../tests/integration/qemu/test_cut_marker.py) beside [cut_marker.py](../tests/integration/qemu/cut_marker.py) in a disposable guest with `python3 -IB test_cut_marker.py -v`. The controller owns the evidence directory exclusively. Save the previous boot marker once. Store its SHA-256 or explicit absence as `prior_marker` using `commitment(saved)` in the new preflight receipt. A legacy receipt without that field cannot authorize a retry. For a preflight interrupted before power loss, confirm absence of a cut or uncertain write, exact group cleanup, separate Dashboard logout and matching terminal publisher and consumer records. Pass the original preflight identity as `retired_attempt` only after all these checks. A retry requires the same boot, process, disk device, inode and current marker. If any changed, retain the old evidence and begin a distinct authorized trial. A marker alone cannot establish a power loss.

## Hard-cut trial

Reserve the lab exclusively for this sequence. Confirm D and X agree on both feed scopes. Check that A and B have distinct boot IDs, current TLS leaves, verified binaries and all three services ready. Verify no previous test process owns a readiness file or group. Set an acceptance window before collecting packets. Do not shorten the window to remove a disruption.

1. On each of H, E and F start four persistent probes. Send IPv4 and IPv6 ICMP to each of the other two peers through `wt0`. Use one `ping -4 -n -D -O -W 1 -i 0.6 -I wt0 ADDRESS` process per IPv4 destination and the equivalent `-6` command per IPv6 destination. Capture timestamps and sequence numbers against monotonic time. Monitor the interface index and process lifetime. Simultaneously sample D and X once per second for the feed cursor, acknowledgment, deadline margin, blocked state and CLI receipt count.
2. Require the ten most recent replies per direction, the newest less than three seconds old. H must use a commissioned relay to E and F. E and F must communicate directly. Verify positive packet counters in both directions. From L require no foreign kernel keys and no path to H, E or F. Check ICMP to all three and TCP 22 and 5900 to E and F in both address families. These are 14 independent negative tests. A reachable host refusing a connection still indicates a route.
3. From H obtain one fresh, independent Dashboard generation. Keep the bearer in memory. Require at least 360 seconds remaining. Record the pretest groups and policies. Use the reviewed Management hostname with A's transport address and certificate fingerprint. Create exactly one uniquely named group via `POST /api/groups` containing only H and no resources. Verify the assigned ID and membership by GET. Attach no policy. Recheck all 12 live directions and the independent tenant before cutting power.
4. Verify A's guest boot ID through the private console. Match its QEMU process, PID file, executable, per-role serial file and unique open overlay by device and inode. Pin that process with a Linux pidfd. After rechecking all identifiers, send SIGKILL through the pidfd to **A alone**. Confirm process exit and zero remaining holders of the same overlay. Preserve the disk. No graceful shutdown or service stop can substitute for this point.
5. Keep A absent. Use the same Dashboard generation on pinned B to rename that exact group with one `PUT /api/groups/{id}`. Verify the changed name, unchanged ID and membership by GET while A remains down. On an uncertain write use readback only. Check the independent [MCP observer](MCP.md), D and X checkpoints, all traffic and the 14 L negatives during the absence.
6. Boot A from its original disk with the same configuration, identity and MAC. Require a new guest boot ID, clock convergence, verified payload, ready services and the expected TLS leaf. Obtain the updated group from A. Remove only the exact temporary group and verify the original groups and policies. Close the separate Dashboard generation. Confirm terminal state from both sides. Repeat the independent observer and L controls.
7. Confirm the four original peers, CLI generations, revisions, lease deadlines, daemon PIDs and receipt counts remained unchanged. The second account's serial must remain unchanged. Verify E–F is still direct and H has valid relay paths. No manual reconnect, second CLI sign-in or altered lease can qualify.

For each direction report sent, timely replies, late replies, losses, errors, process exits and interface changes. Use a measured clock-error margin around the cut and reboot. Retain the last valid reply before the cut, first reply after it, largest inter-reply gap, replies strictly inside the absence and at least ten recovered replies. Report the worst direction and any reader or service gaps. Missing observations, a changed grant or a successful post-reboot request alone cannot prove continuity.

## Host access and directory qualification

The enrolled CLI lifetime is at most 1,200 seconds. Treat continuity, host access and directory service as separate exercises. Reserve a distinct approval window for each. Check the earliest remaining CLI lease across L, H, E and F against setup, measurement, cleanup and independent readback time. Verify the remaining issuer, placement and reader approvals separately. Stop if there is insufficient time. Reconcile uncertain operations and prove that previous grants are terminal before admitting a new cohort. A new grant cannot complete the earlier continuity exercise.

1. From H use the [native OpenSSH configuration](Host_Access.md#connecting) against E, then F. The diagnostic ProxyCommand is `netbranch ssh proxy --session-receipt %h %p`. Verify the mapped SSH host key before presenting the attended Dashboard generation. Confirm the non-root username and actual hostname at each destination. Verify logout of each separate generation. Repeat with an active shell and independently withdraw that specific generation. Require the live shell to close on the corresponding map change and the native lease to survive.
2. Run Chromium and Firefox ESR sequentially on H with fresh unprivileged profiles, the enrolled CA and the actual signed export. Follow [real browser qualification](../infrastructure_files/native/dashboard/README.md#real-browser-qualification). The linked driver covers Chromium. Repeat the same checks in Firefox ESR. Verify each browser's binary and use a fresh interactive approval per scenario. A second tab must require its own sign-in. Check that no bearer persists in browser storage and no service worker controls the page.
   - On `/peer/ssh` select E and the approved non-root account. Require actual `id -un` output in the xterm terminal.
   - On `/peer/vnc` select F and the approved virtual desktop account. Require a fresh in-page X25519 key, authenticated Noise IK and a live Xvfb session. A separate reviewer runs `netbranch vnc-approval` on F's local console before the request. Check the inviter UUID, tenant, source, destination, session key digest, account and mode against authorized state, then explicitly choose view-only access. Verify the accepted level, connected controls and a rendered desktop with visible content. Exercise denial separately. Never automate approval.
3. For each connection independently verify the active temporary peer, subject, target, single rule, map generation and destination socket. Sign out each tab and check that the peer, generated policy, VNC key and sessions disappear while unrelated CLI traffic continues. Test nonmember and other-tenant refusal before any allocation. Confirm missing or invalid issuer publication prevents an SSH bind. A Dashboard session cannot enroll a normal CLI peer. Browser access cannot open RDP or an identity callback.
4. After all host sessions are terminal, confirm the dedicated directory cohort is current and has sufficient time for the complete exercise, including restoration. Review a fresh signed inventory of both overlay pools. For this test its lifetime is 1,800 seconds. Provision the external directory publisher under an independent database role, with separate local stores on E and F. Only those replicas may reach the isolated publisher on TCP 18459. The source database stays on a local socket. The issuer database, feed listeners and original trust floors must remain unchanged.
5. Establish a denied baseline for the intended overlay service endpoints. Preserve exact groups, policies, nameservers and the ordinary resolver. Any change to a pre-existing broad policy needs independent review of the original record and a verified restoration plan. Authorize one H-only source group and six one-way rules. Permit UDP and TCP 15477 for DNS and TCP 18443 for the authenticated service front to each E and F overlay address. Restrict split DNS to the approved private suffix with both resolvers, no search-domain expansion and no static host overrides.
6. On H verify explicit UDP and TCP DNS, system resolver selection, A and CNAME results, SRV priority, peer-bound TLS 1.3, the pinned gateway leaf and exact key publication digest. Require NXDOMAIN for an unknown private name, REFUSED for out-of-zone queries sent directly to either private resolver, and a valid unrelated lookup through the ordinary resolver. Check L and unapproved sibling access remain denied. Stop one arm at a time, restore it and check the other. Stop both and confirm that private names never leak to the ordinary resolver. Restore both. Interrupt the independent publisher database. Measure local SQL state and served DNS answers separately through their freshness deadlines, then verify recovery. This resolver exercise covers IPv4 service addresses. The dual-stack ICMP exercise does not establish IPv6 service discovery.
7. Remove only the verified temporary resources. Compare original authorization, resolver and firewall state. Check all four CLI grants, both service replicas and signed reader floors. Stop test duties before releasing the lab. Preserve uncertain operation records for reconciliation. Restrict retained diagnostic data to sanitized timestamps, counts, digests and private correlation references. Never retain credentials, browser profiles, terminal contents or framebuffer data in a release.

### Earlier 38-test installed regression

Run the [clock and isolated switch](qemu-lab.md), then G with the PostgreSQL 17.12 package installed on Trixie. On the host, use the module's pinned toolchain. Keep all generated files in a private, empty transfer directory outside the checkout. Host compilation only produces the executable checks.

```bash
set -euo pipefail
out=$(mktemp -d)
for pair in account:management/server stream:shared/management/client proof:client/internal \
    authority:management/server/authority controller:management/internals/controllers/network_map/controller \
    map:management/internals/network_map_db management:management/internals/server
do
    go test -c -p 7 -mod=readonly -trimpath -buildvcs=false -ldflags='-s -w' -o "$out/${pair%%:*}.test" "./${pair#*:}"
done
go test -c -p 7 -mod=readonly -tags=integration -trimpath -buildvcs=false -ldflags='-s -w' \
    -o "$out/packets.test" ./client/internal/leaseguard
(cd "$out" && sha256sum ./*.test >SHA256SUMS)
```

Transfer these files with the protected controller and verify the checksums again inside the guest. The authority regression needs an exclusive disposable fixture. Keep the PostgreSQL connection file in a private directory owned by the fixture user, regular file mode 0600. Use that guest identity to run the authority binary. The separate Management case needs its own commissioned test input with a disposable PostgreSQL and Redis pair. Keep it isolated from every retained site.

| Executable | Anchored selection for the guest | Additional requirements |
| --- | --- | --- |
| account | `^TestReconnectAccountRead$` | No site enrollment |
| stream | `^Test(LateEndpointFrameNeverApplied\|InstallationReceiptClassifiedAndInterrupted\|EncryptedInstallationReceipts\|ManagedSyncExplicitTerminalStopsRetry)$` | No external endpoint |
| proof | `^Test(NativeProofInstallationWindow\|NativeProofReconnectOutageBudget\|ProofReconnectClockAndCancellation\|PeerLease.*)$` | Check 18 top-level results |
| controller | `^TestFetchNetworkMapData_ExistingMapBudget$` | Keep the production budget |
| map | `^TestReadNetworkMapData_.*$` | Check nine top-level results |
| authority | `^Test(AuthorityLiveGeneration\|AuthoritySweepAndExtension\|HostChangesConcurrentIssuance)$` | Pass `-authority-test-dsn-file` with the protected fixture path |
| packets | `^TestIndependentPeerPackets$` | Root in a fresh network namespace inside G only. Create the regular marker `/run/netbranch-qemu-stage01` exclusively with mode 0600 and remove it on exit. |
| management | `^TestMCPManagement$` | Run as root in private network and mount namespaces. Pass `-mcp-qualification` with the protected JSON file containing `dsn` and the absolute `redisSocket` path. Use an empty database and a non-superuser login both named `mcp_probe` |

Use `-test.v -test.timeout 260s -test.run 'EXPRESSION'` with each executable in G. Set the timeout to `4m` for authority and Management. These historical 38 selections overlap the newer 46 by 22 top-level test names. Report the two observations separately. Require all 38 named results and no skips. A clean process exit with zero tests does not count. Stop and remove only the disposable services and transferred binaries. Sync, trim and power off G before the multi-guest trial. A 20-minute human session is separate from a publisher or reader service approval. Never replace a generation to claim continuity during an ongoing cut.

## Repeat the focused client regression

Use the [host helper](qemu/go-tests.sh) to build four regression executables plus the separately supervised workload caller. Run from the project root with the approved Linux amd64 Go 1.26.10 binary, CGO enabled, production native compiler settings, and the verified module cache. Keep the build host offline. This helper only builds and inspects Go test executables. Its `verify` command reads all five package paths, compiler metadata, platform flags and hashes without executing the binaries.

```bash
set -euo pipefail
umask 077
out=$(mktemp -d)
compiler=$(realpath "$(command -v go)")
bash docs/qemu/go-tests.sh build "$compiler" "$out"
bash docs/qemu/go-tests.sh verify "$compiler" "$out"
cp tests/integration/guest/recovery.sh "$out/"
for suite in stream-recovery proof roundtrip sshserver; do
    gzip -n -1 -k "$out/$suite.test"
done
(cd "$out" && sha256sum recovery.sh SHA256SUMS *.test.gz >transfer.sha256 && sha256sum transfer.sha256)
```

Record the manifest digests outside the transfer path. The initial five-executable inventory before the SSH dependency correction had SHA-256 `d64c9b5560b0c717217336483b73b1193fd679b4fc450f9e4442e23178c3dc9d`. Use the new independently approved digest after any relink. The four-suite runner reads the corresponding four entries. Keep the fifth executable, `workload.test`, separate for the [paired client procedure](../management/server/workload/README.md#measuring-the-complete-private-client). The Debian image mounts `/run` with `noexec`. Only compressed inputs and data go directly there. The runner creates its own executable tmpfs inside a private mount namespace. Never remount the guest's shared `/run`.

Boot the isolated Trixie regression guest G and clock Z. Require a synchronized clock, the documented PostgreSQL package and a nonroot test user named `operator`. As root inside G create the test directory with `workdir=$(mktemp -d /run/nb-recovery.XXXXXXXX)`. Transfer only the four compressed files, the two manifests and [recovery.sh](../tests/integration/guest/recovery.sh) to that directory. Confirm the SHA-256 of the transfer manifest through an independent channel before executing it. The guest must reserve at least 112 MiB of additional RAM for the private executable mount. The commands below assume all four compressed files fit. For smaller guests, verify each transferred file against its own entry in the authenticated list, run one suite and remove its compressed copy before the next transfer.

```bash
set -euo pipefail
cd "$workdir"
sha256sum --strict -c transfer.sha256
mkdir -m 0700 work
for suite in stream-recovery proof roundtrip sshserver; do
    unshare --mount --net --propagation private /bin/bash ./recovery.sh "$suite"
done
```

The runner requires fresh namespaces and a loopback-only network. Count 5 stream tests, 19 proof and lease tests, one kernel test, 5 proxy tests and 16 SSH tests. It checks the four queued-frame and three kernel subcases individually and rejects missing names, skips and failures. Retain test identities and sanitized results. Remove only this run's staging files after all processes and mounts are gone.
