<!-- qemu-lab.md|docs/qemu-lab.md|rev 4.2.0 -->
# NetBranch QEMU installation and timing lab

Use Debian 13 Trixie amd64 for this release. The [native trial](qemu-native.md) specifies the topology, roles, timeouts, installer checks, host access and same-disk recovery. The [private client test](../management/server/workload/README.md) describes the measured intervals. Ubuntu below is an additional reproduction path with separate evidence.

## Choose the harness

| Purpose | Launcher and control | Disk and network |
| --- | --- | --- |
| Single-guest and mixed-image smoke checks | [run.py](../tests/integration/qemu/run.py), Python 3.11+, QEMU, qemu-img, genisoimage and OpenSSH. Explicitly select TCG to compare against software emulation. | Standalone pinned image, overlay of at least 12 GiB, read-only NoCloud CD, restricted loopback SSH with pinned host key. Two nodes add a separate loopback socket link. |
| Installed multi-role, fault and timing trials | [prepare.sh](qemu/prepare.sh) uses the [normal profiles](qemu/profiles.tsv) or the [recovery profiles](qemu/recovery-profiles.tsv) to prepare a fresh disk and seed for the isolated switch and the operator's controller. | Verified Debian base, optional stopped dependency template, one private overlay per role. The measured disk size was 9 GiB virtual. The helper never shrinks a larger image. No route to a real LAN. |

Run the two harnesses independently. The old single-node examples describe their own actions. For current Management activation use [the native installer](../infrastructure_files/native/INSTALLER.md) with a separately approved file. Keep host builds, signed artifacts, boot images, guest credentials and raw journals outside the checkout.

## Establish provenance

Verify the publisher's signed image checksums and the distribution package index separately. Compare the following exact SHA-256 pins before staging. If a historical mirror retires an object, obtain the same verified bytes from the archive or approve a new lock and record a separate run.

| Input | Public location | SHA-256 |
| --- | --- | --- |
| Debian 13 genericcloud, build 20261209-2687 | https://cloud.debian.org/images/cloud/trixie/20261209-2687/debian-13-genericcloud-amd64-20261209-2687.qcow2 | `003af4aaabaa9d85652a235b56ee2a15c8cfc2eb8f2c933d4d4223358e7e0bf0` |
| Ubuntu 26.04 Resolute, release 20261129 | https://cloud-images.ubuntu.com/releases/resolute/release-20261129/ubuntu-26.04-server-cloudimg-amd64.img | `28e6cfe70a195c262710462f8047639f7948b48adcb4a3f1417fe1a53850ab6d` |

| Distribution | Public URL from package root and Filename | SHA-256 |
| --- | --- | --- |
| Debian Trixie | https://deb.debian.org/debian/pool/main/p/postgresql-17/postgresql-17_17.12-0+deb13u1_amd64.deb | `72443dcedfa0bdfa79dafdf414c18498b89929eeee1555e987c87154f3082fea` |
| Debian Trixie | https://deb.debian.org/debian/pool/main/p/postgresql-17/postgresql-client-17_17.12-0+deb13u1_amd64.deb | `53466b127f3f6e95c7a30352db7fcdd7b83d2143a03efbdcd005032b5047aa83` |
| Ubuntu 26.04 PGDG | https://apt.postgresql.org/pub/repos/apt/pool/main/p/postgresql-17/postgresql-17_17.12-1.pgdg26.04+1_amd64.deb | `f1011884f39c561cceaf2aca5a3677295e5a55ef073dadf6d0ac7e6c98ba64a5` |
| Ubuntu 26.04 PGDG | https://apt.postgresql.org/pub/repos/apt/pool/main/p/postgresql-17/postgresql-client-17_17.12-1.pgdg26.04+1_amd64.deb | `e43f02d5ed8d1b7c717ae59e35ecc9350795ec3c000d0ef39f93cc5da6f6dc4c` |

The Trixie direct boot pair used kernel `6.12.121+deb13-cloud-amd64`. Its kernel SHA-256 is `0cba9633bf35e7cd1fa5a779be2187856d597ff7f29a32e1cdb0e22a9b93dc6c` and its initrd SHA-256 is `e84f0a1a317eeafe246374d21d1c5e73717f5d81867a8dc033b5881c1f03cc1a`. Use the matching root partition, modules, firmware and initrd. Inspect the image offline before assuming partition one. Never mount an untrusted guest filesystem into the build host.

## Create a new overlay

Run from the checkout as an unprivileged lab owner with private, non-writable-by-others parent directories. Install Bash, GNU coreutils, awk, Python 3.11+, QEMU x86, qemu-utils, SeaBIOS and genisoimage on the host. The digest variables in the command block are shell locals read from approved files. Prepare the dependency template once, shut it down and sign its digest before deriving role disks. Never derive one role from an enrolled peer, either writer or an issuer containing keys.

For paired testing, approve one nonoverlapping RFC1918 IPv4 `/24` for the isolated switch. Store its canonical network address and prefix in a small regular file such as `/srv/qa/lab.cidr`. An example line is `10.77.83.0/24`. Use ASCII with at most one final LF. Supply no spaces, comments, host bits, symlinks or extra lines. Record the reviewed file digest independently. Use `--network-file PATH` before every role with that same file. Omitting the option selects `192.0.2.0/24` for documentation and offline image checks only. The private credential services reject that range.

```bash
set -euo pipefail
umask 077
base=/srv/qa/trixie.qcow2
network=/srv/qa/lab.cidr
lock=003af4aaabaa9d85652a235b56ee2a15c8cfc2eb8f2c933d4d4223358e7e0bf0
bash docs/qemu/prepare.sh --profiles
bash docs/qemu/prepare.sh --network-file "$network" T "$base" "$lock" /srv/qa/T
# After dependency installation, clean shutdown and independent approval
read -r template < /srv/qa/approved-template.sha256
bash docs/qemu/prepare.sh --network-file "$network" G /srv/qa/T/disk "$template" /srv/qa/G "$lock"
```

The helper stops at offline preparation. It creates a new directory, unique instance, fixed role MAC, `lab0` on the selected network, cloud-init files, seed, role specification, chain inventory and checksums. The `profile` file records `normal` or `recovery`. The tab-separated `role.tsv` records role, vCPUs, RAM MiB, TCG translation cache MiB, host CPU mask, address ordinal and purpose. The input manifest covers both files. Compare `network.cidr` and `network-config` to the approved network and role ordinal before boot. The last digest argument is required only when the template has a local standalone qcow2 parent. Verify both `inputs.sha256` and `backing.sha256` while all layers are offline. The helper supplies no remote command service, administrator login or preauthorized credential. Before starting a guest, arrange an independently trusted console or provision the reviewed controller in the template. For an initial interactive SSH environment use the included smoke launcher. Never connect the isolated switch to another lab using the same addresses.

Both listing and preparation validate the entire selected layout and check the SHA-256 of its non-comment rows. The role, network ordinal, guest dimensions and CPU masks must match the reviewed release. A repeated role, reused ordinal, duplicate CPU within a mask or unexpected resource change stops preparation. Historical profiles remain available for inspection only. An intentional remapping needs its own reviewed table, matching row digest in the helper and a separate qualification record.

Populate T from the matching signed distribution packages and their native dependencies. Prestage the appropriate PostgreSQL server and client .debs, Redis and test tools. Keep product services uninstalled and local databases uninitialized or empty and stopped. Remove build-time machine identity, cloud-init instance state and host keys on the disposable template only. Confirm unique machine IDs, boot IDs and keys on the child guests. Verify `dpkg --audit`, `dpkg-query -W postgresql-17 postgresql-client-17` and `pg_lsclusters`. A and B use the approved remote TLS databases. Keep local postmasters off those arms. Use the native installer to validate its effective endpoint before activation.

## Verify the offline setup in G

Copy the authenticated `docs/qemu/` directory into G, including both TSV files, and verify all three inputs independently. Use the same image utilities as on the host. Run the following from the transferred `docs/qemu/` directory in private guest scratch space. It creates tiny, unbootable backing images to exercise overlay and seed generation. Keep them separate from all enrolled disks. The host runs no application tests during this check.

```bash
set -euo pipefail
umask 077
test "$(systemd-detect-virt --vm)" = qemu
helper="$PWD/prepare.sh"
sandbox=$(mktemp -d)
cd "$sandbox"
printf '%s\n' '10.77.83.0/24' > network
qemu-img create -q -f qcow2 base 1M
qemu-img create -q -f qcow2 -F qcow2 -b "$PWD/base" template 10G
sha256sum base template > original.sha256
read -r parent _ < original.sha256
read -r approved _ < <(tail -1 original.sha256)
for profile in normal recovery; do
    options=()
    if [[ $profile == recovery ]]; then options=(--recovery); fi
    "$helper" "${options[@]}" --profiles > "$profile.tsv"
    count=0
    while IFS=$'\t' read -r role cpus ram cache mask ordinal purpose; do
        [[ $purpose != *historical* ]] || continue
        out="$profile-$role"
        "$helper" "${options[@]}" --network-file network "$role" template "$approved" "$out" "$parent"
        test "$(cat "$out/profile")" = "$profile"
        awk -v key="$role" '$1 == key' "$profile.tsv" | cmp - "$out/role.tsv"
        (cd "$out" && sha256sum --strict --quiet -c inputs.sha256 backing.sha256)
        qemu-img check -q "$out/disk"
        for part in meta-data user-data network-config; do
            isoinfo -R -i "$out/seed" -x "/$part" | cmp - "$out/$part"
        done
        count=$((count+1))
    done < "$profile.tsv"
    case "$profile:$count" in normal:16|recovery:11) ;; *) exit 1 ;; esac
done
sha256sum --strict -c original.sha256
printf 'Review the offline fixtures in %s\n' "$sandbox"
```

Require a different instance UUID for each new disk, a single MAC per ordinal, the expected address and no password or key in any seed. In a disposable copy repeat the preparation with a duplicate role, duplicate address, valid but changed CPU mask, undersized L and a changed Z reservation. Require refusal both when listing the altered table and when preparing a role from it. Also reject a reused destination, an unapproved parent, a third backing layer, a historical role and repeating or misordering `--recovery`. Confirm that existing files and approved inputs retain their hashes. Retire only the disposable fixtures after inspection. This checks offline preparation. Installed program tests and live networking require separate runs.

## Exact multi-role command contract

The lab used QEMU 10.0.13 from Debian package `1:10.0.13+ds-0+deb13u1`, nine logical host CPUs and a 20 GiB workspace. The command below uses G as an example. Run in Bash through a private launcher that passes a connected switch socket as descriptor 3, using an independently verified local checkout and a dedicated role directory. Set `role` and `profile` to the intended deployment. The command rejects a different recorded selection. It reads the launch settings from the validated row, including the MAC from the same seed inventory. A dash preserves the host CPU mask. Verify the actual vCPU thread masks after boot. Do not substitute a listening socket on a public address.

```bash
set -euo pipefail
umask 077
helper="$PWD/docs/qemu/prepare.sh"
role=G
profile=normal
case "$profile" in
    normal) options=() ;;
    recovery) options=(--recovery) ;;
    *) exit 2 ;;
esac
cd "/srv/qa/$role"
sha256sum --strict -c inputs.sha256 backing.sha256
test "$(cat profile)" = "$profile"
"$helper" "${options[@]}" --profiles |
    awk -F '\t' -v role="$role" '$1 == role && $7 !~ /historical/ {print}' |
    cmp - role.tsv
IFS=$'\t' read -r name vcpus ram cache mask ordinal purpose < role.tsv
test "$name" = "$role"
printf -v mac '52:54:01:06:00:%02x' "$ordinal"
test "$(cat mac)" = "$mac"
placement=()
if [[ $mask != - ]]; then placement=(taskset -c "$mask"); fi
mkfifo -m 600 ctrl.in ctrl.out
"${placement[@]}" qemu-system-x86_64 -nodefaults -no-user-config \
  -L /usr/share/qemu -bios /usr/share/seabios/bios-256k.bin \
  -kernel /srv/qa/deb.vmlinuz -initrd /srv/qa/deb.initrd.img \
  -append 'root=/dev/vda1 console=ttyS0,115200n8 rw net.ifnames=0 systemd.mask=systemd-networkd-wait-online.service systemd.mask=apt-daily.timer systemd.mask=apt-daily-upgrade.timer' \
  -machine q35 -accel "tcg,tb-size=$cache" -cpu max -smp "$vcpus" -m "$ram" \
  -display none -no-reboot -parallel none -serial file:serial -rtc base=utc,clock=host \
  -drive file=disk,format=qcow2,if=virtio,cache=writeback,discard=unmap \
  -drive file=seed,format=raw,if=virtio,readonly=on -device virtio-rng-pci \
  -device virtio-serial-pci -chardev pipe,id=ctrl,path=ctrl \
  -device virtserialport,chardev=ctrl,name=org.lab.control \
  -netdev socket,id=lan,fd=3 -device "virtio-net-pci,netdev=lan,mac=$mac,romfile=" \
  -daemonize -pidfile pid
```

This is a first launch. For a restart, retain the original disk, seed, instance and reviewed address. Verify absence of a running process and open disk holders, archive prior logs and remove only stale control FIFOs and the verified inactive PID file. Record a fresh boot ID, recheck the clock and confirm the kernel command line and launch arguments. Reject a changed backing chain or an uncertain PID. Never run overlay preparation against an enrolled role to change its CPU or memory allocation.

The switch used socket pairs with length-prefixed Ethernet frames. Each port forwarded to every other active port, with bounded output queues of approximately 4 MB. Record congestion, dropped frames and process loss. The host's management channel is separate from this network. The FIFO pair, serial log, controller and PID directory are privileged control surfaces. Keep directory permissions at 0700. The launcher must inspect the actual PID, open disk and current boot ID before any destructive trial.

## Select a workload and time it

Before boot, compile the Go tests on the Linux amd64 build host with `go test -c`. Use the pinned Go toolchain, record the package paths, flags and binary SHA-256 values, and verify the executables independently inside each guest. Start the test binary in the guest with the exact selector for that fixture. Treat a missing name, skip or unexpected count as incomplete. The [focused client regression](qemu-native.md#repeat-the-focused-client-regression) specifies the test binaries and required kernel subcases in G. The [native timing procedure](../management/server/workload/README.md#measuring-the-complete-private-client) specifies the separately supervised `workload.test` and `TestLiveCredential` in M. The supervisor provisions fixtures, records observations and controls fault timing. The measured caller is the Go test binary.

- G runs the compiled PostgreSQL, reader, installer, resource, private client and management regressions. Use isolated network and mount namespaces for each fault suite. Root performs file-custody checks. PostgreSQL work uses its dedicated owner.
- M runs the installed private client and issuer in a single guest with two PostgreSQL instances. Use 6 vCPUs, 2250 MiB RAM, 1024 MiB TCG translation cache, host CPUs 0,1,3–5,7,8. Only Z runs alongside it during timing. The earlier 4-vCPU, 1290 MiB, 64 MiB cache profile is diagnostic. CPU placement, memory and cache changed together. Results cannot isolate the cost of any one setting.
- O, P and V represent two external writers and a separate witness. Only the independent writer operator may commission or rejoin those roles. W is a fenced historical role. C, I, J, K and Y are reference profiles. A dash means inherited host affinity.
- Start Z on logical CPUs 2 and 6. The lab used a local stratum-10 chrony source on the isolated network. It provides a common clock and cannot attest external UTC. Install the [time client](../infrastructure_files/native/time-sync/install.py) using the protected configuration before starting services. Verify NTP synchronization, offset, root distance and a new packet after boot. A missing or stepped clock invalidates the timing sample.
- Keep all builds and disk compression outside timed intervals. Capture full action, write-to-header, body, signature verification, two freshness checks and readback separately. Preserve failures, never retry an uncertain operation to improve statistics. The native client uses ten independent complete starts. Earlier scripting diagnostics are separate.

## Ubuntu 26.04 reproduction

The historical [remote SQL exercise](ha-parity/ubuntu-remote-postgresql-tls.md) used the locked Ubuntu image with kernel 7.0.0-44-generic, 2 vCPUs per node, 2048 MiB on Ubuntu and 1280 MiB on Debian. Ubuntu psql 18.7 connected to Debian PostgreSQL 17.12. Recheck verified TLS, wrong host, wrong CA, plaintext refusal and audit. Its old identity assumptions do not apply to current enrollment. Use the current installer and a new approved topology file.

The separate 4.1.0 paired run used Ubuntu 26.04.1 with kernel `7.0.0-48-generic`, 4 vCPUs, 1700 MiB, 512 MiB cache, CPUs 5–8 and the native PGDG 17.12 packages above. Its retained kernel and initrd SHA-256 are `f913bd9c704ac8a5fc7f06603d8edc5f93714e9ebadade2a846c4cb0beb410a3` and `c8fb2cb54fcf0de1ab0e7551b3ffec21c48f61515681e396ea8ab9170f7d2997`. Its base-image digest is unconfirmed. Never assign the earlier lock to that run. The U restart command used the same q35 hardware with this guest-specific kernel line.

```text
root=/dev/vda1 console=ttyS0,115200n8 rw cloud-init=disabled systemd.wants=lab-control.service systemd.mask=ssh.service systemd.mask=ssh.socket systemd.mask=systemd-networkd-wait-online.service systemd.mask=apt-daily.timer systemd.mask=apt-daily-upgrade.timer systemd.mask=snapd.service
```

That restart requires an already provisioned serial controller. For a clean Ubuntu boot, keep cloud-init enabled and use the stock launcher with the locked image, pinned host keys and matching PGDG dependencies. Confirm clean package audit, guest time, startup, TLS, signed Dashboard, duplicate installation refusal and cross-guest Signal. No current Ubuntu qualification is implied.

## Retention

Drain and stop each role normally except during the approved cut. Trim a disposable running guest before shutdown when its filesystem supports discard. Check process exit, all open disk handles, immutable parent hashes and dependent overlays. Preserve the journal and signed floors. Compress only superseded stopped disks, then compare the SHA-256 of a full decompression with the original before reclaiming the large copy. Never change a backing path or compress a parent under a running guest.

## Fresh directory replay

Use the independent N profile for a new directory and DHCP run. Allocate four vCPUs, 1450 MiB guest RAM and a 512 MiB translation buffer on host CPUs 0,1,3,4 with Z as the clock. Start on a fresh overlay of the dependency image. Keep the prior M database and retained directory floor offline. Use the same verified Debian PostgreSQL package, the native database client from its major-version directory and the reviewed native installer. Check that no production or retained namespace is attached. Test DHCP grant and release, two private DNS transports, scoped SQL visibility, withdrawal and signed recovery. Retain the same enrollment and floors across recovery. Shut down N cleanly after the trial. A separate test with enrolled overlay clients is required to establish real routing.

## Reproduce the observer scheduling comparison

The nine host CPU indices were 0–8. The test used two independent Management and Signal guests A and B, one observer and database guest D, the retained identity writer X and time source Z. Stop all other guests during this comparison. Keep the same guest disks, vCPU counts, translation cache sizes, software, certificates, clocks and network. Apply affinity to every thread of the selected QEMU process, including its vCPUs. Verify the process executable, guest serial destination and disk identity before changing any mask.

| Guest | Normal host CPU indices | Dedicated observation window |
| --- | --- | --- |
| A | 0–8 | 0,1 |
| B | 0–8 | 2,3 |
| D | 0–8 | 4–6 |
| X | 5–8 | 7,8 |
| Z | 2,6 | 7,8 |

1. Record the initial affinity of every QEMU thread. On Linux, use `taskset -apc PID` for readback. For the dedicated window use `taskset -apc LIST PID` with the reviewed indices in the last column, then verify every thread again. An inherited cpuset can restrict the chosen indices. Stop if the requested and effective masks disagree.
2. Confirm the installed executable and enrolled service identities. Check the synchronized clock before starting a fresh observer process. Start its socket and service. Record systemd activation separately. An active service of type simple can still be initializing. Verify the service UID and executable before attributing a result to that process.
3. Issue one genuine signed challenge as the first application probe. No preliminary health fetch is part of this startup. Preserve cold, warm and overlapping calls as separate samples. Test an incorrect pin, the exact restored pin, one authenticated non-ready replica, return to both ready and the stopped publisher. Verify denial of the unrelated account. Keep independent raw HTTPS observations separate from the signed results.
4. Run the diagnostic and production executables in separate starts. Measure each request from the original acceptance point. The two-arm probe has a shared 400 ms window, the accepted publisher socket has 500 ms, and the requesting reader has 750 ms. Use the earliest applicable expiration at every step. Never release a late result. Record a missed current response as unqualified even if the observer safely withholds its value.
5. Remove the isolated fault and its independent cleanup timer, temporary sockets, test-only publisher identities and other private inputs. Restore all saved CPU masks before starting the full peer cohort. Verify actual service and reader continuity.

On this host, the revised binaries returned 23 of 24 expected results with the normal masks. A cold production query was unavailable. With dedicated masks, both independent starts met all 12 expectations each. Cold diagnostic probe, publisher and reader spans were 245.263, 301.757 and 395.060 ms. The independent production reader measured 394.924 ms. These observations demonstrate the tested schedule. They do not establish a general CPU reservation requirement or guarantee timings under combined load.

## Reduced memory profile for the recovery trial

The first nine-guest network exercise used the original profiles. H exited before the planned outage. The switch recorded a disconnected socket. The launcher found no remaining disk holder and the read-only QCOW2 check found no errors. These facts do not establish the cause of exit. Preserve the seed, original writable media and authorization history. Set aside the old replica overlays before installing the revised pair. Verify each inactive backing chain before creating a new overlay.

Use the [recovery layout](qemu/recovery-profiles.tsv) for the Trixie recovery exercise. Specify `--recovery` once, before the network option. Omitting it uses the normal layout. Only the exact Z row may use less than 512 MiB RAM or 64 MiB TCG cache. Keep the q35 machine, `max` CPU model, boot arguments, role addresses, NIC type, clock source, cache mode and controller unchanged. Use two vCPUs per guest in the table. G and N retain their four-vCPU settings for separate regression and directory runs. Earlier lifecycle and database-promotion measurements used independent profiles.

For a new isolated recovery lab with the approved T template, use the following commands from the checkout. Start each role from the matching directory with `profile=recovery` in the launch procedure. Bring up Z and verify the reference clock before its clients. For the separate client regression, prepare G with the same command as Z, replacing both occurrences of Z with G. Keep the remaining roles powered off for that run.

```bash
set -euo pipefail
umask 077
network=/srv/qa/lab.cidr
lock=003af4aaabaa9d85652a235b56ee2a15c8cfc2eb8f2c933d4d4223358e7e0bf0
read -r template < /srv/qa/approved-template.sha256
bash docs/qemu/prepare.sh --recovery --profiles
bash docs/qemu/prepare.sh --recovery --network-file "$network" Z /srv/qa/T/disk "$template" /srv/qa/Z "$lock"
```

To use an existing enrolled role with the reduced settings, compare its authenticated normal row with the reviewed recovery row for that same role. Require the same network, ordinal, MAC, purpose, vCPUs and effective CPU mask. The earlier inherited mask for A, B, D and L covered CPUs 0–8. The recovery rows make this explicit. Leave the original seed inventory and checksums intact. Supply the new RAM, cache and mask to the separate launcher after shutdown, record the selected row with the new boot and compare it to every running argument. A mixed set of old and new CPU reservations needs a separate measurement.

| Guest | Role | RAM MiB | TCG translation cache MiB | CPU indices at launch |
| --- | --- | ---: | ---: | --- |
| Z | Clock | 400 | 48 | 2,6 |
| X | Issuer | 1000 | 256 | 5–8 |
| D | Management stores and readers | 768 | 192 | 0–8 |
| A and B, each | Service replica | 640 | 192 | 0–8 |
| E | First Linux target | 680 | 128 | 5,7 |
| F | Second Linux target | 680 | 128 | 6,8 |
| H | Operator and browser | 1024 | 192 | 1,4 |
| L | Isolated tenant | 512 | 64 | 0–8 |

The eight guests Z, X, D, A, B, E, F and H allocate 5,832 MiB RAM and 1,328 MiB translation buffers. The optional reduced L configuration adds 576 MiB. The earlier nine-guest trial used the normal L configuration. Its seed assigned ordinal 12. An independently reserved secondary source address at ordinal 25 was used only for the route to X, with Y offline. Before reproducing that arrangement verify the address reservation, absence of Y and the guest route selection. Keep the seed ordinal at 12. Fresh sites can commission L directly at its unique address under the reviewed network plan.

Leave headroom for firmware, devices, socket buffers, the private switch and host processes. Keep L parked for the reduced recovery exercise. Freeze unrelated builds, verify time synchronization and inspect each live vCPU mask before sampling. Record every affinity change. Never combine earlier negative controls with a later outage as evidence of simultaneous isolation.

A guest loss before the intended fault invalidates the trial. Hold the cut, reconcile all provisional operations, preserve original deadlines and check that any prior grants have retired before starting a separate trial. Close one browser entirely before loading the other. The guest controller, private seeds, signing keys, site approvals and connection material stay outside both archives.
