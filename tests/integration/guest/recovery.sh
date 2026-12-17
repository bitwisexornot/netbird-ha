#!/bin/bash
# recovery.sh|tests/integration/guest/recovery.sh|rev 4.2.0
# Called once per binary inside private network and mount namespaces in disposable G.
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
test "$EUID" = 0
test "$(systemd-detect-virt --vm)" = qemu
. /etc/os-release
test "$ID" = debian
test "$VERSION_CODENAME" = trixie
test "$(dpkg-query -W -f='${Version}' postgresql-17)" = 17.12-0+deb13u1
test "$(timedatectl show -p NTPSynchronized --value)" = yes
test "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)"
test "$(readlink /proc/self/ns/mnt)" != "$(readlink /proc/1/ns/mnt)"
test "$(ls -1 /sys/class/net)" = lo || test "$(ip -o link show | awk '{print $2}')" = lo:
ip link set lo up
test "$(ip -o link show | awk '{print $2}')" = lo:
[[ $PWD =~ ^/run/nb-recovery[.][a-zA-Z0-9]{8}$ ]]
test "$(stat -c %u:%a .)" = 0:700
test "$(pwd -P)" = "$PWD"
test -d work && test ! -L work || exit 1
base=$PWD
name=$1
case "$name" in
  proof|stream-recovery|roundtrip) ;;
  sshserver) test "$(id -u operator)" -ne 0 ;;
  *) exit 2 ;;
esac
# Nothing is mounted into the guest's original namespace. This executable copy
# and its full logs vanish with the private mount, even if a test exits early.
mount -t tmpfs -o size=112m,mode=0700,nosuid,nodev,exec tmpfs "$base/work"
trap 'cd "$base" && umount "$base/work"' EXIT
cd "$base/work"
gzip -dc "$base/$name.test.gz" >"./$name.test"
grep -E "^[a-f0-9]{64}  $name[.]test$" "$base/SHA256SUMS" | sha256sum --strict -c -
chmod 700 "./$name.test"
export TMPDIR=$PWD
run_checks(){
  local label=$1 wanted=$2 expr=$3
  shift 3
  local log="$label.log"
  echo "$label $(date -u +%FT%TZ)"
  if ! "./$name.test" -test.v -test.timeout 260s -test.run "^$expr\$" >"$log" 2>&1 ||
       grep -Eq -- '--- (SKIP|FAIL):' "$log";then
    grep -E -- '--- (SKIP|FAIL):|^FAIL$|^panic: test timed out|[[:alnum:]_]+_test.go:[0-9]+:' "$log" |
      sed -E 's/(_test[.]go:[0-9]+:).*/\1 assertion failed/' | tail -35 || :
    return 1
  fi
  grep '^--- PASS:' "$log"
  test "$(grep -c '^--- PASS:' "$log")" = "$wanted"
  grep -Fx PASS "$log"
  local subcase
  for subcase in "$@";do
    grep -F -- "--- PASS: $subcase (" "$log"
  done
}
case "$name" in
  stream-recovery)
    run_checks stream 5 \
      'Test(QueuedEndpointFrameNeverApplied|LateEndpointFrameNeverApplied|InstallationReceiptClassifiedAndInterrupted|EncryptedInstallationReceipts|ManagedSyncExplicitTerminalStopsRetry)' \
      TestQueuedEndpointFrameNeverApplied/{map,heartbeat,map_digest_mismatch,heartbeat_grant_mismatch}
    ;;
  proof)
    run_checks lease 19 'Test(NativeProofInstallationWindow|NativeProofReconnectOutageBudget|ProofReconnectClockAndCancellation|PeerLease.*|ValidateBundleUploadURL)'
    run_checks gate 1 TestInterruptedInstallationClosesKernelGate \
      TestInterruptedInstallationClosesKernelGate/{queued_map,queued_heartbeat,shortened_human_cutoff}
    ;;
  roundtrip)
    run_checks proxy 5 'Test(BackendLeaseRetirement|NetBranch_(RoundTrip_RequiresAccountIDInContext|RoundTrip_RequiresExistingClient|IdentityForIP_UnknownAccountReturnsFalse|ClientCount))'
    ;;
  sshserver)
    run_checks ssh 16 'Test(Dashboard.*|ForwardSnapshotDetached|Server_.*|SSHServerNoAuthModeRejected|SSHServer_PortForwardingConfiguration)'
    ;;
esac
test "$(timedatectl show -p NTPSynchronized --value)" = yes
