#!/bin/bash
# qualify-resource-guest.sh|proxy/tests/qualify-resource-guest.sh|rev 4.0.0
# Install reviewed, host-built test executables in an isolated Debian 13 guest.
set -euo pipefail
umask 077
test "$(systemd-detect-virt --vm)" = qemu
test "$(id -u)" = 0
test "$(dpkg-query -W -f='${Version}' postgresql-17)" = "17.12-0+deb13u1"
if [[ $# -eq 1 ]]; then
    exec unshare --mount --net --propagation private --fork bash "$0" "$(realpath -e "$1")" isolated
fi
test "$#" = 2 && test "$2" = isolated || exit 2
test "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)"
test "$(readlink /proc/self/ns/mnt)" != "$(readlink /proc/1/ns/mnt)"
test "$(ip -o link show | cut -d: -f2)" = " lo"
ip link set lo up
ip addr add 10.79.1.2/32 dev lo
ip addr add 10.79.1.3/32 dev lo
mount -t tmpfs -o mode=0755,size=4M tmpfs /run/postgresql
chown postgres:postgres /run/postgresql
bin=/usr/lib/postgresql/17/bin
stage=$(mktemp -d /var/lib/nb-resource.XXXXXXXX)
pgcommand() { runuser -u postgres -- "$@"; }
cleanup() {
    if test -e "$stage/data/postmaster.pid"; then
        pgcommand "$bin/pg_ctl" -D "$stage/data" -m fast -w stop
    fi
    rm -rf -- "$stage"
}
trap cleanup EXIT
for f in resourcegate backend resource transport; do
    install -o root -g postgres -m0750 "$1/$f.test" "$stage/$f.test"
    sha256sum "$stage/$f.test"
done
# Run the ownership and rotation checks as root before transferring the
# new data directory to the isolated PostgreSQL account.
cd "$stage"
./transport.test -test.v
./resourcegate.test -test.run='^TestRotationResources$' -test.v
chown postgres:postgres "$stage"
pgcommand "$bin/initdb" -D "$stage/data" --locale=C -E UTF8 --auth-local=peer --auth-host=reject >/dev/null
cat >>"$stage/data/postgresql.conf" <<'CONFIG'
listen_addresses='10.79.1.2'
unix_socket_directories='/run/postgresql'
shared_buffers='12MB'
jit=off
include='epoch_include.conf'
CONFIG
printf '# isolated epoch trial\n' >"$stage/data/epoch_include.conf"
printf 'hostssl nbha_epoch_v4_test nb_epoch_one 10.79.1.3/32 cert\n' >>"$stage/data/pg_hba.conf"
chown postgres:postgres "$stage/data/epoch_include.conf"
pgcommand "$bin/pg_ctl" -D "$stage/data" -w -l "$stage/log" start
pgcommand "$bin/createuser" resource_owner
for db in nbha_queue_v5_test nbha_target_v5_test nbha_outcomes_v3_test nbha_resource_v3_test nbha_epoch_v4_test; do
    pgcommand "$bin/createdb" "$db"
done
pgcommand "$bin/psql" -XqAt -d nbha_epoch_v4_test -c 'SHOW server_version'
pgcommand ./resourcegate.test -test.skip='^TestRotationResources$' -resource-local-pg -test.v
pgcommand ./backend.test -delivery-local-pg -test.v
pgcommand ./resource.test -backend-local-pg -epoch-local-pg -test.v
