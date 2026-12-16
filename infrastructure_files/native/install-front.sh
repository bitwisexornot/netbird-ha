#!/bin/sh
# install-front.sh|infrastructure_files/native/install-front.sh|rev 4.1.0
set -eu
umask 022
cd "$(dirname "$0")"
test "$#" = 0 && test "$(id -u)" = 0 || exit 1
/usr/bin/python3 -IB -c 'import cryptography, sys; assert sys.version_info >= (3,11)'
test -x /usr/bin/ip
if ! id nb-front >/dev/null 2>&1; then
    useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin nb-front
fi
test "$(id -u nb-front)" -gt 0 && test "$(id -gn nb-front)" = nb-front
for dir in /etc/netbranch-fronts /var/lib/netbranch-fronts;do
    test ! -L "$dir"
    if test -e "$dir";then
        test "$(stat -c '%U:%G:%a' "$dir")" = root:nb-front:750
    else
        install -d -m0750 -g nb-front "$dir"
    fi
done
test ! -L /usr/libexec/netbranch
install -d -m0755 -o root -g root /usr/libexec/netbranch
for module in placement.py underlay.py service_front.py;do
    target=/usr/libexec/netbranch/$module
    test ! -L "$target"
    if test -e "$target";then
        cmp "$module" "$target"
        test "$(stat -c '%U:%G:%a' "$target")" = root:root:644
    else
        install -m0644 "$module" "$target"
    fi
done
unit=/etc/systemd/system/netbranch-front@.service
test ! -L "$unit"
if test -e "$unit";then
    cmp netbranch-front@.service "$unit"
else
    install -m0644 netbranch-front@.service "$unit"
fi
systemctl daemon-reload
echo "Install the reviewed profiles and two approvals before activation"
