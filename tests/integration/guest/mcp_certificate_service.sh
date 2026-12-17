#!/bin/bash
# mcp_certificate_service.sh|tests/integration/guest/mcp_certificate_service.sh|rev 4.2.0
# Disposable systemd guest only. The input leaf is public. Never copy the TLS key.
set -euo pipefail
umask 077
test "$EUID" = 0 && test "$(systemd-detect-virt --vm)" = qemu || exit 2
expected=current
if test "$#" = 6; then
    case "$6" in degraded|unavailable) expected="$6";; *) exit 2;; esac
elif test "$#" != 3 && test "$#" != 5; then
    exit 2
fi
mode=certificate
if test "$#" -ge 5;then
    test -f "$4" && test -f "$5"
    mode=signal
fi
test -f "$1" && test -f "$2" && test -f "$3"
id nb-management >/dev/null
! id nb-cert-test >/dev/null 2>&1 || exit 2
here="$(cd "$(dirname "$0")" && pwd)"
dir=/run/netbranch-observer-test
unit=netbranch-observer-test
bin=/usr/local/libexec/netbranch-observer-test
for path in "$dir" "$bin" "$dir.sock" "/run/systemd/system/$unit".{socket,service}; do
    test ! -e "$path" && test ! -L "$path" || exit 2
done
test "$(systemctl show -p LoadState --value "$unit.service")" = not-found
test "$(systemctl show -p LoadState --value "$unit.socket")" = not-found
useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin nb-cert-test
cleanup() {
    systemctl stop "$unit.socket" "$unit.service" >/dev/null 2>&1 || :
    rm -f "/run/systemd/system/$unit".{socket,service} "$dir.sock"
    systemctl daemon-reload
    rm -rf -- "$dir" "$bin"
    userdel nb-cert-test
}
trap cleanup EXIT
install -d -m 0755 "$dir" "$bin"
install -m 0755 "$1" "$bin/mcp-observer"
install -m 0755 "$2" "$bin/api.test"
openssl x509 -in "$3" -out "$dir/public.pem"
chmod 0644 "$dir/public.pem"
install -d -g nb-cert-test -m 0750 "$dir/publisher"
install -m 0640 -g nb-cert-test "$dir/public.pem" "$dir/publisher/leaf.pem"
if test "$mode" = signal;then
    install -m 0640 -g nb-cert-test "$4" "$dir/publisher/pair.json"
    install -m 0640 -g nb-cert-test "$5" "$dir/publisher/ca.pem"
fi
catalog="$(cd "$here" && cat catalog.sha256)"
python3 -IB - "$dir" "$catalog" "$mode" <<'PY'
import hashlib
import json
import os
import re
import struct
import sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

root = Path(sys.argv[1])
catalog = sys.argv[2]
if not re.fullmatch('[0-9a-f]{64}', catalog):
    raise ValueError('invalid catalog digest')
profile = 'a'*64
account, user, tool = 'guest-account', 'guest-user', 'list_expiring_certificates'
signal = sys.argv[3] == "signal"
if signal:
    tool = "get_cluster_health"
fields = ('mcp-witness-v1', catalog, profile, account, user, tool)
scope = hashlib.sha256(b''.join(struct.pack('!Q', len(v)) + v.encode('ascii') for v in fields)).hexdigest()
seed = os.urandom(32)
pub = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
duty = root / 'publisher'
(duty/'seed').write_bytes(seed)
(duty/'role.json').write_text(json.dumps(dict(version=1, scope=scope, tool=tool, keyFile=str(duty/'seed'),
                                               input=str(duty/'leaf.pem'))))
if signal:
    pair=json.loads((duty/'pair.json').read_text())
    pair.update(caFile=str(duty/'ca.pem'))
    (duty/'pair.json').write_text(json.dumps(pair))
    (duty/'role.json').write_text(json.dumps(dict(version=1,scope=scope,tool=tool,keyFile=str(duty/'seed'),source='signal-pair',input=str(duty/'pair.json'))))
sources = {tool: dict(key=pub, socket=str(root)+'.sock')}
(root/'inventory.json').write_text(json.dumps(dict(version=1, profileSHA256=profile, accountID=account,
                                                  userID=user, sources=sources)))
PY
chown nb-cert-test:nb-cert-test "$dir/publisher/seed"
chmod 0400 "$dir/publisher/seed"
chgrp nb-cert-test "$dir/publisher/role.json"
chmod 0640 "$dir/publisher/role.json"
chgrp nb-management "$dir/inventory.json"
chmod 0640 "$dir/inventory.json"
template=certs
if test "$mode" = signal; then template=signal; fi
sed -e "s/netbranch-mcp-$template/$unit/g" -e "s#SocketGroup=.*#SocketGroup=nb-management#" \
    "$here/netbranch-mcp-$template.socket" > "/run/systemd/system/$unit.socket"
sed -e "s/netbranch-mcp-$template/$unit/g" -e "s/nb-observe-$template/nb-cert-test/g" \
    -e "s#^ExecStart=.*#ExecStart=$bin/mcp-observer $dir/publisher/role.json#" \
    "$here/netbranch-mcp-$template.service" > "/run/systemd/system/$unit.service"
if test "$mode" = signal;then
    python3 -IB - "$dir/publisher/pair.json" >>"/run/systemd/system/$unit.service" <<'PY'
import json, sys, ipaddress
with open(sys.argv[1]) as source:
    pair=json.load(source)
for arm in ('a','b'):
    address=ipaddress.ip_address(pair[arm]['address'].rsplit(':',1)[0].strip('[]'))
    if not address.is_private:
        raise ValueError('private test pair required')
    print('IPAddressAllow='+str(address))
PY
fi
chmod 0644 "/run/systemd/system/$unit".{service,socket}
systemctl daemon-reload
systemctl start "$unit.socket" "$unit.service"
systemctl is-active --quiet "$unit.service"
cd /
probe(){
    runuser -u nb-management -- "$bin/api.test" -test.v -test.run '^TestCertificateDuty$' "-mcp-$mode-duty=$1"
}
probe "$expected"
if test "$mode" = signal;then
    cp -p "$dir/publisher/pair.json" "$dir/expected"
    python3 -IB - "$dir/publisher/pair.json" <<'PY'
import json, sys
from pathlib import Path
p=Path(sys.argv[1])
pair=json.loads(p.read_bytes())
pair["b"]["leafSHA256"]="b"*64
p.write_text(json.dumps(pair))
PY
    probe unavailable
    mv "$dir/expected" "$dir/publisher/pair.json"
    probe "$expected"
else
    cat "$dir/public.pem" >> "$dir/publisher/leaf.pem"
    probe unavailable
    rm "$dir/publisher/leaf.pem"
    probe unavailable
    install -m 0640 -g nb-cert-test "$dir/public.pem" "$dir/publisher/leaf.pem"
    probe "$expected"
fi
systemctl stop "$unit.socket" "$unit.service"
probe unavailable
