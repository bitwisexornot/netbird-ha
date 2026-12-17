#!/bin/bash
# prepare.sh|docs/qemu/prepare.sh|rev 4.2.0
# Create an offline, fresh Debian overlay. Never start or rejoin a guest.
set -euo pipefail
umask 077
directory=$(dirname -- "$(realpath -- "$0")")
profile=normal
profiles=$directory/profiles.tsv
# Pin the non-comment rows returned by --profiles. This catches valid-looking
# changes to a single role's mask, address or reservation as well as missing rows.
expected=062ed04e484750bc1838e0987e4a541c7a490cbc6a5152fdd1c48a7462f10ff8
if [[ ${1-} == --recovery ]]; then
    shift
    profile=recovery
    profiles=$directory/recovery-profiles.tsv
    expected=e9ebf3b39cdfc05de5b3ebcc4dff601a52acbbfa706cc9d8b359245a2fe80b6c
fi
[[ -f $profiles && ! -L $profiles ]] || { echo "missing regular guest layout" >&2; exit 1; }
# Validate the entire layout on both listing and use. Never silently pick the
# first duplicate or allocate the same address to two otherwise valid roles.
layout=$(LC_ALL=C awk -F '\t' -v profile="$profile" '
    function valid_cpu_list(mask, n, parts, i, ranges, j, used) {
        if (mask == "-") return 1
        n = split(mask, parts, ",")
        for (i=1; i<=n; i++) {
            if (parts[i] !~ /^(0|[1-9][0-9]*)(-(0|[1-9][0-9]*))?$/) return 0
            if (split(parts[i], ranges, "-") == 1) ranges[2] = ranges[1]
            if (ranges[2]+0 > 4095 || ranges[2]+0 < ranges[1]+0) return 0
            for (j=ranges[1]+0; j<=ranges[2]+0; j++) if (used[j]++) return 0
        }
        return n > 0
    }
    /^#/ { next }
    {
        small_clock = (profile == "recovery" && $1 == "Z" && $2 == 2 &&
                       $3 == 400 && $4 == 48 && $5 == "2,6" && $6 == 26 && $7 == "clock")
        if (NF != 7 || /[^\t -~]/ || $1 !~ /^[A-Z]$/ || seen[$1]++ ||
            $2 !~ /^[1-9][0-9]*$/ || $2 > 64 ||
            $3 !~ /^[1-9][0-9]*$/ || $4 !~ /^[1-9][0-9]*$/ ||
            (!small_clock && ($3 < 512 || $4 < 64)) ||
            !valid_cpu_list($5) || $6 !~ /^[1-9][0-9]*$/ || $6 > 254 ||
            $6 != index("ABCDEFGHIJKLMNOPQRSTUVWXYZ", $1) ||
            ordinal[$6]++ || $7 !~ /^[a-z]([a-z0-9-]*[a-z0-9])?$/) exit 1
        print
        count++
    }
    END { if (!count) exit 1 }
' "$profiles") || { echo "invalid guest layout" >&2; exit 1; }
actual=$(printf '%s\n' "$layout" | sha256sum)
[[ ${actual%% *} == "$expected" ]] || { echo "unreviewed $profile guest layout" >&2; exit 1; }
if [[ $# == 1 && $1 == --profiles ]]; then
    printf '%s\n' "$layout"
    exit
fi
network_file=''
if [[ ${1-} == --network-file ]]; then
    [[ $# -ge 2 && -n ${2-} ]] || { echo "missing network file" >&2; exit 2; }
    network_file=$2
    shift 2
fi
if [[ $# -lt 4 || $# -gt 5 || ! $1 =~ ^[A-Z]$ || ! $3 =~ ^[0-9a-f]{64}$ ||
      ( $# == 5 && ! ${5-} =~ ^[0-9a-f]{64}$ ) ]]; then
    echo "usage: prepare.sh [--recovery] --profiles" >&2
    echo "       prepare.sh [--recovery] [--network-file PATH] ROLE BASE.qcow2 REVIEWED_BASE_SHA256 NEW_DIRECTORY [PARENT_SHA256]" >&2
    exit 2
fi
role=$1
if ! read -r name cpu ram cache affinity address purpose < <(awk -v role="$role" '$1 == role {print}' <<<"$layout") ||
        [[ $name != "$role" || $purpose == *historical* ]]; then
    echo "unavailable $profile role $role" >&2
    exit 1
fi
# Inspect one local layer at a time. Do not follow a chain merely because
# its first layer was approved. Include each digest in the backing manifest.
review=$(python3 -I - "$2" "$3" "${5-}" "$network_file" <<'PY'
from hashlib import file_digest
from ipaddress import IPv4Network
import json
import os
from pathlib import Path
import stat
import subprocess
import sys


def network(filename):
    if not filename:
        return "192.0.2.0/24"
    try:
        path = Path(filename)
        first = path.lstat()
        if not stat.S_ISREG(first.st_mode) or not 1 <= first.st_size <= 19:
            raise ValueError
        flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY
        with os.fdopen(os.open(path, flags), "rb") as src:
            if not os.path.samestat(first, os.fstat(src.fileno())):
                raise ValueError
            raw = src.read(20)
            for current in (os.fstat(src.fileno()), path.lstat()):
                if (not os.path.samestat(first, current) or first.st_ctime_ns != current.st_ctime_ns
                        or first.st_size != len(raw) or current.st_size != first.st_size):
                    raise ValueError
        line = raw.removesuffix(b"\n").decode("ascii")
        net = IPv4Network(line)
        if (line != str(net) or net.prefixlen != 24
                or not any(net.subnet_of(IPv4Network(block))
                           for block in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))):
            raise ValueError
        return str(net)
    except (OSError, ValueError):
        raise SystemExit("expected one canonical RFC1918 IPv4 /24 in a regular network file")


def inspect(path, approved):
    if (not path.is_file() or any(c in str(path) for c in "\n\r\\,:")
            or not str(path).isprintable()):
        raise SystemExit("expected a local regular file")
    with path.open("rb") as image:
        if file_digest(image, "sha256").hexdigest() != approved:
            raise SystemExit("unapproved backing identity")
    info = json.loads(subprocess.check_output(
        ["qemu-img", "info", "-f", "qcow2", "--output=json", path], stdin=subprocess.DEVNULL))
    meta = info["format-specific"]["data"]
    if (info["format"] != "qcow2" or info.get("dirty-flag") or meta.get("corrupt")
            or "data-file" in meta or info["virtual-size"] <= 0):
        raise SystemExit("invalid or externally stored qcow2 image")
    return info


subnet = network(sys.argv[4])
base = Path(sys.argv[1]).resolve(strict=True)
top = inspect(base, sys.argv[2])
parent = top.get("backing-filename")
if bool(parent) != bool(sys.argv[3]):
    raise SystemExit("supply parent SHA-256 exactly when the template has a backing image")
print(max(9 << 30, top["virtual-size"]))
print(base)
print(subnet)
if parent:
    if ":" in parent or top.get("backing-filename-format") != "qcow2":
        raise SystemExit("expected local qcow2 parent")
    lower = (base.parent / parent).resolve(strict=True)
    if lower == base or inspect(lower, sys.argv[3]).get("backing-filename"):
        raise SystemExit("parent must be a standalone image")
    print(lower)
PY
)
mapfile -t layers <<<"$review"
size=${layers[0]}
base=${layers[1]}
subnet=${layers[2]}
dest=$4
[[ -n $dest ]]
if [[ $dest != /* ]]; then dest=./$dest; fi
mkdir -m 0700 -- "$dest"
CDPATH='' cd -P -- "$dest"
printf '%s  %s\n' "$3" "$base" > backing.sha256
if [[ $# == 5 ]]; then printf '%s  %s\n' "$5" "${layers[3]}" >> backing.sha256; fi
printf '%s\n' "$subnet" > network.cidr
printf '52:54:01:06:00:%02x\n' "$address" > mac
printf 'instance-id: nb-%s-%s\nlocal-hostname: nb-%s\n' "$role" "$(cat /proc/sys/kernel/random/uuid)" "${role,,}" > meta-data
cat > network-config <<CONFIG
version: 2
ethernets:
  uplink:
    match:
      macaddress: "$(cat mac)"
    set-name: lab0
    dhcp4: false
    dhcp6: false
    addresses: [${subnet%.0/24}.$address/24]
CONFIG
printf '%s\n' '#cloud-config' 'users: []' 'disable_root: true' 'ssh_pwauth: false' 'package_update: false' 'package_upgrade: false' >user-data
genisoimage -quiet -input-charset utf-8 -output seed -volid cidata -joliet -rock user-data meta-data network-config
qemu-img create -q -f qcow2 -F qcow2 -b "$base" disk "$size"
qemu-img info --backing-chain --output=json disk > chain.json
printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$name" "$cpu" "$ram" "$cache" "$affinity" "$address" "$purpose" > role.tsv
printf '%s\n' "$profile" > profile
sha256sum backing.sha256 chain.json mac seed profile role.tsv network.cidr network-config meta-data user-data > inputs.sha256
