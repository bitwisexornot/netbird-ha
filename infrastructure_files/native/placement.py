# placement.py|infrastructure_files/native/placement.py|rev 2.1.0
"""Read-only Linux placement planner and admission witness for NetBranch."""
import argparse
import hashlib
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time
import tomllib
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey, Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature

CONFIG = Path("/etc/netbranch/placement")
STATE = Path("/run/netbranch-placement")
LEDGER = Path("/var/lib/netbranch-placement")
# Pin the private peer's published schema identifier without distributing
# a private example or implementation. Read the signed bytes without recoding.
SCHEMA_ID_SHA256 = "9e3373a1604889f37d947212d51bbebafe1b6f9489f3119f321768005d8621d2"
CONTRACT = "netbranch.placement.v1"
MODES = ("isolated-guests", "routed-classic")
DUTIES = ("network", "security")
REQUIRED = set("dashboard cli gateway authority audit ntp crl database dns management".split())
RESERVED = tuple(map(ip.ip_network, ("10.240.0.0/20", "10.64.0.0/13", "10.255.0.0/18")))
POOLS = tuple(map(ip.ip_network, ("100.64.0.0/10", "fd00::/8")))
CLASSIC = tuple(map(ip.ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
TOOLS = {"ip": "/usr/bin/ip", "ss": "/usr/bin/ss", "nft": "/usr/sbin/nft"}


class Refusal(ValueError):
    pass


def need(ok, detail):
    if not ok:
        raise Refusal(detail)


def shape(value, fields):
    need(type(value) is dict and value.keys() == set(fields.split()), "unexpected fields")


def positive(value, limit=2**63 - 1, minimum=1):
    need(type(value) is int and minimum <= value <= limit, "integer outside permitted range")
    return value


def identity(value):
    parsed = uuid.UUID(value)
    need(parsed.int and str(parsed) == value, "noncanonical or empty identity")
    return value


def checksum(data):
    return hashlib.sha256(data).hexdigest()


def digest(value):
    need(type(value) is str and re.fullmatch("[0-9a-f]{64}", value) and int(value, 16), "invalid digest")
    return value


def encode(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def strict_json(raw):
    def unique(pairs):
        obj = dict(pairs)
        need(len(obj) == len(pairs), "duplicate JSON field")
        return obj
    def reject(_):
        raise Refusal("invalid JSON number")
    return json.loads(raw.decode("utf8"), object_pairs_hook=unique, parse_constant=reject, parse_float=reject)


def directory(path):
    need(path.is_absolute() and ".." not in path.parts, "absolute directory required")
    for component in (path, *path.parents):
        s = component.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid == 0 and not s.st_mode & 0o022,
             "insecure directory in protected path")


def read(path, limit=65536):
    directory(path.parent)
    with os.fdopen(os.open(path, os.O_NOFOLLOW | os.O_RDONLY | os.O_NONBLOCK), "rb") as f:
        st = os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and st.st_nlink == 1 and
             not st.st_mode & 0o027 and st.st_size <= limit, "unsafe placement file")
        result = f.read(limit + 1)
        need(len(result) == st.st_size and os.path.samestat(st, path.lstat()), "placement file changed")
        return result


def publish(path, value):
    directory(path.parent)
    raw = encode(value)
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as output:
            os.fchown(fd, 0, path.parent.stat().st_gid)
            os.fchmod(fd, 0o640)
            output.write(raw)
            output.flush()
            os.fsync(fd)
        os.replace(tmp, path)
        handle = os.open(path.parent, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(handle)
        finally:
            os.close(handle)
        need(read(path) == raw, "receipt readback mismatch")
    finally:
        Path(tmp).unlink(missing_ok=True)


def verify(raw, domain, keys, signatures):
    need(len(set(keys.values())) == 2, "network and security approvals must be independent")
    for role in DUTIES:
        der = keys[role]
        need(len(der) == 44 and der[:12].hex() == "302a300506032b6570032100", "expected Ed25519 SPKI")
        signed = (domain + "/" + role).encode("ascii") + b"\0" + raw
        Ed25519PublicKey.from_public_bytes(der[12:]).verify(signatures[role], signed)


def signed_file(name, domain):
    raw = read(CONFIG / name)
    keys = {role: read(CONFIG / f"allocation-{role}.der", 44) for role in DUTIES}
    signatures = {role: read(CONFIG / f"{name}.{role}.sig", 64) for role in DUTIES}
    verify(raw, domain, keys, signatures)
    return raw


def addresses(rows):
    values = [ip.ip_network(row) for row in rows]
    need([str(x) for x in values] == rows and len(set(values)) == len(rows), "noncanonical network list")
    return values


def addr(text):
    value = ip.ip_address(text)
    need(str(value) == text and "%" not in text and not value.is_multicast and
         not getattr(value, "ipv4_mapped", None), "unreviewed address form")
    return value


def domain_check(data, netbranch):
    shape(data, "guest machine namespace firewall dns_owner interfaces tables priorities marks zones dhcp networks routes")
    identity(data["guest"])
    need(re.fullmatch("[0-9a-f]{32}", data["machine"]) and int(data["machine"], 16), "invalid guest machine")
    positive(data["namespace"])
    need(bool(data["firewall"]) and bool(data["dns_owner"]), "missing infrastructure owner")
    for k in ("interfaces", "priorities", "tables", "zones"):
        need(type(data[k]) is list and len(set(data[k])) == len(data[k]), "duplicate allocation")
        if k != "zones":
            need(data[k], "missing network resources")
    for interface in data["interfaces"]:
        need(re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}", interface) and interface != "lo", "unsafe interface")
    for n in data["tables"] + data["priorities"]:
        positive(n, 2**32 - 1)
    for mark in data["marks"]:
        shape(mark, "value mask")
        need(not positive(mark["value"], 2**32-1, 0) & ~positive(mark["mask"], 2**32-1), "ambiguous mark")
    for z in data["zones"]:
        need("." in z and all(re.fullmatch("[a-z0-9-]{1,63}", label) for label in z.split(".")), "invalid DNS zone")
    nets = addresses(data["networks"])
    need(nets, "empty address ownership")
    for net in addresses(data["dhcp"]):
        need(any(net.version == n.version and net.subnet_of(n) for n in nets), "DHCP outside owner domain")
    routes = addresses(data["routes"])
    if netbranch:
        need(data["firewall"] == "netbranch" and 0x1bd0 in data["tables"] and
             {105, 110}.issubset(data["priorities"]) and
             {"value": 0x1bd00, "mask": 0xffffff00} in data["marks"], "missing managed kernel reservation")
        need(set(POOLS).issubset(nets), "reserve both future peer pools")
        need(not any(n.overlaps(r) for n in nets + routes for r in RESERVED), "reserved underlay conflict")
    return nets + routes


def separate(ours, theirs):
    for key in ("guest", "machine", "dns_owner", "firewall"):
        need(ours[key] != theirs[key], "shared ownership is unsupported")
    for key in ("tables", "interfaces", "priorities"):
        need(set(ours[key]).isdisjoint(theirs[key]), "overlapping network resources")
    for a in ours["marks"]:
        for b in theirs["marks"]:
            need((a["value"] ^ b["value"]) & a["mask"] & b["mask"], "overlapping mark bits")
    for a in ours["zones"]:
        for b in theirs["zones"]:
            need(not any(("." + z).endswith("." + other) for z, other in ((a,b), (b,a))), "split DNS collision")
    left = addresses(ours["networks"]) + addresses(ours["routes"]) + addresses(ours["dhcp"])
    right = addresses(theirs["networks"]) + addresses(theirs["routes"]) + addresses(theirs["dhcp"])
    need(not any(a.overlaps(b) for a in left for b in right), "overlapping network or route")


def bindings(rows, domains):
    records = []
    for s in rows:
        shape(s, "owner role interface namespace uid protocol address dual first last advertised advertised_first")
        owner = domains[s["owner"]]
        need(s["interface"] in owner["interfaces"] and s["namespace"] == owner["namespace"] and
             s["protocol"] in ("tcp", "udp") and type(s["dual"]) is bool, "listener outside owner namespace")
        positive(s["uid"], 2**32 - 2, 0)
        first, last = positive(s["first"], 65535), positive(s["last"], 65535)
        address = addr(s["address"])
        need(first <= last and (not s["dual"] or address == ip.ip_address("::")), "unsupported listener range")
        if not address.is_unspecified:
            need(any(address in n for n in addresses(owner["networks"])), "unallocated listener")
        records.append((s["protocol"], address, first, last, False))
        if s["dual"]:
            records.append((s["protocol"], ip.ip_address("0.0.0.0"), first, last, False))
        if s["advertised"]:
            exposed = addr(s["advertised"])
            start = positive(s["advertised_first"], 65535 - last + first)
            need(not exposed.is_unspecified, "ambiguous forwarding address")
            records.append((s["protocol"], exposed, start, start + last - first, True))
        else:
            need(s["advertised_first"] == 0, "unexpected forwarding port")
    for i, (proto, a, lo, hi, _) in enumerate(records):
        for other, b, left, right, _ in records[:i]:
            if proto == other and a.version == b.version and (a == b or a.is_unspecified or b.is_unspecified):
                need(hi < left or lo > right, "wildcard, advertised or listener range collision")
    return [row for row in records if row[-1]]


def routes(rows, domain, forbidden):
    roles = set()
    for route in rows:
        shape(route, "role interface source destination protocol port mark table next_hop")
        src, dest = addr(route["source"]), addr(route["destination"])
        positive(route["port"], 65535)
        positive(route["mark"], 2**32-1, 0)
        need(src.version == dest.version and not src.is_unspecified and not dest.is_unspecified and
             route["protocol"] in ("tcp", "udp") and route["interface"] in domain["interfaces"] and
             route["table"] in domain["tables"] and not any(dest in n for n in forbidden), "recursive control path")
        if route["next_hop"]:
            need(addr(route["next_hop"]).version == dest.version, "invalid return path")
        roles.add(route["role"])
    need(REQUIRED <= roles, "missing management or control route")


def validate(plan, now):
    shape(plan, "contract pair owner generation revision not_before expires topology arms")
    need(checksum(plan["contract"].encode("ascii")) == SCHEMA_ID_SHA256, "wrong peer contract")
    identity(plan["generation"])
    positive(plan["revision"])
    need(plan["pair"] and plan["owner"] and plan["topology"] in MODES and
         positive(plan["not_before"]) <= now < positive(plan["expires"]), "placement outside approved scope or time")
    shape(plan["arms"], "A B")
    machines, guests, adverts, sites = set(), set(), [], []
    peer = plan["contract"].split(".")[0]
    for arm in plan["arms"].values():
        shape(arm, f"station station_uuid physical {peer} netbranch sockets paths destinations tools "
                   "site_profile_sha256 resolver_sha256 firewall_sha256 cold_inventory_sha256 "
                   "inventory_sha256 refresh_sha256 integration_sha256")
        for k in arm:
            if k.endswith("_sha256"):
                digest(arm[k])
        shape(arm["tools"], "ip ss nft firewall decoder")
        for value in arm["tools"].values():
            digest(value)
        identity(arm["physical"])
        identity(arm["station_uuid"])
        need(arm["station"], "station name required")
        ours, theirs = arm["netbranch"], arm[peer]
        forbidden = domain_check(ours, True)
        domain_check(theirs, False)
        for d in (ours, theirs):
            machines.add(d["machine"])
            guests.add(d["guest"])
        separate(ours, theirs)
        sites.append(arm)
        exposed = bindings(arm["sockets"], {"netbranch": ours, peer: theirs})
        for protocol, a, low, high, _ in exposed:
            for other, b, left, right, _ in adverts:
                need((protocol, a) != (other, b) or high < left or low > right, "cross-arm forwarding collision")
        adverts += exposed
        roles = {(s["owner"], s["role"]) for s in arm["sockets"]}
        need({("netbranch","edge"), (peer,"gateway"), (peer,"maintenance"), (peer,"authority"),
              (peer,"readiness"), (peer,"gateway-management")} <= roles, "missing protected listener")
        if plan["topology"] == "routed-classic":
            need(("netbranch", "routing-peer") in roles, "separate routing peer required")
            gateways = [addr(s["address"]) for s in arm["sockets"] if s["owner"] == peer and s["role"] == "gateway"]
            need(len(gateways) == 1 and any(gateways[0] in n for n in CLASSIC)
                 and not any(gateways[0] in n for n in RESERVED), "private classic ingress required")
        routes(arm["paths"], theirs, forbidden)
        allowed = addresses(arm["destinations"])
        need(all(any(addr(p["destination"]) in n for n in allowed) for p in arm["paths"]), "unapproved control path")
    need(len(guests) == len(machines) == 4, "distinct guest and machine identities required")
    for k in ("station", "station_uuid", "physical"):
        need(sites[0][k] != sites[1][k], "shared failure domain")
    for i in (0, 1):
        left = sites[i]["netbranch"]
        right = sites[1-i][peer]
        need(not any(a.overlaps(b) for a in addresses(left["networks"] + left["routes"])
                     for b in addresses(right["networks"] + right["routes"])), "cross-arm route conflict")
    return plan


def root_bytes(path, limit=16 << 20):
    real = path.resolve(strict=True)
    directory(real.parent)
    st = real.stat()
    need(st.st_uid == 0 and stat.S_ISREG(st.st_mode) and not st.st_mode & 0o022 and st.st_size <= limit,
         "unsafe inventory dependency")
    return real.read_bytes()


def run(tool, *args):
    cmd = [TOOLS[tool], *args]
    result = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            timeout=1, env={"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin"})
    need(result.returncode == 0 and len(result.stdout) <= 4 << 20, "network inventory unavailable")
    return result.stdout


def listeners(raw, namespace):
    result = []
    for line in raw.decode("utf8").splitlines():
        proto, state, _, _, local, _, detail = line.split(None, 6)
        need((proto, state) in (("udp", "UNCONN"), ("tcp", "LISTEN")), "unexpected listener")
        address, sep, port = local.rpartition(":")
        need(sep and port.isdecimal(), "invalid socket endpoint")
        address, _, interface = address.strip("[]").partition("%")
        address = "::" if address == "*" else address
        address = str(addr(address))
        v6only = re.search(r"\bv6only:([01])\b", detail)
        if address == "::":
            need(v6only, "unverified IPv6 binding")
        uid = re.search(r"\buid:(\d+)\b", detail)
        # ss queries the kernel's socket namespace. Refuse sockets passed
        # between namespaces, even if the process now has a familiar name.
        for pid in set(re.findall(r"\bpid=(\d+)", detail)):
            need(Path(f"/proc/{pid}/ns/net").stat().st_ino == namespace, "cross-namespace listener")
        result.append(dict(protocol=proto, address=address, interface=interface,
                           port=positive(int(port), 65535), uid=int(uid[1]) if uid else 0,
                           dual=bool(v6only and v6only[1] == "0" and address == "::")))
    return sorted(result, key=encode)


def stable(data):
    if isinstance(data, list):
        return [stable(item) for item in data]
    if isinstance(data, dict):
        return {k: stable(v) for k, v in data.items() if k not in
                ("valid_life_time", "preferred_life_time", "expires", "cache", "handle", "packets", "bytes")}
    return data


def resolver_hash():
    # These files are observations, never executable input. Debian's stub
    # resolver is owned by its dedicated unprivileged service.
    target = Path("/etc/resolv.conf")
    resolved = Path("/run/systemd/resolve")
    real = target.resolve(strict=True)
    if real not in (resolved / "stub-resolv.conf", resolved / "resolv.conf"):
        return checksum(root_bytes(target))
    import pwd
    uid = pwd.getpwnam("systemd-resolve").pw_uid
    directory(resolved.parent)
    st = resolved.lstat()
    need(st.st_uid == uid and stat.S_ISDIR(st.st_mode) and not st.st_mode & 0o022,
         "unsafe resolver directory")
    files = [str(real).encode()]
    for name in ("stub-resolv.conf", "resolv.conf"):
        path = resolved / name
        st = path.lstat()
        need(st.st_uid == uid and stat.S_ISREG(st.st_mode) and not st.st_mode & 0o022 and
             st.st_nlink == 1 and st.st_size < 65536, "unsafe resolver metadata")
        files.append(path.read_bytes())
    return checksum(b"\0".join(files))


def snapshot():
    need(os.geteuid() == 0, "local root observation required")
    need(not {"NB_FWMARK_BASE", "NB_NFTABLES_TABLE"}.intersection(os.environ), "unsupported environment override")
    tools = {name: checksum(root_bytes(Path(file))) for name, file in TOOLS.items()}
    namespace = Path("/proc/self/ns/net").stat().st_ino
    need(namespace == Path("/proc/1/ns/net").stat().st_ino, "standalone namespace unsupported")
    sockets = listeners(run("ss", "-H", "-lntupe"), namespace)
    kernel = {}
    for version in ("-4", "-6"):
        for args in (("rule", "show"), ("route", "show", "table", "all"), ("address", "show")):
            rows = json.loads(run("ip", "-j", "-N", version, *args))
            kernel[version + args[0]] = sorted(stable(rows), key=encode)
    tables = json.loads(run("nft", "-j", "list", "tables"))["nftables"]
    owners = sorted((row["table"]["family"], row["table"]["name"]) for row in tables if "table" in row)
    return dict(machine=root_bytes(Path("/etc/machine-id")).decode().strip(),
                namespace=namespace, interfaces=sorted(os.listdir("/sys/class/net")),
                kernel=kernel, sockets=sockets, firewallTables=owners, tools=tools,
                resolverSHA256=resolver_hash())


def measure(paths):
    for r in paths:
        family = "-6" if ":" in r["destination"] else "-4"
        rows = json.loads(run("ip", "-j", "-N", family, "route", "get", r["destination"],
                              "from", r["source"], "mark", str(r["mark"]),
                              "ipproto", r["protocol"], "dport", str(r["port"])))
        need(len(rows) == 1 and rows[0].get("dev") == r["interface"] and
             int(rows[0].get("table", 254)) == r["table"] and
             rows[0].get("gateway", "") == r["next_hop"], "route or next hop changed")


def project(plan, raw, intent):
    shape(intent, "arm operation sequence state applicationGeneration tunnel tenantNetworks paths "
                  "coldSHA256 runningSHA256 refreshSHA256")
    need(intent["arm"] in ("A", "B") and intent["state"] in ("disabled", "active"), "invalid local placement scope")
    positive(intent["sequence"])
    identity(intent["operation"])
    identity(intent["applicationGeneration"])
    for key in ("coldSHA256", "runningSHA256", "refreshSHA256"):
        digest(intent[key])
    group = plan["arms"][intent["arm"]]
    owner = group["netbranch"]
    need(intent["tunnel"] == "" or intent["tunnel"] in owner["interfaces"], "unallocated tunnel")
    need(intent["tunnel"] or all(row["owner"] != "netbranch" or row["role"] not in ("peer","routing-peer")
                               for row in group["sockets"]), "peer requires a local tunnel")
    effective = addresses(intent["tenantNetworks"])
    need(any(n.version == 4 for n in effective), "missing tenant")
    for n in effective:
        pool = POOLS[0 if n.version == 4 else 1]
        need(n.subnet_of(pool) and n.prefixlen == (16 if n.version == 4 else 64), "invalid tenant allocation")
    local = dict(owner, tables=[*owner["tables"], 254])
    routes(intent["paths"], local, [*POOLS, *addresses(owner["routes"])])
    need(all(p["interface"] != intent["tunnel"] and p["table"] != 0x1bd0 for p in intent["paths"]),
         "underlay route depends on tunnel")
    return {"contract": CONTRACT, "allocationSHA256": checksum(raw), "intent": intent,
            "pair": plan["pair"], "owner": plan["owner"], "revision": plan["revision"],
            "generation": plan["generation"], "notBefore": plan["not_before"], "expires": plan["expires"],
            "station": group["station_uuid"], "physical": group["physical"], "domain": owner,
            "sockets": [s for s in group["sockets"] if s["owner"] == "netbranch"],
            "firewallTables": ["netbranch", "netbranch_lease_" + checksum(intent["tunnel"].encode())[:24]] if intent["tunnel"] else []}


def compare(owner, inventory, phase):
    intent, domain = owner["intent"], owner["domain"]
    need(checksum(encode(inventory)) == intent[phase + "SHA256"], "runtime inventory drift")
    need(inventory["machine"] == domain["machine"] and inventory["namespace"] == domain["namespace"],
         "wrong machine or network namespace")
    tunnel = intent["tunnel"]
    if not tunnel or phase == "cold":
        need(not any(t == "netbranch" or t.startswith("netbranch_lease_") for _,t in inventory["firewallTables"]),
             "conflicting table owner")
        for family in ("-4", "-6"):
            for rule in inventory["kernel"][family+"rule"]:
                need(int(rule.get("priority",0)) not in domain["priorities"], "reserved rule already present")
                if "fwmark" in rule:
                    mark = int(str(rule["fwmark"]),0)
                    mask = int(str(rule.get("fwmask", "0xffffffff")),0)
                    need((mark ^ 0x1bd00) & mask & 0xffffff00, "reserved mark in use")
            for route in inventory["kernel"][family+"route"]:
                need(int(route.get("table",254)) not in domain["tables"], "reserved route table in use")
    if phase == "cold":
        for listener in inventory["sockets"]:
            for s in owner["sockets"]:
                if listener["protocol"] != s["protocol"] or not (s["first"] <= listener["port"] <= s["last"]):
                    continue
                a, b = addr(s["address"]), addr(listener["address"])
                need(not (s["dual"] or listener["dual"] or (a.version == b.version and
                     (a == b or a.is_unspecified or b.is_unspecified))), "planned socket occupied")
        need(intent["tunnel"] not in inventory["interfaces"] and
             not any(t in owner["firewallTables"] for _, t in inventory["firewallTables"]), "occupied tunnel or table")
        return
    need(set(domain["interfaces"]) <= set(inventory["interfaces"]), "missing approved interfaces")
    need(set(owner["firewallTables"]) <= {name for _, name in inventory["firewallTables"]}, "missing firewall")
    if tunnel:
        for family in ("-4", "-6"):
            priorities = {int(rule.get("priority",0)) for rule in inventory["kernel"][family+"rule"]}
            need({105, 110} <= priorities, "missing tunnel routing policy")
    for s in owner["sockets"]:
        matched = []
        for actual in inventory["sockets"]:
            if (actual["protocol"] == s["protocol"] and s["first"] <= actual["port"] <= s["last"] and
                actual["address"] == s["address"] and actual["dual"] == s["dual"] and actual["uid"] == s["uid"] and
                actual["interface"] in ("", s["interface"])):
                matched.append(actual["port"])
        need(len(set(matched)) == s["last"] - s["first"] + 1, "unconfirmed listener or port range")


def signed_plan():
    name = "allocation.toml"
    raw = read(CONFIG / name)
    plan = tomllib.loads(raw.decode("utf8"))
    validate(plan, int(time.time()))
    need(signed_file(name, plan["contract"]) == raw, "allocation changed while checking approvals")
    return plan, raw


def approved():
    plan, raw = signed_plan()
    record = signed_file("owner.json", CONTRACT)
    value = strict_json(record)
    need(encode(project(plan, raw, value["intent"])) == record, "local projection mismatch")
    return value


def receipt(owner):
    intent = owner["intent"]
    return {"ownerSHA256": checksum(encode(owner)), "allocationSHA256": owner["allocationSHA256"],
            "operation": intent["operation"], "sequence": intent["sequence"], "state": intent["state"],
            "generation": owner["generation"], "revision": owner["revision"]}


def transition(previous, new):
    if previous == new:
        return
    if previous is None:
        need(new["state"] == "disabled", "commission disabled placement first")
        return
    need(previous["sequence"] < new["sequence"] and previous["operation"] != new["operation"],
         "stale operation or conflicting readback")
    if previous["allocationSHA256"] == new["allocationSHA256"]:
        need(previous["state"] != new["state"], "unchanged placement state")
    else:
        need(previous["state"] == new["state"] == "disabled" and previous["revision"] < new["revision"] and
             previous["generation"] != new["generation"], "drain and renew placement before changing allocation")


def signed_observation(owner, latest, policy, seed):
    """Sign only a fresh result of the local commissioned observation."""
    shape(policy, "version arm deploymentID allocationSHA256 generation publicKey")
    need(positive(policy["version"]) == 1 and policy["arm"] in ("A", "B") and
         policy["arm"] == owner["intent"]["arm"] and owner["intent"]["state"] == "active" and
         identity(policy["generation"]) == owner["generation"], "wrong observation scope")
    shape(latest, "allocationSHA256 observedMS expiresMS healthy")
    need(latest["healthy"] is True and digest(policy["allocationSHA256"]) ==
         latest["allocationSHA256"] == owner["allocationSHA256"], "unapproved observation")
    now = time.time_ns() // 1_000_000
    start = positive(latest["observedMS"])
    stop = positive(latest["expiresMS"])
    need(owner["notBefore"] * 1000 <= start <= now < stop <= min(start+5000, owner["expires"]*1000),
         "observation expired")
    need(len(seed) == 32 and any(seed), "invalid observation key")
    key = Ed25519PrivateKey.from_private_bytes(seed)
    body = dict(latest, version=1, arm=policy["arm"], deploymentID=identity(policy["deploymentID"]))
    message = b"netbranch/site-observation/v1\x00" + encode(body)[:-1]
    sig = key.sign(message)
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(digest(policy["publicKey"]))).verify(sig, message)
    return dict(body, signature=sig.hex())


def export_observation(owner, latest):
    profile = CONFIG / "observation.json"
    if not profile.exists() and not profile.is_symlink():
        return
    policy = strict_json(read(profile))
    key = CONFIG / "observation.key"
    need(key.lstat().st_mode & 0o777 in (0o400, 0o600), "observation key permissions")
    signed = signed_observation(owner, latest, policy, read(key, 32))
    publish(STATE / (signed["arm"] + ".json"), signed)


def witness(owner, observed_ns, start_boot):
    now = time.time_ns() // 1_000_000
    observed = observed_ns // 1_000_000
    elapsed = (time.clock_gettime_ns(time.CLOCK_BOOTTIME) - start_boot) // 1_000_000
    expiry = min(observed + 5000, owner["expires"] * 1000)
    need(0 <= elapsed < 5000 and abs(now - observed - elapsed) < 250 and
         owner["notBefore"] * 1000 <= observed <= now < expiry, "stale or uncertain observation")
    return {"allocationSHA256": owner["allocationSHA256"], "observedMS": observed,
            "expiresMS": expiry, "healthy": True}


def observe(phase):
    import fcntl
    directory(LEDGER)
    with os.fdopen(os.open(LEDGER / "lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600), "r+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        wall = time.time_ns()
        boot = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        owner = approved()
        current = receipt(owner)
        ledger = LEDGER / "current"
        prior = strict_json(read(ledger)) if ledger.exists() else None
        if phase == "commission":
            transition(prior, current)
            if current["state"] == "active":
                compare(owner, snapshot(), "running")
                measure(owner["intent"]["paths"])
            else:
                unhealthy()
            need(owner == approved(), "approval changed during commissioning")
            publish(ledger, current)
            return current
        if phase == "cold":
            need(current["state"] == "disabled", "cold check requires disabled approval")
            compare(owner, snapshot(), "cold")
            return current
        need(current == prior and current["state"] == "active", "uncommissioned or disabled generation")
        compare(owner, snapshot(), phase)
        measure(owner["intent"]["paths"])
        need(owner == approved(), "approval changed during observation")
        result = witness(owner, wall, boot)
        export_observation(owner, result)
        publish(STATE / "current", result)
        return result


def unhealthy():
    for arm in ("A", "B"):
        (STATE / (arm + ".json")).unlink(missing_ok=True)
    now = time.time_ns() // 1_000_000
    publish(STATE / "current", {"allocationSHA256": "0"*64, "observedMS": now, "expiresMS": now, "healthy": False})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("inventory", "export", "commission", "cold", "running", "refresh", "watch", "receipt"))
    action = parser.parse_args().action
    os.umask(0o027)
    if action == "inventory":
        result = snapshot()
    elif action == "export":
        plan, raw = signed_plan()
        result = project(plan, raw, strict_json(read(CONFIG / "intent.json")))
    elif action == "receipt":
        result = strict_json(read(LEDGER / "current"))
    elif action == "watch":
        while True:
            observe("refresh")
            time.sleep(1)
    else:
        result = observe(action)
    sys.stdout.buffer.write(encode(result))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, TypeError, KeyError, AttributeError, OSError, subprocess.SubprocessError, InvalidSignature) as failure:
        if sys.argv[1:2] in (["running"], ["refresh"], ["watch"], ["commission"]):
            try:
                unhealthy()
            except (ValueError, OSError):
                pass  # A stale positive observation cannot survive its expiry.
        print("placement refused:", str(failure) if isinstance(failure, Refusal) else type(failure).__name__, file=sys.stderr)
        sys.exit(1)
