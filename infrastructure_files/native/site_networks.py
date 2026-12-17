# site_networks.py|infrastructure_files/native/site_networks.py|rev 4.2.0
# SPDX-License-Identifier: BSD-3-Clause
"""Read an enrolled set of Management overlays. Publish one signed inventory."""
import argparse
import base64
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time
import uuid

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

DOMAIN = b"netbranch/site-networks\0"
KIND = "netbranch.site-networks"
LIMIT = 160 * 1024
MAXINT = (1 << 53) - 1
SLUG = r"[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?"
ACCOUNT = r"[A-Za-z0-9_-]{1,128}"
PGNAME = r"[a-z_][a-z0-9_]{0,62}"
PIN = r"[0-9a-f]{64}"
DNS = r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}"
V4 = tuple(map(ipaddress.ip_network, ("100.64.0.0/10", "10.0.0.0/8",
                                      "172.16.0.0/12", "192.168.0.0/16")))
V6 = ipaddress.ip_network("fd00::/8")


def require(condition, message="invalid inventory"):
    if not condition:
        raise ValueError(message)


def exact(obj, fields):
    require(type(obj) is dict and obj.keys() == set(fields.split()))


def integer(number, low, high):
    return type(number) is int and low <= number <= high


def checked(pattern, value):
    require(type(value) is str and re.fullmatch(pattern, value))
    return value


def identifier(value):
    require(type(value) is str and str(uuid.UUID(value)) == value and uuid.UUID(value).int)
    return value


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs))
    return result


def decode(data):
    return json.loads(data, object_pairs_hook=unique, parse_constant=lambda _: require(False))


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def path_for(name, *, destination=False):
    p = Path(name)
    require(str(p) == name and name.startswith("/") and not name.startswith("//")
            and ".." not in p.parts and p.name and re.fullmatch(r"[\w./-]+", name, re.ASCII))
    for parent in p.parents:
        info = parent.lstat()
        owner = os.geteuid() if destination and parent == p.parent else 0
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == owner and not info.st_mode & 0o022,
                "untrusted directory")
    return p


def read_file(name, limit, *, private=False, destination=False):
    p = path_for(name, destination=destination)
    with os.fdopen(os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as fp:
        info = os.fstat(fp.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= limit)
        require(info.st_uid == (os.geteuid() if private or destination else 0))
        require(stat.S_IMODE(info.st_mode) in ((0o400, 0o600) if private else
                                               (0o400, 0o440, 0o444, 0o600, 0o640, 0o644)))
        data = fp.read(limit + 1)
        def identity(st):
            return st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns
        require(len(data) == info.st_size and
                identity(info) == identity(os.fstat(fp.fileno())) == identity(p.lstat()),
                "file changed during observation")
        return data


def connection(profile):
    keys = "host port database user"
    require(type(profile) is dict and isinstance(profile.get("host"), str))
    local = profile["host"] == "/run/postgresql"
    exact(profile, keys if local else keys + " caFile passFile")
    host = profile["host"]
    require(integer(profile["port"], 1, 65535))
    user = checked(PGNAME, profile["user"])
    database = checked(PGNAME, profile["database"])
    if local:
        trust = "requirepeer=postgres sslmode=disable"
    else:
        require(len(host) <= 253)
        checked(DNS, host)
        read_file(profile["caFile"], 65536)
        read_file(profile["passFile"], 65536, private=True)
        trust = ("sslmode=verify-full ssl_min_protocol_version=TLSv1.3 "
                 "require_auth=scram-sha-256 channel_binding=require "
                 f"sslrootcert={profile['caFile']} passfile={profile['passFile']}")
    return (f"host={host} port={profile['port']} dbname={database} user={user} {trust} "
            "gssencmode=disable connect_timeout=4 application_name=site_networks "
            "options='-c default_transaction_read_only=on -c statement_timeout=3000 "
            "-c lock_timeout=500 -c search_path=pg_catalog'")


def prefix(value, family):
    # GORM's network_net and network_net_v6 serialize Go net.IPNet.
    exact(value, "IP Mask")
    checked(r"[a-f0-9:.]{2,39}", value["IP"])
    mask = base64.b64decode(value["Mask"], validate=True)
    require(len(mask) == (4 if family == 4 else 16))
    bits = int.from_bytes(mask, "big").bit_count()
    network = ipaddress.ip_network(f"{value['IP']}/{bits}", strict=True)
    require(network.version == family and str(network.network_address) == value["IP"])
    require(base64.b64encode(network.netmask.packed).decode("ascii") == value["Mask"])
    if family == 4:
        require(bits <= 30 and any(network.subnet_of(pool) for pool in V4))
    else:
        require(48 <= bits <= 120 and network.subnet_of(V6))
    return str(network)


def observe(source):
    exact(source, "deploymentID organizationID tenant accountID configSHA256 connection locations")
    account = checked(ACCOUNT, source["accountID"])
    ident = dict(accountID=account, deploymentID=identifier(source["deploymentID"]),
                 organizationID=identifier(source["organizationID"]), tenant=checked(SLUG, source["tenant"]))
    pin = checked(PIN, source["configSHA256"])
    require(int(pin, 16))
    # The sole interpolation is an ASCII identifier allowing no SQL punctuation.
    sql = f"""BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SELECT json_build_object('accountID',a.id,'deploymentID',d.deployment_id,
  'organizationID',d.organization_id,'tenant',s.tenant,'configSHA256',d.config_digest,
  'serial',a.network_serial,'v4',a.network_net::json,'v6',a.network_net_v6::json)
FROM public.accounts a CROSS JOIN public.authority_site s CROSS JOIN public.authority_deployment d
JOIN pg_catalog.pg_roles r ON r.rolname=current_user
WHERE s.singleton AND s.version=2 AND d.id AND d.active AND a.id='{account}'
  AND NOT pg_is_in_recovery() AND current_setting('transaction_read_only')='on'
  AND NOT (r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR r.rolbypassrls)
  AND NOT EXISTS (
    SELECT 1 FROM (VALUES ('public.accounts'), ('public.authority_site'),
      ('public.authority_deployment')) AS relations(name)
    WHERE has_any_column_privilege(current_user, name, 'UPDATE,INSERT')
       OR has_table_privilege(current_user, name, 'DELETE,TRUNCATE'))
LIMIT 2;
COMMIT;"""
    # Passfile contents and query output never go on the command line or into diagnostics.
    result = subprocess.run(["/usr/bin/psql", "-XqAtw", "-v", "ON_ERROR_STOP=1",
                             "-d", connection(source["connection"])],
                            input=sql.encode("ascii"), stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, env={"LC_ALL": "C", "HOME": "/nonexistent"},
                            cwd="/", timeout=9, check=False)
    require(result.returncode == 0 and 0 < len(result.stdout) <= 4096, "source unavailable")
    row = decode(result.stdout)
    exact(row, "deploymentID organizationID tenant accountID configSHA256 serial v4 v6")
    require(all(row[k] == v for k, v in ident.items()) and row["configSHA256"] == pin,
            "deployment binding mismatch")
    require(integer(row["serial"], 0, MAXINT))
    return {**ident, "serial": row["serial"], "networks": [prefix(row["v4"], 4), prefix(row["v6"], 6)]}


def collect(sources, deadline):
    require(type(sources) is list and 1 <= len(sources) <= 256)
    sites, overlays, origins, deployments = {}, [], set(), {}
    for source in sources:
        require(time.monotonic() < deadline, "observation budget exhausted")
        fact = observe(source)
        origin = fact["deploymentID"], fact["accountID"]
        require(origin not in origins, "duplicate source")
        origins.add(origin)
        identity = fact["organizationID"], fact["tenant"], source["configSHA256"]
        require(deployments.setdefault(fact["deploymentID"], identity) == identity,
                "inconsistent deployment")
        for item in map(ipaddress.ip_network, fact["networks"]):
            require(not any(item.overlaps(other) for other in overlays if item.version == other.version),
                    "overlapping source networks")
            overlays.append(item)
        names = source["locations"]
        require(type(names) is list and 1 <= len(names) <= 256 - len(sites))
        for slug in names:
            checked(SLUG, slug)
            require(slug not in sites, "duplicate site")
            sites[slug] = dict(site=slug, **fact)
    return [sites[name] for name in sorted(sites)]


def predecessor(cfg, dest, signer):
    try:
        old = read_file(str(dest), LIMIT, destination=True)
    except FileNotFoundError:
        require(cfg["revision"] == 1 and cfg["previousSHA256"] is None, "missing predecessor")
        return {}
    require(digest(old) == checked(PIN, cfg["previousSHA256"]), "wrong predecessor")
    doc = decode(old)
    exact(doc, "payload signature")
    payload = doc["payload"]
    require(old == canonical(doc) + b"\n" and payload["kind"] == KIND)
    signer.public_key().verify(bytes.fromhex(checked(r"[0-9a-f]{128}", doc["signature"])),
                               DOMAIN + canonical(payload))
    require(payload["revision"] + 1 == cfg["revision"] and payload["issued"] <= int(time.time()))
    return {item["site"]: item for item in payload["sites"]}


def publish(config):
    require(os.geteuid() != 0, "use a dedicated unprivileged exporter")
    profile = read_file(config, 262144)
    cfg = decode(profile)
    exact(cfg, "revision previousSHA256 lifetimeSeconds keyFile destination sources")
    require(integer(cfg["revision"], 1, MAXINT) and integer(cfg["lifetimeSeconds"], 30, 3600))
    dest = path_for(cfg["destination"], destination=True)
    seed = read_file(cfg["keyFile"], 32, private=True)
    require(any(seed))
    signer = Ed25519PrivateKey.from_private_bytes(seed)
    directory = os.open(dest.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
        previous = predecessor(cfg, dest, signer)
        started = time.monotonic()
        issued = int(time.time())
        budget = min(cfg["lifetimeSeconds"] / 2, 60)
        sites = collect(cfg["sources"], started + budget)
        current = {s["site"]: s for s in sites}
        for name, old in previous.items():
            require(name in current, "site missing")
            new = current[name]
            require(old["serial"] <= new["serial"] and dict(old, serial=new["serial"]) == new,
                    "site changed or serial regressed")
        expires = issued + cfg["lifetimeSeconds"]
        elapsed = time.monotonic() - started
        require(elapsed < budget
                and abs(time.time() - issued - elapsed) < 2
                and read_file(config, 262144) == profile
                and read_file(cfg["keyFile"], 32, private=True) == seed,
                "stale or changed observation")
        payload = dict(kind=KIND, revision=cfg["revision"], issued=issued, expires=expires, sites=sites)
        data = canonical(dict(payload=payload, signature=signer.sign(DOMAIN + canonical(payload)).hex())) + b"\n"
        require(len(data) <= LIMIT)
        with tempfile.NamedTemporaryFile(dir=dest.parent, delete=False) as f:
            tmp = Path(f.name)
            try:
                os.fchmod(f.fileno(), 0o640)
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
                require(int(time.time()) < expires)
                os.replace(tmp, dest)
                os.fsync(directory)
            finally:
                tmp.unlink(missing_ok=True)
        return len(sites), digest(data)
    finally:
        os.close(directory)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True)
    try:
        count, sha = publish(parser.parse_args().config)
    except (ValueError, TypeError, KeyError, OSError, RecursionError, InvalidSignature, subprocess.TimeoutExpired):
        print("Site inventory publication unconfirmed. Verify enrollment, primary, floor and output digest.",
              file=sys.stderr)
        return 1
    print(f"Sites {count} SHA256 {sha}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
