# stage05_management.py|tests/integration/guest/stage05_management.py|rev 0.1.0
# Copyright 2024-2027 Brian Verre, All Rights Reserved.

"""Provision and qualify two native Management replicas inside disposable guests."""

import argparse
import base64
import contextlib
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shutil
import socket
import subprocess
import time
from urllib.error import HTTPError
from urllib.request import Request

from mesh import GUEST_BRIDGE, TUNNEL, guest_ip, overlay_address, peer_network, ping_peer, start_peer
from stage01 import GEO_FIXTURES, GuestHTTP, LabError, authenticate, bootstrap_owner, checked_command, emit, product_diagnostic, ready, require_guest, require_tun
from stage03_lifecycle import ICU_SHA256, POSTGRES_SHA256
from stage04_signal import assert_role, put, stop_unit

WORK = Path("/run/netbird-ha-stage05")
PG_HOME = Path("/var/lib/netbird-ha-stage05")
PG_BIN = PG_HOME / "package/opt/postgresql/17-root/bin"
PG_USER = "netbirdpg"
PG_SERVICE = "netbird-stage05-postgres"
REDIS_SERVICE = "netbird-stage05-redis"
MANAGEMENT = "netbird-stage05-management"
DBS = {"main": "stage05_main", "auth": "stage05_auth", "events": "stage05_events"}
OWNER_STAGE = "stage05-management"
PORTS = ("management_port", "health_port", "metrics_port", "stun_port", "pg_port", "redis_port")
ARTIFACTS = ("combined", "client", "redis", "probe", "postgres", "icu", "credentials")
REDIS_SHA256 = "468ade8985c8d76b07759d9ca00f0224cef6b9caa3cfadfe0bdfbe15f70ede25"


def build_inputs(output):
    output.mkdir(mode=0o700)
    raw = {key: secrets.token_hex(24) for key in (*DBS, "redis", "relay")}
    for key in ("store_key", "cookie_key"):
        raw[key] = base64.b64encode(secrets.token_bytes(32)).decode()
    put(output / "shared.json", json.dumps(raw))


def load(path):
    cfg = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(cfg, dict) or cfg.keys() != set(PORTS + ARTIFACTS + ("left", "right")):
        raise LabError("Management fixture configuration fields are invalid")
    hosts = [ipaddress.IPv4Address(cfg[role]) for role in ("left", "right")]
    if len(set(hosts)) != 2 or any(not host.is_private or host.is_loopback for host in hosts):
        raise LabError("Management acceptance requires two distinct private guest addresses")
    ports = [cfg[field] for field in PORTS]
    if any(type(port) is not int or not 1024 <= port <= 65535 for port in ports) or len(set(ports)) != len(ports):
        raise LabError("Management fixture requires distinct reserved ports")
    root = path.resolve().parent
    for key in ARTIFACTS:
        item = (root / cfg[key]).resolve()
        if not item.is_relative_to(root):
            raise LabError("Management artifact escaped the staging tree")
        if not (item.is_dir() if key == "credentials" else item.is_file()):
            raise LabError(f"stage the Management fixture {key}")
        cfg[key] = item
    keyfile = cfg["credentials"] / "shared.json"
    if not keyfile.is_file() or keyfile.is_symlink() or keyfile.stat().st_mode & 0o077:
        raise LabError("stage the private Management credentials with mode 0600")
    cfg["secrets"] = json.loads(keyfile.read_text(encoding="ascii"))
    if set(cfg["secrets"]) != set((*DBS, "redis", "relay", "store_key", "cookie_key")):
        raise LabError("Management fixture credentials are incomplete")
    for key in (*DBS, "redis", "relay"):
        if len(cfg["secrets"][key]) != 48 or any(c not in "0123456789abcdef" for c in cfg["secrets"][key]):
            raise LabError("invalid synthetic database credential")
    cfg["root"], cfg["source"] = root, path.resolve()
    WORK.mkdir(mode=0o711, exist_ok=True)
    WORK.chmod(0o711)
    return cfg


def unit(unit_name, args, user=None, environment_file=None):
    subprocess.run(["systemctl", "reset-failed", unit_name], capture_output=True, timeout=5, check=False)
    commands = ["systemd-run", "--quiet", "--unit", unit_name, "--property=Type=exec",
                "--property=TimeoutStopSec=12s", "--property=RuntimeMaxSec=850s"]
    if user:
        commands.append(f"--uid={user}")
    if environment_file is not None:
        commands.append(f"--property=EnvironmentFile={environment_file}")
    checked_command([*commands, "--", *map(str, args)], f"start {unit_name}", timeout=18)


def retry(predicate, reason, seconds=28):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            result = predicate()
            if result:
                return result
        except (OSError, LabError):
            pass
        time.sleep(0.2)
    raise LabError(reason)


def digest(file, value):
    with file.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != value:
            raise LabError(f"wrong pinned fixture digest for {file.name}")


def as_pg(*args):
    return ["runuser", "-u", PG_USER, "--", "/usr/bin/env", f"LD_LIBRARY_PATH={PG_BIN.parent / 'lib'}",
            *map(str, args)]


def pg_args(cfg, database="postgres"):
    return [PG_BIN / "psql", "-X", "-qAt", "-v", "ON_ERROR_STOP=1", "-U", PG_USER,
            "-h", PG_HOME / "socket", "-p", cfg["pg_port"], "-d", database]


def sql(cfg, statement, database="postgres"):
    proc = subprocess.run(as_pg(*pg_args(cfg, database)), input=statement, text=True,
                          capture_output=True, timeout=12, check=False)
    if proc.returncode:
        raise LabError("Management PostgreSQL assertion query failed")
    return proc.stdout.strip()


def prepare_pg(cfg):
    for key, pin in (("icu", ICU_SHA256), ("postgres", POSTGRES_SHA256)):
        digest(cfg[key], pin)
    if subprocess.run(["dpkg-query", "-W", "libicu76"], capture_output=True, timeout=6, check=False).returncode:
        checked_command(["dpkg", "-i", str(cfg["icu"])], "install pinned PostgreSQL ICU runtime", timeout=42)
    checked_command(["useradd", "--system", "--no-create-home", "--shell", "/usr/sbin/nologin", PG_USER],
                    "create the disposable native PostgreSQL service identity", timeout=10)
    PG_HOME.mkdir(mode=0o755)
    PG_HOME.chmod(0o755)
    checked_command(["dpkg-deb", "-x", str(cfg["postgres"]), str(PG_HOME / "package")],
                    "extract pinned native PostgreSQL runtime", timeout=36)
    (PG_HOME / "package").chmod(0o755)
    identity = pwd.getpwnam(PG_USER).pw_uid
    for name in ("data", "socket"):
        child = PG_HOME / name
        child.mkdir(mode=0o700)
        os.chown(child, identity, -1)
    bootstrap_password = put(PG_HOME / "bootstrap", secrets.token_hex(32) + "\n")
    os.chown(bootstrap_password, identity, -1)
    try:
        checked_command(as_pg(PG_BIN / "initdb", "-D", PG_HOME / "data", f"--username={PG_USER}",
                              "--auth-local=peer", "--auth-host=scram-sha-256", "--no-locale",
                              "--encoding=UTF8", "--pwfile", bootstrap_password),
                        "initialize pinned PostgreSQL cluster", timeout=75)
    finally:
        bootstrap_password.unlink()
    with (PG_HOME / "data/pg_hba.conf").open("a", encoding="ascii") as access:
        for name in DBS.values():
            for role in ("left", "right"):
                access.write(f"\nhost {name} {name} {cfg[role]}/32 scram-sha-256\n")
    start_pg(cfg)
    for key, name in DBS.items():
        password = cfg["secrets"][key]
        sql(cfg, f"CREATE ROLE {name} LOGIN PASSWORD '{password}';\nCREATE DATABASE {name} OWNER {name};")
    if sql(cfg, "SHOW server_version_num;") != "170011":
        raise LabError("unexpected native PostgreSQL server release")
    check_pg_roles(cfg)


def check_pg_roles(cfg):
    path = put(WORK / "postgres-fixture.pgpass", "".join(
        f"{cfg['left']}:{cfg['pg_port']}:{name}:{name}:{cfg['secrets'][role]}\n"
        for role, name in DBS.items()
    ))
    for name in DBS.values():
        negotiated = checked_command([
            "/usr/bin/env", f"LD_LIBRARY_PATH={PG_BIN.parent / 'lib'}", f"PGPASSFILE={path}",
            str(PG_BIN / "psql"), "-XAtw", "-h", cfg["left"], "-p", str(cfg["pg_port"]),
            "-U", name, "-d", name, "-v", "ON_ERROR_STOP=1", "-c", "SELECT current_user",
        ], "authenticate fixture PostgreSQL role over the private NIC", timeout=8)
        if negotiated.strip().decode() != name:
            raise LabError("PostgreSQL TCP accepted an unexpected role")


def start_pg(cfg):
    loader = put(WORK / "postgres-loader.conf", f"LD_LIBRARY_PATH={PG_BIN.parent / 'lib'}\n")
    unit(PG_SERVICE, [PG_BIN / "postgres", "-D", PG_HOME / "data", "-h", cfg["left"], "-p", cfg["pg_port"],
                      "-k", PG_HOME / "socket"], user=PG_USER, environment_file=loader)
    retry(lambda: bool(sql(cfg, "SELECT 1;")), "native PostgreSQL readiness failed")


def redis_ready(host, port):
    with socket.create_connection((host, port), timeout=1):
        return True


def start_redis(cfg):
    digest(cfg["redis"], REDIS_SHA256)
    password = cfg["secrets"]["redis"]
    acl = put(WORK / "redis.acl", f"user default off\nuser stage05 on >{password} ~* &* +@all\n")
    file = put(WORK / "redis.conf", "\n".join((
        f"bind {cfg['left']}", f"port {cfg['redis_port']}", f"dir {WORK}",
        f"aclfile {acl}", 'save ""', "appendonly yes", "appendfsync always", "daemonize no", "protected-mode yes",
    )))
    unit(REDIS_SERVICE, [cfg["redis"], file])
    retry(lambda: redis_ready(cfg["left"], cfg["redis_port"]), "native Redis readiness failed", seconds=15)


def dsn(cfg, key):
    user = DBS[key]
    return (f"postgres://{user}:{cfg['secrets'][key]}@{cfg['left']}:{cfg['pg_port']}/{user}"
            "?sslmode=disable&connect_timeout=3")


def base(cfg, role):
    return f"http://{cfg[role]}:{cfg['management_port']}"


def stage_geo(cfg):
    output = WORK / "data"
    output.mkdir(mode=0o700, exist_ok=True)
    for name, pin in GEO_FIXTURES.items():
        source = cfg["root"] / "geo" / name
        digest(source, pin)
        shutil.copyfile(source, output / name)
    return output


def management_cmd(cfg, role, mode):
    db_refs = {key: str(put(WORK / f"{key}.dsn", dsn(cfg, key) + "\n")) for key in DBS}
    redis = f"redis://stage05:{cfg['secrets']['redis']}@{cfg['left']}:{cfg['redis_port']}/0"
    redis_ref = put(WORK / "redis.url", redis + "\n")
    settings = {
        "clusterID": "stage05-other-cluster" if mode == "bad" else "stage05-management",
        "postgresDSNFile": db_refs["main"], "eventPostgresDSNFile": db_refs["events"],
        "redisURLFile": str(redis_ref),
    }
    ha = put(WORK / "ha.yml", json.dumps(settings))
    issuer = base(cfg, "left")
    config = {"server": {
        "listenAddress": f":{cfg['management_port']}", "exposedAddress": issuer,
        "healthcheckAddress": f"{cfg[role]}:{cfg['health_port']}", "metricsPort": cfg["metrics_port"],
        "stunPorts": [cfg["stun_port"]], "logFile": "console", "logLevel": "warn",
        "dataDir": str(stage_geo(cfg)), "authSecret": cfg["secrets"]["relay"],
        "disableAnonymousMetrics": True, "disableGeoliteUpdate": True,
        "store": {"engine": "postgres", "encryptionKey": cfg["secrets"]["store_key"]},
        "authStore": {"engine": "postgres", "dsn": dsn(cfg, "auth")},
        "activityStore": {"engine": "postgres"},
        "auth": {"issuer": issuer + "/oauth2", "dashboardRedirectURIs": [issuer + "/nb-auth"],
                 "sessionCookieEncryptionKey": cfg["secrets"]["cookie_key"]},
        "managementHAConfigFile": str(ha),
    }}
    if mode == "preflight":
        config["server"].pop("managementHAConfigFile")
        config["server"]["store"]["dsn"] = dsn(cfg, "main")
        config["server"]["activityStore"]["dsn"] = dsn(cfg, "events")
    if role == "right":
        config["server"]["signalUri"] = issuer
    return [str(cfg["combined"]), "--config", str(put(WORK / "combined.yml", json.dumps(config)))]


def start_management(cfg, role, mode="normal"):
    unit(MANAGEMENT, management_cmd(cfg, role, mode))
    http = GuestHTTP(base(cfg, role))
    try:
        retry(lambda: isinstance(http.json("/api/instance", "Management instance status").get("setup_required"), bool),
              f"{role} Management readiness expired", seconds=45)
    except LabError as err:
        status = subprocess.run(["systemctl", "is-active", MANAGEMENT], capture_output=True, timeout=6,
                                check=False).stdout.strip()
        if status == b"active":
            raise LabError(f"{err} (active_without_api)") from err
        diagnostic = subprocess.run(["journalctl", "-u", MANAGEMENT, "--no-pager", "-o", "cat", "-n", "40"],
                                    capture_output=True, timeout=8, check=False).stdout
        labels = (
            (b"deployment mismatch for cluster", "deployment_fingerprint"),
            (b"redis authority marker", "redis_authority_marker"),
            (b"could not reach the shared redis", "redis_connection"),
            (b"postgresql startup lock", "postgres_startup_lock"),
            (b"postgresql authority", "postgres_authority"),
            (b"identity store", "postgres_identity_store"),
            (b"activity store", "postgres_activity_store"),
            (b"access log", "access_log_startup"),
            (b"management ha", "management_ha_bootstrap"),
        )
        label = next((category for marker, category in labels if marker in diagnostic.lower()), None)
        if label is None:
            private = put(WORK / "startup-diagnostic.log", diagnostic.decode(errors="replace"))
            label = product_diagnostic(private)
            private.unlink()
        raise LabError(f"{err} ({label})") from err


def bad_start(cfg):
    proc = subprocess.run(management_cmd(cfg, "right", "bad"), capture_output=True, timeout=28, check=False)
    if proc.returncode == 0 or redis_ready_caught(cfg["right"], cfg["management_port"]):
        raise LabError("wrong Management database cluster left an active listener")
    if b"deployment mismatch for cluster" not in (proc.stdout + proc.stderr).lower():
        raise LabError("wrong Management database did not report a cluster mismatch")


def redis_ready_caught(host, port):
    try:
        return redis_ready(host, port)
    except OSError:
        return False


def peer_control(cfg, operation):
    process = subprocess.run([
        "ssh", "-n", "-T", "-F", "/dev/null", "-i", "/home/netbirdlab/.ssh/fixture-peer-key",
        "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", "IdentityAgent=none",
        "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=/home/netbirdlab/.ssh/fixture-peer-known-hosts",
        "-o", "GlobalKnownHostsFile=/dev/null", "-o", "ConnectTimeout=4",
        f"netbirdlab@{cfg['right']}", operation,
    ], capture_output=True, text=True, timeout=65, check=False)
    if process.returncode:
        labels = re.findall(r"right Management readiness expired \(([a-z_]+)\)", process.stdout)
        symptom = f" ({labels[-1]})" if labels else ""
        raise LabError(f"secondary Management {operation} failed with exit {process.returncode}{symptom}")


def remote_control(cfg, operation):
    assert_role(cfg, "right")
    if operation in ("start", "preflight"):
        guest_ip("route", "replace", "192.0.2.0/24", "via", cfg["left"])
        start_management(cfg, "right", "preflight" if operation == "preflight" else "normal")
    elif operation == "stop":
        stop_unit(MANAGEMENT)
    elif operation == "bad":
        bad_start(cfg)
    else:
        raise LabError("unknown secondary Management fixture action")


def local_control(cfg, operation):
    assert_role(cfg, "left")
    commands = {
        "pg-stop": lambda: stop_unit(PG_SERVICE), "pg-start": lambda: start_pg(cfg),
        "redis-stop": lambda: stop_unit(REDIS_SERVICE), "redis-start": lambda: start_redis(cfg),
        "management-stop": lambda: stop_unit(MANAGEMENT), "management-start": lambda: start_management(cfg, "left"),
    }
    if operation not in commands:
        raise LabError("unknown local Management fixture action")
    commands[operation]()


def policy(http, token):
    status, _, payload = http.call("/api/policies", token=token)
    if status != 200:
        raise LabError("list default Management policy")
    result = [item for item in json.loads(payload) if item.get("name") == "Default"]
    if len(result) != 1 or not result[0].get("id"):
        raise LabError("Management did not provide its default policy")
    return result[0]


def set_default_policy(http, token, enabled):
    item = policy(http, token)
    item["enabled"] = enabled
    for rule in item["rules"]:
        for field in ("sources", "destinations"):
            if rule.get(field):
                rule[field] = [group["id"] for group in rule[field]]
    route = f"/api/policies/{item['id']}"
    try:
        with http.opener.open(Request(http.local_url(route), method="PUT", data=json.dumps(item).encode(),
                                     headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"}),
                              timeout=10) as resp:
            result = json.load(resp)
    except HTTPError as exc:
        raise LabError(f"default policy write returned HTTP {exc.code}") from exc
    if result.get("enabled") is not enabled:
        raise LabError("default policy write did not persist its desired value")
    return item["id"]


def denied_ping(namespace, destination):
    proc = subprocess.run(["ip", "netns", "exec", namespace, "ping", "-n", "-c", "1", "-W", "1", destination],
                          stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                          timeout=4, check=False)
    return proc.returncode in (1, 2)


def dataplane(cfg, owner_token):
    require_tun()
    original = checked_command(["sysctl", "-n", "net.ipv4.ip_forward"], "read guest forwarding state").strip()
    checked_command(["sysctl", "-q", "-w", "net.ipv4.ip_forward=1"], "enable guest forwarding")
    try:
        with peer_network() as namespaces, contextlib.ExitStack() as stack:
            peers = []
            addresses = []
            for role, namespace in zip(("left", "right"), namespaces, strict=True):
                for destination in (cfg["left"], cfg["right"]):
                    guest_ip("-n", namespace, "route", "add", destination, "via", GUEST_BRIDGE)
                host = f"stage05-data-{role}"
                http = GuestHTTP(base(cfg, role))
                peer = stack.enter_context(start_peer(WORK / host, namespace, str(cfg["client"]), http, owner_token,
                                                      host, False, enforce_firewall=True))
                peers.append(peer)
                addresses.append(ready("Management and Signal peer sync", 35, lambda: overlay_address(peer[0]),
                                       peer[1], peer[2]))
            for index, namespace in enumerate(namespaces):
                ping_peer(namespace, peers[index][0], addresses[1 - index], peers[index], "P2P")
            primary = GuestHTTP(base(cfg, "left"))
            set_default_policy(primary, owner_token, False)
            for index, namespace in enumerate(namespaces):
                retry(lambda: denied_ping(namespace, addresses[1 - index]), "removed peer policy still permits traffic",
                      seconds=35)
            for index, namespace in enumerate(namespaces):
                if overlay_address(peers[index][0]) != addresses[index] or not denied_ping(namespace, addresses[1 - index]):
                    raise LabError(f"blocked {TUNNEL} traffic returned or its connected peer lost identity")
            set_default_policy(primary, owner_token, True)
            for index, namespace in enumerate(namespaces):
                ping_peer(namespace, peers[index][0], addresses[1 - index], peers[index], "P2P")
            emit("management_live_policy_dataplane", "PASS", two_management_endpoints=True,
                 policy_firewall_enabled=True, allowed_denied_reallowed=True, transport="P2P")
    finally:
        checked_command(["sysctl", "-q", "-w", f"net.ipv4.ip_forward={original.decode()}"],
                        "restore guest forwarding")


def run_probe(cfg, token):
    spec = put(WORK / "probe.json", json.dumps({
        "left": base(cfg, "left"), "right": base(cfg, "right"), "right_ip": cfg["right"],
        "token_file": str(put(WORK / "probe.token", token)),
        "postgres_dsn_file": str(WORK / "main.dsn"),
        "script": str(Path(__file__).resolve()), "fixture": str(cfg["source"]),
    }))
    test = subprocess.run([str(cfg["probe"]), "-test.v", "-test.timeout=215s", "-fixture", str(spec)],
                          capture_output=True, text=True, timeout=225, check=False)
    for line in test.stdout.splitlines():
        if line.startswith("CASE_PASS "):
            emit(line.split(" ", 1)[1], "PASS")
    if test.returncode or "--- PASS: TestManagementPair " not in test.stdout:
        loc = sorted(set(re.findall(r"management_ha_test\.go:\d+", test.stdout + test.stderr)))
        raise LabError(f"Management encrypted probe exited {test.returncode} at {', '.join(loc) or 'unknown assertion'}")


def qualify(cfg, preflight=False):
    assert_role(cfg, "left")
    try:
        prepare_pg(cfg)
        start_redis(cfg)
        emit("management_pinned_native_datastores", "PASS", postgresql="17.11", redis="8.12.2")
        start_management(cfg, "left", "preflight" if preflight else "normal")
        http = GuestHTTP(base(cfg, "left"))
        callback = http.base + "/nb-auth"
        discovery = http.json("/oauth2/.well-known/openid-configuration", "shared OIDC discovery")
        email, password, owner, token = bootstrap_owner(http, discovery, callback, OWNER_STAGE)
        if not preflight:
            peer_control(cfg, "bad")
            emit("management_startup_cluster_mismatch_rejected", "PASS")
        peer_control(cfg, "preflight" if preflight else "start")
        if GuestHTTP(base(cfg, "right")).json("/api/users/current", "second replica owner", token=token).get("id") != owner:
            raise LabError("owner identity did not travel across replicas")
        if sql(cfg, "SELECT to_regclass('public.password') IS NOT NULL AND to_regclass('public.peers') IS NULL;",
               DBS["auth"]) != "t" or sql(
                   cfg, "SELECT to_regclass('public.events') IS NOT NULL AND to_regclass('public.peers') IS NULL;",
                   DBS["events"]) != "t":
            raise LabError("Management authentication and event database stores are not isolated")
        emit("management_shared_auth_and_store_isolation", "PASS")
        dataplane(cfg, token)
        if not preflight:
            run_probe(cfg, token)
        new_token = authenticate(http, discovery, callback, email, password)
        if GuestHTTP(base(cfg, "right")).json("/api/users/current", "owner after dependency recovery",
                                            token=new_token).get("id") != owner:
            raise LabError("recovery did not retain the native PostgreSQL owner")
        emit("management_fresh_oidc_after_recovery", "PASS")
    finally:
        try:
            peer_control(cfg, "stop")
        finally:
            try:
                stop_unit(MANAGEMENT)
            finally:
                try:
                    stop_unit(REDIS_SERVICE)
                finally:
                    stop_unit(PG_SERVICE)
    emit("management_two_guest_cleanup", "PASS")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path)
    parser.add_argument("action", choices=("build-inputs", "remote-control", "local-control", "qualify", "preflight"))
    parser.add_argument("argument", nargs="?")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        if args.action == "build-inputs":
            if not args.argument:
                raise LabError("provide a new fixture credential directory")
            build_inputs(Path(args.argument))
            return 0
        require_guest()
        if args.config is None:
            raise LabError("provide the staged Management configuration")
        cfg = load(args.config)
        if args.action == "remote-control":
            remote_control(cfg, args.argument)
        elif args.action == "local-control":
            local_control(cfg, args.argument)
        else:
            qualify(cfg, preflight=args.action == "preflight")
    except LabError as err:
        emit("stage05_management_fixture", "FAIL", reason=str(err))
        return 1
    except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as err:
        emit("stage05_management_fixture", "FAIL", reason=f"fixture error ({type(err).__name__})")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
