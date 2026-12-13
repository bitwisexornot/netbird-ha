# services.py|infrastructure_files/native/services.py|rev 1.0.0
# Copyright 2024-2027 Brian Verre, All Rights Reserved.
"""Prepare pinned native systemd services and provision local PostgreSQL."""

import argparse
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
import ssl
import stat
import subprocess
import sys
import tempfile

from activation import InstallerError, PENDING, locked_root


PG_PACKAGE = "postgresql-17-root"
PG_PACKAGE_VERSION = "17.11-1+root1.0.0"
PG_BINARY_VERSION = "17.11-root1.0.0"
PG_SHA256 = "50f0d04cad968f16506be802a4d0f958b002bcfb14b997e1b596eccee900c408"
PG_SOURCE_ROOT = Path("opt/postgresql/17-root")
PG_COPYRIGHT = Path("usr/share/doc/postgresql-17-root/copyright")
PG_USER = "nbha-postgres"
PG_UNIT = "netbird-ha-postgresql.service"
PG_SOCKET = Path("/run/netbird-ha-postgresql")
SERVICE_USER = "nbha-server"
UNIT_DIR = Path("/etc/systemd/system")
TEMPLATES = Path(__file__).resolve().parent / "systemd"
DATABASE_ROLES = {
    "netbird": "netbird_main",
    "netbird_auth": "netbird_auth",
    "netbird_events": "netbird_events",
}
UNITS = {
    "netbird": ("server", SERVICE_USER, "NetBird HA Server", "netbird-server", "--config", True),
    "redis": ("redis", "nbha-redis", "NetBird HA Redis", "redis-server", "", False),
    "coturn": ("coturn", "nbha-coturn", "NetBird HA TURN", "turnserver", "-c", True),
    "traefik": ("traefik", "nbha-traefik", "NetBird HA Traefik", "traefik", "--configFile=", True),
}
PATH_PATTERN = re.compile(r"/[a-zA-Z0-9_.+/-]+\Z")
SECRET_PATTERN = re.compile(r"[0-9a-f]{64}\Z")
NATIVE_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8"}


class ServiceError(Exception):
    """Return an operator-safe diagnostic."""


def parse_json(raw, label):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ServiceError(f"duplicate {label} member")
            result[key] = value
        return result

    try:
        value = json.loads(raw, object_pairs_hook=unique)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise ServiceError(f"invalid {label}") from exc
    if not isinstance(value, dict):
        raise ServiceError(f"{label} must be an object")
    return value


def checked_path(text):
    if not isinstance(text, str) or not PATH_PATTERN.fullmatch(text):
        raise ServiceError("service paths must be absolute paths with simple characters")
    path = Path(text)
    if path == Path("/") or str(path) != text or ".." in path.parts:
        raise ServiceError("service path must be normalized")
    return path


def check_parents(path):
    for parent in reversed(path.parents):
        try:
            info = parent.lstat()
        except FileNotFoundError:
            continue
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ServiceError(f"unsafe parent for service path {path}")


def protected_read(path, limit=1024 * 1024, *, private=True):
    check_parents(path)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as file:
            info = os.fstat(file.fileno())
            unsafe = 0o077 if private else 0o022
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                    or info.st_nlink != 1 or info.st_mode & (unsafe | 0o7000)):
                raise ServiceError("service input must be a protected root-owned regular file")
            raw = file.read(limit + 1)
    except OSError as exc:
        raise ServiceError("cannot read protected service input") from exc
    if not raw or len(raw) > limit:
        raise ServiceError("service input is empty or exceeds its size limit")
    return raw


def private_read(path, limit=1024 * 1024):
    return protected_read(path, limit)


def verify_directory(path, mode, uid=0, gid=0, create=True):
    if create:
        try:
            path.mkdir(mode=mode)
            os.chown(path, uid, gid)
            path.chmod(mode)
        except FileExistsError:
            pass
    info = path.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or (info.st_uid, info.st_gid) != (uid, gid)
        or stat.S_IMODE(info.st_mode) != mode
    ):
        raise ServiceError(f"unexpected ownership or mode for directory {path}")


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def publish(path, payload, mode, uid=0, gid=0):
    if path.exists() or path.is_symlink():
        info = path.lstat()
        if (
            not stat.S_ISREG(info.st_mode)
            or (info.st_uid, info.st_gid) != (uid, gid)
            or stat.S_IMODE(info.st_mode) != mode
        ):
            raise ServiceError(f"unexpected ownership or mode for {path}")
        if path.read_bytes() == payload:
            return False
    fd, name = tempfile.mkstemp(prefix=f".{path.name}-", dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(fd, "wb") as file:
            os.fchown(file.fileno(), uid, gid)
            os.fchmod(file.fileno(), mode)
            file.write(payload)
            file.flush()
            os.fsync(file.fileno())
        os.replace(temporary, path)
        sync_dir(path.parent)
    finally:
        temporary.unlink(missing_ok=True)
    return True


def checked_command(command, label, timeout=30, stdin=None):
    try:
        return subprocess.run(
            [str(item) for item in command],
            input=stdin,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=NATIVE_ENV,
            timeout=timeout,
            check=True,
        ).stdout
    except subprocess.TimeoutExpired as exc:
        raise ServiceError(f"{label} timed out") from exc
    except (OSError, subprocess.CalledProcessError) as exc:
        raise ServiceError(f"{label} failed") from exc


def get_user(name):
    try:
        user = pwd.getpwnam(name)
    except KeyError:
        checked_command(
            ["useradd", "--system", "--user-group", "--no-create-home",
             "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", name],
            f"create service account {name}",
        )
        user = pwd.getpwnam(name)
    if user.pw_uid == 0 or user.pw_gid == 0 or user.pw_shell not in ("/usr/sbin/nologin", "/sbin/nologin"):
        raise ServiceError(f"service account {name} must be unprivileged with a non-login shell")
    return user


def managed_edge_files(root, profile):
    try:
        import edge
    except ModuleNotFoundError as exc:
        raise ServiceError("the native edge renderer must accompany services.py") from exc
    try:
        files = edge.render_config(profile, root / "service-config")
    except edge.EdgeError as exc:
        raise ServiceError(str(exc)) from exc
    certificate = protected_read(checked_path(profile["tls"]["certificate"]), private=False)
    key = private_read(checked_path(profile["tls"]["key"]))
    hostname = profile["hostname"]
    match = checked_command(
        ["/usr/bin/openssl", "x509", "-noout", "-checkhost", hostname],
        "validate native edge certificate hostname", stdin=certificate,
    )
    if match.strip() != f"Hostname {hostname} does match certificate".encode("ascii"):
        raise ServiceError("native edge certificate must cover the configured hostname")
    checked_command(
        ["/usr/bin/openssl", "x509", "-noout", "-checkend", "0"],
        "validate native edge certificate expiration", stdin=certificate,
    )
    bundle = certificate.rstrip() + b"\n" + key.rstrip() + b"\n"
    # Parse the exact definitive payload before creating unit files. One
    # managed bundle lets rotation replace the cert and key in a single rename.
    try:
        with tempfile.TemporaryFile() as pem:
            pem.write(bundle)
            pem.flush()
            ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(
                f"/proc/self/fd/{pem.fileno()}", password=lambda: b"",
            )
    except (OSError, ValueError) as exc:
        raise ServiceError("native edge certificate and key must be a matching unencrypted PEM pair") from exc
    files[edge.TLS_FILE] = bundle
    return files


def load_profile(path):
    profile = parse_json(private_read(checked_path(path)), "service profile")
    if not set(profile) <= {"schema", "install_root", "services", "postgresql", "edge"} or type(profile.get("schema")) is not int or profile["schema"] != 1:
        raise ServiceError("service profile requires schema 1 and only recognized settings")

    root = checked_path(profile.get("install_root"))
    check_parents(root)
    verify_directory(root, 0o755, create=False)

    services = profile.get("services", {})
    if not isinstance(services, dict) or not set(services) <= UNITS.keys():
        raise ServiceError("services must be a map of supported service names to configuration files")
    if "traefik" in services:
        raise ServiceError("configure Traefik through the checked edge settings")
    configs = {name: {f"{name}.conf": private_read(checked_path(path))} for name, path in services.items()}
    if "edge" in profile:
        configs["traefik"] = managed_edge_files(root, profile["edge"])

    pg = profile.get("postgresql")
    if pg is not None:
        if not isinstance(pg, dict) or set(pg) != {"package", "listen_address", "port", "databases"}:
            raise ServiceError("PostgreSQL requires package, listen_address, port, and databases")
        package = checked_path(pg["package"])
        check_parents(package)
        try:
            address = ipaddress.IPv4Address(pg["listen_address"])
        except (ValueError, TypeError) as exc:
            raise ServiceError("PostgreSQL listen_address must be a loopback IPv4 address") from exc
        if not isinstance(pg["listen_address"], str) or not address.is_loopback:
            raise ServiceError("PostgreSQL listen_address must be a loopback IPv4 address")
        if type(pg["port"]) is not int or not 1024 <= pg["port"] <= 65535:
            raise ServiceError("PostgreSQL port must be between 1024 and 65535")
        names = pg["databases"]
        if (
            not isinstance(names, list)
            or not names
            or any(not isinstance(name, str) or name not in DATABASE_ROLES for name in names)
            or len(names) != len(set(names))
        ):
            raise ServiceError("invalid PostgreSQL database selection")
        pg = (package, str(address), pg["port"], tuple(names))
    if not configs and pg is None:
        raise ServiceError("no native services are configured")
    return root, configs, pg


def render(template, values):
    text = (TEMPLATES / template).read_text(encoding="utf-8")
    return re.sub(r"@([A-Z_]+)@", lambda match: str(values[match[1]]), text).encode()


def install_unit(name, data):
    path = UNIT_DIR / name
    if path.is_symlink():
        raise ServiceError(f"refusing to overwrite an existing unit symlink {name}")
    if path.exists() and not path.read_bytes().startswith((b"# native.service.in|", b"# postgresql.service.in|")):
        raise ServiceError(f"refusing to overwrite an existing unmanaged unit {name}")
    return publish(path, data, 0o644)


def native_layout(root, name, postgres, files):
    suffix, account, description, executable, flag, bind = UNITS[name]
    state = root / "service-state" / name
    filename = f"{name}.conf"
    if name == "traefik":
        from edge import STATIC_FILE

        filename = STATIC_FILE
        entry_points = json.loads(files[filename])["entryPoints"].values()
        bind = any(int(entry["address"].rsplit(":", 1)[1]) < 1024 for entry in entry_points)
    config = root / "service-config" / filename
    arguments = f"{flag}{config}" if flag.endswith("=") else " ".join(filter(None, (flag, str(config))))
    if name == "redis":
        arguments += f" --daemonize no --supervised no --dir {state}"
    capability = "CapabilityBoundingSet="
    if bind:
        capability = "AmbientCapabilities=CAP_NET_BIND_SERVICE\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE"
    data = render("native.service.in", {
        "DESCRIPTION": description,
        "AFTER": PG_UNIT if name == "netbird" and postgres else "",
        "USER": account,
        "STATE": state,
        "EXEC": f"{root}/current/bin/{executable} {arguments}",
        "CAPABILITIES": capability,
    })
    return f"netbird-ha-{suffix}.service", account, state, config, data


def prepare_native(root, configs, postgres):
    for name, files in configs.items():
        unit, account, state, config, data = native_layout(root, name, postgres, files)
        user = get_user(account)
        verify_directory(state, 0o700, user.pw_uid, user.pw_gid)
        for filename, contents in files.items():
            publish(config.parent / filename, contents, 0o640, gid=user.pw_gid)
        install_unit(unit, data)


def service_running(unit):
    status = checked_command(["systemctl", "show", "--property=ActiveState", "--value", unit],
                             f"inspect systemd state for {unit}").strip()
    return status in {b"active", b"activating", b"reloading", b"deactivating", b"refreshing"}


def require_active_match(unit, files):
    if not service_running(unit):
        return
    for path, contents in files.items():
        try:
            mode = path.lstat().st_mode
        except FileNotFoundError:
            mode = 0
        if not stat.S_ISREG(mode) or path.read_bytes() != contents:
            raise ServiceError(
                f"{unit} is running and its managed file {path.name} would change; "
                "stop the affected unit in a planned maintenance window before preparing changed configuration"
            )


def guard_active_settings(root, configs, postgres):
    for name, configs_by_name in configs.items():
        unit, _, _, config, data = native_layout(root, name, postgres, configs_by_name)
        files = {config.parent / filename: contents for filename, contents in configs_by_name.items()}
        files[UNIT_DIR / unit] = data
        require_active_match(unit, files)
    if postgres:
        _, address, port, names = postgres
        state = root / "service-state" / "postgresql"
        files = pg_config_files(state, address, port, names)
        files[UNIT_DIR / PG_UNIT] = pg_unit(root, state)
        files[state / "cluster.json"] = cluster_policy(address, port, names)
        require_active_match(PG_UNIT, files)


def pg_root(root):
    return root / "postgresql" / "17-root"


def package_copy(source, destination=None):
    digest = hashlib.sha256()
    try:
        fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as file:
            info = os.fstat(file.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > 10 * 1024 * 1024:
                raise ServiceError("PostgreSQL package must be a bounded local regular file")
            with (destination.open("xb") if destination else contextlib.nullcontext()) as copy:
                total = 0
                while block := file.read(1024 * 1024):
                    total += len(block)
                    if total > 10 * 1024 * 1024:
                        raise ServiceError("PostgreSQL package grew beyond its size limit")
                    digest.update(block)
                    if copy:
                        copy.write(block)
    except OSError as exc:
        raise ServiceError("cannot read pinned local PostgreSQL package") from exc
    if digest.hexdigest() != PG_SHA256:
        raise ServiceError("local PostgreSQL package digest does not match the pinned artifact")


def tree_inventory(root):
    expected_links = {
        "lib/libecpg.so": "libecpg.so.6.17",
        "lib/libecpg.so.6": "libecpg.so.6.17",
        "lib/libecpg_compat.so": "libecpg_compat.so.3.17",
        "lib/libecpg_compat.so.3": "libecpg_compat.so.3.17",
        "lib/libpgtypes.so": "libpgtypes.so.3.17",
        "lib/libpgtypes.so.3": "libpgtypes.so.3.17",
        "lib/libpq.so": "libpq.so.5.17",
        "lib/libpq.so.5": "libpq.so.5.17",
    }
    entries = {}
    for path in sorted(root.rglob("*")):
        name = path.relative_to(root).as_posix()
        info = path.lstat()
        mode = stat.S_IMODE(info.st_mode)
        if (info.st_uid, info.st_gid) != (0, 0):
            raise ServiceError("PostgreSQL package tree has unexpected ownership")
        if stat.S_ISLNK(info.st_mode):
            target = os.readlink(path)
            if expected_links.get(name) != target:
                raise ServiceError("PostgreSQL package has an unexpected symbolic link")
            entries[name] = ["link", target]
        elif mode & 0o7022:
            raise ServiceError("PostgreSQL package tree has an unsafe mode")
        elif stat.S_ISREG(info.st_mode):
            with path.open("rb") as file:
                entries[name] = [mode, hashlib.file_digest(file, "sha256").hexdigest()]
        elif stat.S_ISDIR(info.st_mode):
            entries[name] = [mode]
        else:
            raise ServiceError("PostgreSQL package tree has an unsupported entry")
    return entries


def pg_command(root, user, program, *args):
    base = pg_root(root)
    return ["runuser", "-u", user, "--", "env", f"LD_LIBRARY_PATH={base / 'lib'}",
            base / "bin" / program, *args]


def check_pg_version(root):
    output = checked_command(
        pg_command(root, PG_USER, "postgres", "--version"),
        "probe PostgreSQL 17.11 runtime (requires local libicu76 and package ABI)",
    ).decode("utf-8", errors="replace").strip()
    if output != f"postgres (PostgreSQL) {PG_BINARY_VERSION}":
        raise ServiceError(f"PostgreSQL executable version is not the pinned {PG_BINARY_VERSION}")


def prepare_package(root, package):
    parent = root / "postgresql"
    verify_directory(parent, 0o755)
    target = pg_root(root)
    manifest = parent / "17-root.inventory.json"
    if target.exists() or target.is_symlink():
        package_copy(package)
        verify_directory(target, 0o755, create=False)
        if tree_inventory(target) != parse_json(private_read(manifest), "PostgreSQL inventory"):
            raise ServiceError("staged PostgreSQL package payload was modified")
        return

    with tempfile.TemporaryDirectory(prefix=".postgresql-", dir=parent) as scratch:
        work = Path(scratch)
        copy = work / "postgresql.deb"
        package_copy(package, copy)
        for field, expected in (("Package", PG_PACKAGE), ("Version", PG_PACKAGE_VERSION), ("Architecture", "amd64")):
            result = checked_command(["dpkg-deb", "-f", copy, field], f"inspect Debian package {field}")
            if result.decode().strip() != expected:
                raise ServiceError(f"unexpected Debian package {field}")
        unpacked = work / "unpacked"
        checked_command(["dpkg-deb", "--extract", copy, unpacked], "extract PostgreSQL payload")
        payload = unpacked / PG_SOURCE_ROOT
        verify_directory(payload, 0o755, create=False)
        publish(payload / "COPYRIGHT", (unpacked / PG_COPYRIGHT).read_bytes(), 0o644)
        inventory = json.dumps(tree_inventory(payload), sort_keys=True).encode()
        # Publish the inventory first so interruption before the rename is replayable.
        publish(manifest, inventory, 0o600)
        os.rename(payload, target)
        sync_dir(parent)


def prepare_cluster(root, user, address, port, names):
    state = root / "service-state" / "postgresql"
    verify_directory(state, 0o750, gid=user.pw_gid)
    policy = cluster_policy(address, port, names)
    marker = state / "cluster.json"
    data = state / "data"
    if marker.exists() or marker.is_symlink():
        if private_read(marker) != policy:
            raise ServiceError("existing PostgreSQL cluster configuration differs from this profile")
    elif data.exists() or data.is_symlink():
        raise ServiceError("existing unmanaged PostgreSQL cluster requires an explicit migration")
    else:
        publish(marker, policy, 0o600)

    if data.exists() or data.is_symlink():
        verify_directory(data, 0o700, user.pw_uid, user.pw_gid, create=False)
        version = data / "PG_VERSION"
        if not version.is_file() or version.is_symlink() or version.read_text(encoding="ascii").strip() != "17":
            raise ServiceError("existing PostgreSQL data is not a compatible major 17 cluster")
    else:
        with tempfile.TemporaryDirectory(prefix=".initdb-", dir=state) as directory:
            staging = Path(directory)
            staged = staging / "data"
            bootstrap = staging / "bootstrap"
            publish(bootstrap, (secrets.token_hex(32) + "\n").encode(), 0o600,
                    user.pw_uid, user.pw_gid)
            os.chown(staging, user.pw_uid, user.pw_gid)
            checked_command(
                pg_command(root, PG_USER, "initdb", "-D", staged, f"--username={PG_USER}",
                           "--encoding=UTF8", "--locale=C", "--auth-local=peer", "--auth-host=scram-sha-256",
                           "--data-checksums", "--pwfile", bootstrap),
                "initialize unprivileged PostgreSQL 17 cluster", timeout=90,
            )
            os.rename(staged, data)
            sync_dir(state)

    for path, payload in pg_config_files(state, address, port, names).items():
        publish(path, payload, 0o640, gid=user.pw_gid)
    return state


def cluster_policy(address, port, names):
    return json.dumps({
        "major": 17, "address": address, "port": port, "databases": sorted(names),
    }, sort_keys=True).encode()


def pg_config_files(state, address, port, names):
    config = (
        f"listen_addresses = '{address}'\nport = {port}\n"
        f"unix_socket_directories = '{PG_SOCKET}'\nunix_socket_permissions = 0700\n"
        f"hba_file = '{state / 'pg_hba.conf'}'\n"
        "password_encryption = 'scram-sha-256'\nlog_statement = 'none'\n"
        "log_min_error_statement = 'panic'\nlog_connections = off\n"
    )
    rules = [f"local all {PG_USER} peer"]
    for name in sorted(names):
        rules.append(f"host {name} {DATABASE_ROLES[name]} 127.0.0.0/8 scram-sha-256")
    rules.extend(["local all all reject", "host all all 0.0.0.0/0 reject", "host all all ::/0 reject"])
    return {state / "postgresql.conf": config.encode(), state / "pg_hba.conf": ("\n".join(rules) + "\n").encode()}


def pg_unit(root, state):
    return render("postgresql.service.in", {
        "PG_BIN": pg_root(root) / "bin",
        "PG_LIB": pg_root(root) / "lib",
        "STATE": state,
    })


def prepare_postgres(root, options):
    package, address, port, names = options
    if service_running("postgresql-17-root.service"):
        raise ServiceError("stop the bundled PostgreSQL root unit before native preparation")
    user = get_user(PG_USER)
    get_user(SERVICE_USER)
    prepare_package(root, package)
    check_pg_version(root)
    state = prepare_cluster(root, user, address, port, names)
    install_unit(PG_UNIT, pg_unit(root, state))

def ensure_secrets(root, names):
    path = root / "service-config" / "postgresql-secrets.json"
    if path.exists() or path.is_symlink():
        values = parse_json(private_read(path), "PostgreSQL credentials")
        if (
            set(values) != set(names)
            or any(not isinstance(value, str) or not SECRET_PATTERN.fullmatch(value) for value in values.values())
        ):
            raise ServiceError("PostgreSQL credential set is inconsistent with database selection")
        return values
    secrets_by_db = {name: secrets.token_hex(32) for name in names}
    publish(path, json.dumps(secrets_by_db, sort_keys=True).encode(), 0o600)
    return secrets_by_db


def role_sql(name, password):
    role = DATABASE_ROLES[name]
    return f"""
DO $native$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{role}') THEN
        CREATE ROLE {role} LOGIN PASSWORD '{password}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
    END IF;
    IF EXISTS (
        SELECT 1 FROM pg_roles WHERE rolname = '{role}'
        AND (NOT rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls
             OR oid IN (SELECT member FROM pg_auth_members))
    ) THEN
        RAISE EXCEPTION 'incompatible native database role';
    END IF;
END
$native$;
SELECT 'CREATE DATABASE {name} OWNER {role}' WHERE NOT EXISTS
    (SELECT 1 FROM pg_database WHERE datname = '{name}')
\\gexec
DO $native$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_database WHERE datname = '{name}' AND datdba = (SELECT oid FROM pg_roles WHERE rolname = '{role}')
    ) THEN
        RAISE EXCEPTION 'incompatible native database owner';
    END IF;
END
$native$;
REVOKE ALL ON DATABASE {name} FROM PUBLIC;
"""


def provision_postgres(root, options):
    _, address, port, names = options
    app_user = get_user(SERVICE_USER)
    check_pg_version(root)
    values = ensure_secrets(root, names)
    sql = (
        "SET log_statement = 'none';\nSET log_min_error_statement = 'panic';\n"
        "SET statement_timeout = '30s';\nSELECT pg_advisory_lock(771170431);\n"
        + "".join(role_sql(name, values[name]) for name in names)
    ).encode()
    checked_command(
        pg_command(root, PG_USER, "psql", "-X", "-q", "--no-password", "--set=ON_ERROR_STOP=1",
                   "-h", PG_SOCKET, "-p", port, "-U", PG_USER, "-d", "postgres", "-f", "-"),
        "provision PostgreSQL roles/databases over the private socket (check service readiness and ownership)",
        timeout=45, stdin=sql,
    )
    passfile = root / "service-config" / "postgresql.pgpass"
    publish(passfile, "".join(
        f"{address}:{port}:{name}:{DATABASE_ROLES[name]}:{values[name]}\n" for name in names
    ).encode(), 0o600, app_user.pw_uid, app_user.pw_gid)
    for name in names:
        conn = (f"host={address} port={port} dbname={name} user={DATABASE_ROLES[name]} "
                f"passfile={passfile} sslmode=disable connect_timeout=3")
        result = checked_command(
            pg_command(root, SERVICE_USER, "psql", "-X", "-Aqt", "--no-password", f"--dbname={conn}",
                       "-c", "SELECT current_database(), current_user, current_setting('server_version_num')"),
            f"verify PostgreSQL role credentials for {name}", timeout=8,
        ).strip()
        if result.decode() != f"{name}|{DATABASE_ROLES[name]}|170011":
            raise ServiceError(f"unexpected PostgreSQL runtime identity for {name}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", required=True)
    parser.add_argument("action", choices=("check", "prepare", "provision"))
    args = parser.parse_args()
    try:
        if os.geteuid() != 0 or os.uname().machine != "x86_64":
            raise ServiceError("native service preparation requires root on a Linux x86_64 guest")
        root, configs, postgres = load_profile(args.profile)
        if args.action == "check":
            if postgres:
                package_copy(postgres[0])
            print("Native service profile and local PostgreSQL input verified")
            return 0
        with locked_root(root):
            pending = root / PENDING
            if pending.exists() or pending.is_symlink():
                raise ServiceError("complete pending installer recovery before changing services")
            if args.action == "prepare":
                guard_active_settings(root, configs, postgres)
                verify_directory(root / "service-config", 0o711)
                verify_directory(root / "service-state", 0o755)
                if postgres:
                    prepare_postgres(root, postgres)
                prepare_native(root, configs, postgres)
                checked_command(["systemctl", "daemon-reload"], "reload native systemd units")
                print("Native units prepared. Use the installer runtime profile to activate services.")
            else:
                if not postgres:
                    raise ServiceError("the service profile does not select PostgreSQL")
                provision_postgres(root, postgres)
                print("Native PostgreSQL 17.11 roles and databases verified")
        return 0
    except (ServiceError, InstallerError, OSError) as exc:
        print(f"Native service error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
