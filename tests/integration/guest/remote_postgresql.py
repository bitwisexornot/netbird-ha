# remote_postgresql.py|tests/integration/guest/remote_postgresql.py|rev 1.0.0

"""Provision and audit the independent Debian PostgreSQL guest."""

import argparse
import base64
from contextlib import contextmanager
import hashlib
import hmac
import json
import lzma
import os
from pathlib import Path
import pwd
import re
import secrets
import stat
import subprocess
import tempfile
import time

from stage01 import LabError, checked_command, emit, require_guest


DB_HOST = "postgres.netbird.test"
DB_IP = "172.30.67.11"
APP_IP = "172.30.67.10"
DB_PORT = 5432
PG_VERSION = "17.12-0+deb13u1"
DEBIAN_KEY = "41587F7DB8C774BCCF131416762F67A0B2C39DE4"
KEYRING = Path("/usr/share/keyrings/debian-archive-trixie-stable.pgp")
INDEX_NAME = "main/binary-amd64/Packages.xz"
CLUSTER = Path("/etc/postgresql/17/main")
SERVER_CERT = CLUSTER / "netbird-server.crt"
SERVER_KEY = CLUSTER / "netbird-server.key"
PREPARED = CLUSTER / "netbird-fixture.json"
UNIT = "postgresql@17-main.service"
POLICY = Path("/usr/sbin/policy-rc.d")
ROLES = {"main": "netbird_management", "auth": "netbird_auth", "events": "netbird_activity"}
IDENTIFIER = re.compile(r"[A-Za-z0-9_:-]{1,128}")


def artifact(root, relative, directory=False):
    if not isinstance(relative, str) or Path(relative).is_absolute():
        raise LabError("staged PostgreSQL inputs must use relative artifact paths")
    path = root / relative
    if not path.resolve(strict=True).is_relative_to(root) or path.is_symlink():
        raise LabError("a staged PostgreSQL input escaped its artifact tree")
    if not (path.is_dir() if directory else path.is_file()):
        raise LabError("a staged PostgreSQL input has the wrong file type")
    return path


def load_config(path):
    path = path.resolve(strict=True)
    config = json.loads(path.read_text(encoding="utf-8"))
    files = {"inrelease", "packages_index", "package_lock"}
    directories = {"packages", "credentials"}
    if not isinstance(config, dict) or config.keys() != files | directories | {"schema", "owner_email", "setup_key_name"}:
        raise LabError("the remote PostgreSQL fixture settings are incomplete")
    if type(config["schema"]) is not int or config["schema"] != 1:
        raise LabError("unsupported remote PostgreSQL fixture schema")
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,70}@example\.test", config["owner_email"]):
        raise LabError("the fixture owner must use a synthetic example.test address")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,70}", config["setup_key_name"]):
        raise LabError("the fixture setup key label is invalid")
    for key in files | directories:
        config[key] = artifact(path.parent, config[key], key in directories)
    config["stage_uid"] = path.parent.stat().st_uid
    return config


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def check_signed_index(config):
    with tempfile.TemporaryDirectory(prefix="netbird-debian-index-") as temporary:
        release = Path(temporary) / "Release"
        status = checked_command(["sqv", "--keyring", str(KEYRING), "--cleartext",
                                  "--output", str(release), str(config["inrelease"])],
                                 "verify Debian Trixie release signature", timeout=30)
        if DEBIAN_KEY.encode() not in status.split():
            raise LabError("the Debian archive signature lacks the pinned Trixie release key")
        data = release.read_text(encoding="utf-8")
    if not re.search(r"^Codename: trixie$", data, re.M):
        raise LabError("the signed package release is not Debian Trixie")
    checksums = re.search(r"^SHA256:\n((?: [^\n]+\n)+)", data, re.M)
    rows = [line.split() for line in checksums[1].splitlines()] if checksums else []
    checksum, length = next(((row[0], int(row[1])) for row in rows if row[2] == INDEX_NAME), ("", 0))
    index = config["packages_index"]
    if index.stat().st_size != length or digest(index) != checksum:
        raise LabError("the Debian package index failed its signed release checksum")


def verified_packages(config):
    check_signed_index(config)
    selection = {}
    for row in config["package_lock"].read_text(encoding="ascii").splitlines():
        name, version, checksum, basename = row.split("\t")
        if (name in selection or not re.fullmatch(r"[a-z0-9][a-z0-9+.-]+", name)
                or not re.fullmatch(r"[0-9a-f]{64}", checksum)
                or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._+~%:-]*\.deb", basename)):
            raise LabError("invalid Debian package lock entry")
        selection[name] = (version, checksum, basename)
    for required in ("postgresql-17", "postgresql-client-17", "libpq5"):
        if required not in selection or selection[required][0] != PG_VERSION:
            raise LabError("the offline lock must pin the standard PostgreSQL 17.12 server and client")

    # The signed package size and digest cover both the metadata and the installable contents.
    signed = {}
    stanza = {}
    fields = {"Package", "Version", "Architecture", "Size", "SHA256", "Filename"}
    with lzma.open(config["packages_index"], "rt", encoding="utf-8", errors="strict") as stream:
        for line in stream:
            if line == "\n":
                if stanza.get("Package") in selection:
                    signed[stanza["Package"], stanza["Version"]] = stanza
                stanza = {}
                continue
            field, separator, value = line.partition(": ")
            if separator and field in fields:
                stanza[field] = value.rstrip("\n")

    packages = []
    for name, (version, checksum, basename) in selection.items():
        entry = signed.get((name, version))
        if (not entry or entry.get("SHA256") != checksum or Path(entry["Filename"]).name != basename
                or entry["Architecture"] not in {"amd64", "all"}):
            raise LabError("the selected package is absent from the authenticated Debian index")
        path = artifact(config["packages"], basename)
        if path.stat().st_size != int(entry["Size"]) or digest(path) != checksum:
            raise LabError("a staged Debian package failed its authenticated checksum")
        packages.append(str(path))
    return packages


@contextmanager
def block_package_autostart():
    if POLICY.exists() or POLICY.is_symlink():
        raise LabError("the disposable database image already has a service-start policy")
    with POLICY.open("x", encoding="ascii") as stream:
        stream.write("#!/bin/sh\nexit 101\n")
    POLICY.chmod(0o755)
    try:
        yield
    finally:
        POLICY.unlink()


def install_packages(paths):
    if CLUSTER.exists():
        raise LabError("the disposable database image already has a PostgreSQL cluster")
    with block_package_autostart(), tempfile.TemporaryDirectory(prefix="netbird-apt-local-") as temporary:
        source_list = Path(temporary) / "sources.list"
        source_list.touch()
        source_parts = Path(temporary) / "sources.list.d"
        source_parts.mkdir()
        # APT treats a local .deb as an archive acquisition. Empty repository
        # lists allow those file acquisitions without enabling remote sources.
        result = subprocess.run(
            ["apt-get", "--yes", "--no-install-recommends", "-o", f"Dir::Etc::sourcelist={source_list}",
             "-o", f"Dir::Etc::sourceparts={source_parts}", "-o", "Dpkg::Use-Pty=0", "install", *paths],
            input=b"", capture_output=True, check=False, timeout=265,
        )
        if result.returncode:
            output = (result.stdout + result.stderr).lower()
            conditions = (
                (b"unmet dependencies", "unmet_dependencies"),
                (b"no installation candidate", "no_installation_candidate"),
                (b"unable to fetch", "archive_acquisition_failed"),
                (b"need to get", "archive_unavailable"),
                (b"no space left", "insufficient_guest_disk"),
                (b"sub-process /usr/bin/dpkg", "dpkg_configuration_failed"),
                (b"operation was interrupted", "dpkg_interrupted"),
            )
            category = next((name for marker, name in conditions if marker in output), "unclassified")
            raise LabError(f"install verified local PostgreSQL packages failed with exit {result.returncode} ({category})")
    installed = checked_command(["dpkg-query", "-W", "-f=${Version}", "postgresql-17"],
                                "verify the installed standard PostgreSQL package").decode()
    if installed != PG_VERSION or not (CLUSTER / "postgresql.conf").is_file():
        raise LabError("the standard PostgreSQL package did not create the expected cluster")
    if subprocess.run(["systemctl", "is-active", "--quiet", UNIT], check=False, timeout=8).returncode == 0:
        raise LabError("the disposable PostgreSQL cluster was started before TLS configuration")
    emit("remote_postgresql_signed_offline_packages", "PASS", release="17.12",
         package_version=installed, packages=len(paths), signing_key=DEBIAN_KEY)


def private_input(path, stage_uid):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid not in {0, stage_uid}
                or stat.S_IMODE(info.st_mode) not in {0o400, 0o600}
                or not 0 < info.st_size <= 32768):
            raise LabError("a PostgreSQL fixture credential is not a protected regular file")
        contents = stream.read(32769)
        if len(contents) > 32768:
            raise LabError("a PostgreSQL fixture credential exceeds its size limit")
        return contents


def role_passwords(config):
    values = {role: private_input(config["credentials"] / f"{role}.password", config["stage_uid"]).strip()
              for role in ROLES}
    if len(set(values.values())) != len(ROLES) or any(
            not re.fullmatch(rb"[0-9a-f]{48,128}", password) for password in values.values()):
        raise LabError("PostgreSQL fixture requires distinct synthetic hexadecimal passwords")
    return values


def scram_verifier(password):
    iterations = 4096
    salt = secrets.token_bytes(16)
    salted = hashlib.pbkdf2_hmac("sha256", password, salt, iterations)
    client_key = hmac.digest(salted, b"Client Key", "sha256")
    fields = (salt, hashlib.sha256(client_key).digest(), hmac.digest(salted, b"Server Key", "sha256"))
    salt64, stored64, server64 = [base64.b64encode(field).decode("ascii") for field in fields]
    return "$".join(("SCRAM-SHA-256", f"{iterations}:{salt64}", f"{stored64}:{server64}"))


def sql(database, statement):
    result = subprocess.run(
        ["runuser", "-u", "postgres", "--", "/usr/bin/psql", "-XAtw",
         "-h", "/var/run/postgresql", "-p", str(DB_PORT), "-d", database,
         "-v", "ON_ERROR_STOP=1", "-f", "-"],
        input=statement, text=True, capture_output=True, check=False, timeout=15,
    )
    if result.returncode:
        raise LabError("the database audit could not complete a local administrator query")
    return result.stdout.strip()


def install_credentials(config, identity):
    source = config["credentials"]
    secret = private_input(source / "server.key", config["stage_uid"])
    with SERVER_KEY.open("xb") as stream:
        stream.write(secret)
    os.chown(SERVER_KEY, identity.pw_uid, identity.pw_gid)
    SERVER_KEY.chmod(0o600)
    SERVER_CERT.write_bytes(artifact(source, "server.crt").read_bytes())
    SERVER_CERT.chmod(0o644)
    ca = artifact(source, "root-ca.crt")
    checked_command(["openssl", "verify", "-purpose", "sslserver", "-verify_hostname", DB_HOST,
                     "-CAfile", str(ca), str(SERVER_CERT)],
                    "verify the staged PostgreSQL server certificate")
    return ca


def configure_cluster():
    with (CLUSTER / "postgresql.conf").open("a", encoding="ascii") as conf:
        conf.write(f"""\n# NetBird remote database QEMU fixture
listen_addresses = '{DB_IP}'
port = {DB_PORT}
ssl = on
ssl_cert_file = '{SERVER_CERT}'
ssl_key_file = '{SERVER_KEY}'
ssl_min_protocol_version = 'TLSv1.2'
password_encryption = 'scram-sha-256'
""")
    auth = ["local all postgres peer", "local all all reject"]
    for role in ROLES.values():
        auth.append(f"hostssl {role} {role} {APP_IP}/32 scram-sha-256")
    auth.extend(["host all all 0.0.0.0/0 reject", "host all all ::/0 reject"])
    (CLUSTER / "pg_hba.conf").write_text("\n".join(auth) + "\n", encoding="ascii")


def provision_roles(passwords):
    statements = []
    for key, role in ROLES.items():
        verifier = scram_verifier(passwords[key])
        statements.append(f"""CREATE ROLE {role} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
            NOREPLICATION NOBYPASSRLS PASSWORD '{verifier}';
            CREATE DATABASE {role} OWNER {role} TEMPLATE template0 ENCODING 'UTF8';
            REVOKE ALL ON DATABASE {role} FROM PUBLIC;""")
    sql("postgres", "\n".join(statements))


def require_platform():
    release = Path("/etc/os-release").read_text(encoding="utf-8")
    if (not re.search(r"^ID=debian$", release, re.M)
            or not re.search(r'^VERSION_ID="?13"?$', release, re.M)):
        raise LabError("the database fixture requires the Debian 13 guest")
    architecture = checked_command(["dpkg", "--print-architecture"], "check Debian guest architecture")
    addresses = json.loads(checked_command(["ip", "-j", "addr", "show"], "inspect the database guest link"))
    assigned = {item["local"] for device in addresses for item in device.get("addr_info", [])}
    if architecture.strip() != b"amd64" or DB_IP not in assigned:
        raise LabError("the database guest does not have the expected amd64 private interface")


def audit_cluster(uid):
    pid = checked_command(["systemctl", "show", "-p", "MainPID", "--value", UNIT],
                          "find the native PostgreSQL process").decode().strip()
    if not re.fullmatch(r"[1-9][0-9]*", pid):
        raise LabError("the PostgreSQL packaged service is not active")
    status = Path("/proc", pid, "status").read_text(encoding="utf-8")
    process_uid = re.search(r"^Uid:\s+(\d+)\s+(\d+)", status, re.M)
    if not process_uid or {int(value) for value in process_uid.groups()} != {uid} or uid == 0:
        raise LabError("the native PostgreSQL process does not run as the unprivileged service account")
    expected = "|".join(("170012", DB_IP, str(DB_PORT), "on", "scram-sha-256", "read committed", "off"))
    observed = sql("postgres", """SELECT current_setting('server_version_num'), current_setting('listen_addresses'),
          current_setting('port'), current_setting('ssl'), current_setting('password_encryption'),
          current_setting('default_transaction_isolation'), current_setting('transaction_read_only');""")
    if observed != expected:
        raise LabError("the writable PostgreSQL instance does not match its locked version or effective TLS settings")
    hba = sql("postgres", """SELECT count(*) FILTER (WHERE error IS NOT NULL),
          count(*) FILTER (WHERE type = 'hostssl' AND auth_method = 'scram-sha-256'),
          count(*) FILTER (WHERE type LIKE 'host%' AND auth_method <> 'reject')
          FROM pg_hba_file_rules;""")
    if hba != "0|3|3":
        raise LabError("the packaged cluster did not load the three exclusive hostssl SCRAM rules")
    names = ", ".join(f"'{role}'" for role in ROLES.values())
    roles = sql("postgres", f"""SELECT count(*) FROM pg_roles r
          JOIN pg_database d ON d.datdba = r.oid AND d.datname = r.rolname
          JOIN pg_authid a ON a.oid = r.oid
          WHERE r.rolname IN ({names}) AND r.rolcanlogin AND NOT
            (r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication OR r.rolbypassrls)
          AND a.rolpassword LIKE 'SCRAM-SHA-256$%'
          AND NOT EXISTS (SELECT FROM aclexplode(d.datacl) WHERE grantee = 0);""")
    if roles != "3":
        raise LabError("the three isolated database owners did not retain their least-privilege SCRAM settings")


def check_listener(ca):
    tls = subprocess.run(
        ["openssl", "s_client", "-starttls", "postgres", "-connect", f"{DB_IP}:{DB_PORT}",
         "-servername", DB_HOST, "-verify_hostname", DB_HOST, "-verify_return_error",
         "-CAfile", str(ca)], input=b"", capture_output=True, check=False, timeout=12,
    )
    if tls.returncode:
        raise LabError("the packaged cluster failed its certificate verification on the private listener")
    insecure = subprocess.run(
        ["/usr/bin/psql", "-XAtw", "-d",
         f"hostaddr={DB_IP} port={DB_PORT} dbname={ROLES['main']} user={ROLES['main']} sslmode=disable connect_timeout=4",
         "-c", "SELECT 1"], capture_output=True, check=False, timeout=8,
    )
    if insecure.returncode == 0 or b"pg_hba.conf rejects connection" not in insecure.stderr:
        raise LabError("the database listener did not explicitly reject the non-TLS connection")


def prepare(config):
    require_platform()
    packages = verified_packages(config)
    passwords = role_passwords(config)
    install_packages(packages)
    postgres = pwd.getpwnam("postgres")
    ca = install_credentials(config, postgres)
    configure_cluster()
    checked_command(["systemctl", "start", UNIT], "start independently packaged PostgreSQL", timeout=55)
    try:
        provision_roles(passwords)
        audit_cluster(postgres.pw_uid)
        check_listener(ca)
        with PREPARED.open("x", encoding="ascii") as marker:
            json.dump({"started": sql("postgres", "SELECT pg_postmaster_start_time();")}, marker)
    except BaseException:
        subprocess.run(["systemctl", "stop", UNIT], capture_output=True, timeout=30, check=False)
        raise
    emit("remote_postgresql_tls_only_prepared", "PASS", service=UNIT, version="17.12",
         unprivileged=True, databases=3, trusted_hostname=DB_HOST, non_tls_refused=True)


def setup_key_id(label):
    key = sql(ROLES["main"], f"""SELECT DISTINCT k.id FROM setup_keys k
          JOIN users u ON u.account_id = k.account_id AND u.role = 'owner'
          WHERE k.name = '{label}' AND to_regclass('public.password') IS NULL
          AND to_regclass('public.events') IS NULL;""")
    if not IDENTIFIER.fullmatch(key):
        raise LabError("Management owner and API setup key were not isolated in the authority database")
    return key


def audit_application_rows(config):
    key = setup_key_id(config["setup_key_name"])
    if sql(ROLES["auth"], f"""SELECT EXISTS (SELECT 1 FROM password WHERE email = '{config["owner_email"]}')
          AND to_regclass('public.setup_keys') IS NULL AND to_regclass('public.events') IS NULL;""") != "t":
        raise LabError("the embedded identity owner was not isolated in the dedicated Dex database")

    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        event = sql(ROLES["events"], f"""SELECT EXISTS (SELECT 1 FROM events WHERE activity = 12 AND target_id = '{key}')
                AND to_regclass('public.setup_keys') IS NULL AND to_regclass('public.password') IS NULL;""")
        if event == "t":
            return
        time.sleep(0.25)
    raise LabError("the API setup-key event was not isolated in the activity database")


def audit(config):
    postgres = pwd.getpwnam("postgres")
    audit_cluster(postgres.pw_uid)
    original = json.loads(PREPARED.read_text(encoding="ascii"))["started"]
    if sql("postgres", "SELECT pg_postmaster_start_time();") != original:
        raise LabError("the application run altered the independent PostgreSQL service lifetime")
    audit_application_rows(config)
    emit("remote_postgresql_separate_application_writes", "PASS", management_owner=True,
         dex_owner=True, setup_key=True, audit_event=True, database_lifetime_preserved=True)

    rows = sql("postgres", f"""SELECT a.datname, a.usename, count(*),
          count(*) FILTER (WHERE s.ssl AND s.version IN ('TLSv1.2', 'TLSv1.3'))
          FROM pg_stat_activity a LEFT JOIN pg_stat_ssl s ON s.pid = a.pid
          WHERE a.client_addr = '{APP_IP}' AND a.backend_type = 'client backend'
          GROUP BY a.datname, a.usename ORDER BY a.datname, a.usename;""")
    sessions = [row.split("|") for row in rows.splitlines()]
    if ({(row[0], row[1]) for row in sessions} != {(name, name) for name in ROLES.values()}
            or any(not (0 < int(total) == int(tls)) for _, _, total, tls in sessions)):
        raise LabError("the three live Ubuntu application database roles must use TLS for every connection")
    passwords = role_passwords(config).values()
    journal = checked_command(["journalctl", "-b", "-u", UNIT, "--no-pager", "-o", "cat"],
                              "check native PostgreSQL journal for fixture credentials", timeout=15)
    logfile = Path("/var/log/postgresql/postgresql-17-main.log")
    log = logfile.read_bytes() if logfile.is_file() else b""
    if any(password in journal or password in log for password in passwords):
        raise LabError("native PostgreSQL logs exposed fixture credentials")
    emit("remote_postgresql_live_tls_sessions", "PASS", roles=3, all_tls=True,
         private_client=APP_IP, credentials_absent_from_logs=True)


def cleanup():
    if not PREPARED.is_file():
        raise LabError("the disposable PostgreSQL fixture was not prepared")
    checked_command(["systemctl", "stop", UNIT], "stop the independently packaged PostgreSQL fixture", timeout=35)
    emit("remote_postgresql_cleanup", "PASS")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "audit", "cleanup"))
    parser.add_argument("--config", required=True, type=Path)
    args = parser.parse_args()
    try:
        require_guest()
        os.umask(0o077)
        config = load_config(args.config)
        if args.action == "prepare":
            prepare(config)
        elif args.action == "audit":
            audit(config)
        else:
            cleanup()
    except LabError as exc:
        emit("remote_postgresql_fixture", "FAIL", reason=str(exc))
        return 1
    except (OSError, KeyError, ValueError, TypeError, subprocess.SubprocessError) as exc:
        emit("remote_postgresql_fixture", "FAIL", reason=f"fixture error ({type(exc).__name__})")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
