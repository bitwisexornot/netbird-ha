# ubuntu_remote_installer.py|tests/integration/guest/ubuntu_remote_installer.py|rev 1.0.0

"""Qualify native Ubuntu installation against a separate PostgreSQL TLS guest."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tempfile
import time
from urllib.parse import quote, urlencode

from stage01 import GuestHTTP, LabError, authenticate, bootstrap_owner, checked_command, emit, require_guest, store_private
from stage03 import FIRST, SECOND, InstallerFixture, invoke
from stage03_lifecycle import (
    APP, PAUSE, UNITS, assert_unprivileged, committed_activation_recovery, control, failed_activation,
    failed_stop_recovery, interrupted_activation, managed_units, product_profiles, refuse_active_upgrade,
    refuse_occupied_port, require_healthy, require_root, runtime_profile, seed_geo, service_control,
    unit_stat,
)
from version_probe import local_file


PG_ADDRESS = "172.30.67.11"
PG_HOST = "postgres.netbird.test"
WRONG_HOST = "postgres-wrong.netbird.test"
PG_PORT = 5432
DATABASES = {
    "management": ("netbird_management", "main.password"),
    "identity": ("netbird_auth", "auth.password"),
    "events": ("netbird_activity", "events.password"),
}
KEY_NAME = "ubuntu-tls-audit-marker"
SAFE_ID = re.compile(r"[A-Za-z0-9_:-]{1,128}\Z")


def install_guest_hostnames():
    hosts = Path("/etc/hosts")
    original = hosts.read_text(encoding="utf-8")
    names = {PG_HOST, WRONG_HOST}
    missing = names.copy()
    for line in original.splitlines():
        fields = line.partition("#")[0].split()
        if fields and names.intersection(fields[1:]):
            if fields[0] != PG_ADDRESS:
                raise LabError("a fixture PostgreSQL hostname already points at another address")
            missing.difference_update(fields[1:])
    if missing:
        with hosts.open("a", encoding="utf-8") as file:
            file.write(f"\n{PG_ADDRESS} {' '.join(sorted(missing))}\n")


class RemotePostgres:
    def __init__(self, work, source):
        self.work = work
        self.ca = work / "postgres-ca.crt"
        self.wrong_ca = work / "postgres-wrong-ca.crt"
        for name, target in (("root-ca.crt", self.ca), ("wrong-ca.crt", self.wrong_ca)):
            shutil.copyfile(local_file(source, f"app-inputs/{name}"), target)
            target.chmod(0o644)
        self.passwords = {}
        for role, (_, name) in DATABASES.items():
            password = local_file(source, f"app-inputs/{name}").read_text(encoding="utf-8").rstrip("\n")
            if not password or not password.isprintable():
                raise LabError("a disposable PostgreSQL credential has an unexpected format")
            self.passwords[role] = password
        self.passfile = work / "postgres.pgpass"
        lines = []
        for role, (database, _) in DATABASES.items():
            password = self.passwords[role].replace("\\", "\\\\").replace(":", "\\:")
            lines.extend(f"{host}:{PG_PORT}:{database}:{database}:{password}\n"
                         for host in (PG_HOST, WRONG_HOST))
        store_private(self.passfile, "".join(lines))
        self.profile = self.write_profile("postgres.json", PG_HOST, self.ca)

    def write_profile(self, name, host, ca):
        path = self.work / name
        store_private(path, json.dumps({
            "schema": 1, "host": host, "port": PG_PORT, "sslmode": "verify-full",
            "sslrootcert": str(ca), "passfile": str(self.passfile),
            "databases": {role: {"name": database, "user": database}
                          for role, (database, _) in DATABASES.items()},
        }))
        return path

    def dsn(self, role):
        database = DATABASES[role][0]
        password = quote(self.passwords[role], safe="")
        options = urlencode({"sslmode": "verify-full", "sslrootcert": str(self.ca), "connect_timeout": 5})
        return f"postgres://{database}:{password}@{PG_HOST}:{PG_PORT}/{database}?{options}"

    def sql(self, role, query, *, host=PG_HOST, ca=None, mode="verify-full", refusal=None):
        database = DATABASES[role][0]
        settings = {
            "host": host, "port": PG_PORT, "dbname": database, "user": database,
            "passfile": str(self.passfile), "sslmode": mode, "connect_timeout": 5,
        }
        if mode == "verify-full":
            settings["sslrootcert"] = str(ca or self.ca)
        for key, value in settings.items():
            settings[key] = str(value).replace("\\", "\\\\").replace("'", "\\'")
        connection = " ".join(f"{key}='{value}'" for key, value in settings.items())
        result = subprocess.run(
            ["/usr/bin/psql", "-XAtw", "-v", "ON_ERROR_STOP=1", "--dbname", connection, "-c", query],
            capture_output=True, check=False, timeout=15, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
        )
        if refusal is not None:
            if result.returncode <= 0 or not re.search(refusal, result.stderr, re.IGNORECASE):
                raise LabError("PostgreSQL did not report the expected TLS connection refusal")
            return None
        if result.returncode != 0:
            raise LabError(f"verified PostgreSQL query failed for {role}")
        return result.stdout.decode("utf-8").strip()


def check_remote_preflight(fixture):
    postgres = fixture.postgres
    check = fixture.config("remote-check")
    result = json.loads(fixture.run(check, "check"))
    version = result.get("postgresql_version_num")
    if (type(version) is not int or version < 170011 or result.get("status") != "verified"
            or fixture.root.exists()):
        raise LabError("remote PostgreSQL installer checks did not verify the server without changing state")
    if postgres.sql("management", "SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid();") != "t":
        raise LabError("the accepted PostgreSQL session did not use TLS")
    emit("ubuntu_installer_remote_postgres_verify_full", "PASS", version_num=version, verified_hostname=True)

    for name, host, ca, refusal in (
        ("wrong-ca", PG_HOST, postgres.wrong_ca, rb"certificate verify failed|certificate validation|untrusted"),
        ("wrong-hostname", WRONG_HOST, postgres.ca, rb"does not match host name|hostname mismatch|host name mismatch"),
    ):
        postgres.sql("management", "SELECT 1;", host=host, ca=ca, refusal=refusal)
        profile = postgres.write_profile(f"postgres-{name}.json", host, ca)
        config = fixture.work / f"install-{name}.json"
        settings = json.loads(check.read_text(encoding="utf-8"))
        settings["postgresql"] = str(profile)
        store_private(config, json.dumps(settings))
        fixture.run(config, "check", error=rb"could not verify PostgreSQL access")
        emit(f"ubuntu_installer_remote_postgres_{name.replace('-', '_')}", "PASS",
             psql_tls_diagnostic=True, installer_refused=True)

    postgres.sql("management", "SELECT 1;", mode="disable",
                 refusal=rb"pg_hba\.conf.*(?:no encryption|SSL off)|(?:no encryption|SSL off).*pg_hba\.conf")
    emit("ubuntu_remote_postgres_plaintext_refused", "PASS", server_hba=True)


def run_dex_regression(fixture):
    test = local_file(fixture.source, "bin/dex-tls.test")
    test.chmod(0o755)
    dsn = fixture.work / "dex-setup-fixture.dsn"
    store_private(dsn, fixture.postgres.dsn("identity"))
    try:
        invoke([str(test), "-test.run", "^TestPostgresTLSDSN$", "-test.count=1", "-test.v",
                "-dex-postgres-setup-dsn-file", str(dsn)],
               "embedded Dex TLS DSN regression", timeout=45)
    finally:
        dsn.unlink(missing_ok=True)
    emit("ubuntu_embedded_dex_tls_dsn", "PASS", storage=True, owner_registration_tls=True)


def require_writes(fixture, key_id, owner_id, owner_email):
    if not SAFE_ID.fullmatch(key_id) or not SAFE_ID.fullmatch(owner_id):
        raise LabError("unexpected identifier format in PostgreSQL application data")
    postgres = fixture.postgres
    if postgres.sql("management", f"""SELECT
         EXISTS(SELECT 1 FROM users WHERE id = '{owner_id}')
         AND EXISTS(SELECT 1 FROM setup_keys WHERE id = '{key_id}' AND name = '{KEY_NAME}')
         AND to_regclass('public.events') IS NULL AND to_regclass('public.password') IS NULL;""") != "t":
        raise LabError("Management writes were missing from the remote Management database")
    if postgres.sql("identity", f"""SELECT
         EXISTS(SELECT 1 FROM password WHERE email = '{owner_email}')
         AND to_regclass('public.setup_keys') IS NULL AND to_regclass('public.events') IS NULL;""") != "t":
        raise LabError("owner credentials were missing from the remote identity database")

    query = f"""SELECT
         EXISTS(SELECT 1 FROM events WHERE activity = 12 AND target_id = '{key_id}')
         AND to_regclass('public.setup_keys') IS NULL AND to_regclass('public.password') IS NULL;"""
    deadline = time.monotonic() + 20
    while postgres.sql("events", query) != "t":
        if time.monotonic() >= deadline:
            raise LabError("the setup-key audit event was missing from the remote activity database")
        time.sleep(0.25)

    state = fixture.root / "service-state/netbird"
    if any((state / name).exists() for name in ("store.db", "idp.db", "events.db")):
        raise LabError("NetBird unexpectedly created a SQLite database")


def qualify_release_recovery(fixture, readiness, verify_persistence):
    short_fault = fixture.work / "bad-readiness.json"
    long_fault = fixture.work / "interruption.json"
    runtime_profile(short_fault, readiness_timeout=35, fault=True)
    runtime_profile(long_fault, readiness_timeout=90, fault=True)
    candidate = fixture.config("candidate", release=SECOND, runtime=readiness)
    bad_ready = fixture.config("fail-candidate", release=SECOND, runtime=short_fault)
    interrupted = fixture.config("interrupt-candidate", release=SECOND, runtime=long_fault)
    fixture.run(candidate, "prepare", timeout=100)

    fault_unit = UNITS / PAUSE
    store_private(fault_unit, "[Unit]\nDescription=Disposable Ubuntu installer readiness fixture\n"
                  "[Service]\nType=simple\nUser=nobody\nExecStart=/usr/bin/sleep infinity\nNoNewPrivileges=yes\n")
    try:
        if control("daemon-reload").returncode:
            raise LabError("systemd could not load the readiness fixture")
        failed_activation(fixture, bad_ready)
        verify_persistence()
        interrupted_activation(fixture, interrupted)
        verify_persistence()
        failed_stop_recovery(fixture, bad_ready)
        verify_persistence()
        committed_activation_recovery(fixture, candidate)
        verify_persistence()
    finally:
        try:
            stopped = control("stop", PAUSE).returncode == 0
        finally:
            fault_unit.unlink(missing_ok=True)
            reloaded = control("daemon-reload").returncode == 0
        if not stopped or not reloaded:
            raise LabError("systemd could not clean up the readiness fixture")
    return candidate


def run_remote_app(fixture):
    postgres = fixture.postgres
    passfile_digest = hashlib.sha256(postgres.passfile.read_bytes()).digest()
    pg_start = postgres.sql("management", "SELECT pg_postmaster_start_time();")
    profile, base = product_profiles(fixture)
    units = managed_units(fixture)
    if units != (APP,):
        raise LabError("remote PostgreSQL installer lane expects the Combined payload only")
    readiness = fixture.work / "remote-ready.json"
    runtime_profile(readiness, readiness_timeout=50)
    config = fixture.config("remote-app-install", runtime=readiness)
    service_control(fixture, profile, "prepare")
    seed_geo(fixture)
    refuse_occupied_port(fixture, config)
    fixture.run(config, "activate", timeout=110)
    require_root(fixture, FIRST, "the native Ubuntu application did not activate")
    require_healthy(units)
    assert_unprivileged(units)

    http = GuestHTTP(base)
    callback = base + "/nb-auth"
    discovery = http.json("/oauth2/.well-known/openid-configuration", "remote PostgreSQL OAuth discovery")
    email, password, owner_id, token = bootstrap_owner(http, discovery, callback, "ubuntu-tls")
    if email != "ubuntu-tls-owner@example.test":
        raise LabError("the Ubuntu fixture returned an unexpected owner email")
    key = http.json("/api/setup-keys", "remote PostgreSQL setup-key API", {
        "name": KEY_NAME, "type": "one-off", "expires_in": 900, "usage_limit": 1, "auto_groups": [],
    }, token=token)
    key_id, enrollment_key = key.get("id"), key.get("key")
    if not isinstance(key_id, str) or not isinstance(enrollment_key, str) or not enrollment_key:
        raise LabError("the remote PostgreSQL setup-key API did not return a new key")
    require_writes(fixture, key_id, owner_id, email)
    emit("ubuntu_remote_postgres_combined_app", "PASS", management=True, identity=True, audit=True,
         oauth_owner=True, sqlite_fallback=False)

    def verify_persistence():
        current = GuestHTTP(base)
        discovery = current.json("/oauth2/.well-known/openid-configuration", "restarted PostgreSQL OAuth discovery")
        new_token = authenticate(current, discovery, callback, email, password)
        if current.json("/api/users/current", "restarted remote PostgreSQL owner", token=new_token).get("id") != owner_id:
            raise LabError("the bootstrapped owner's API identity changed after activation or recovery")
        require_writes(fixture, key_id, owner_id, email)
        if (postgres.sql("management", "SELECT pg_postmaster_start_time();") != pg_start
                or hashlib.sha256(postgres.passfile.read_bytes()).digest() != passfile_digest):
            raise LabError("the external PostgreSQL instance or passfile changed during application recovery")

    refuse_active_upgrade(fixture, profile, verify_persistence)
    selected = qualify_release_recovery(fixture, readiness, verify_persistence)
    before = unit_stat(APP, "InvocationID")
    if control("stop", APP, timeout=50).returncode:
        raise LabError("systemd could not stop Combined for the persistence check")
    fixture.run(selected, "activate", timeout=110)
    require_healthy(units)
    require_root(fixture, SECOND, "the recovered Ubuntu release did not reactivate")
    if not before or unit_stat(APP, "InvocationID") == before:
        raise LabError("Combined did not start a new service invocation")
    verify_persistence()

    journal = checked_command(["journalctl", "-b", "-u", APP, "--no-pager", "-o", "cat", "-n", "2000"],
                              "read bounded Ubuntu application logs", timeout=12)
    if any(value.encode() in journal for value in (password, enrollment_key, *postgres.passwords.values())):
        raise LabError("the application journal exposed a fixture credential")
    emit("ubuntu_remote_postgres_persistence", "PASS", service_active=True, postgres_preserved=True,
         oauth_owner=True, audit=True, credentials_absent_from_logs=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=Path)
    args = parser.parse_args()
    try:
        require_guest()
        os_release = platform.freedesktop_os_release()
        if os_release.get("ID") != "ubuntu" or os_release.get("VERSION_ID") != "26.04":
            raise LabError("the application fixture requires its Ubuntu 26.04 guest")
        if any((UNITS / unit).exists() or (UNITS / unit).is_symlink() for unit in (APP, PAUSE)):
            raise LabError("the installer fixture requires a clean application guest")
        source = args.config.resolve().parent
        for name in ("db-inputs", "server.key", "app-inputs/server.key"):
            path = source / name
            if path.exists() or path.is_symlink():
                raise LabError("the application artifact includes PostgreSQL server private material")
        emit("ubuntu_remote_postgres_artifact_partition", "PASS", server_key_absent=True)
        os.umask(0o077)
        work = Path(tempfile.mkdtemp(prefix="nb-ubuntu-pg-", dir="/var/lib"))
        work.chmod(0o755)
        install_guest_hostnames()
        postgres = RemotePostgres(work, source)
        fixture = InstallerFixture(work, args.config, postgres)
        check_remote_preflight(fixture)
        run_dex_regression(fixture)
        fixture.preflight()
        run_remote_app(fixture)
    except LabError as exc:
        emit("ubuntu_remote_installer", "FAIL", reason=str(exc))
        return 1
    except (OSError, KeyError, ValueError, TypeError, subprocess.SubprocessError) as exc:
        emit("ubuntu_remote_installer", "FAIL", reason=f"fixture error ({type(exc).__name__})")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
