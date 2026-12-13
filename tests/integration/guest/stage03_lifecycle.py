# stage03_lifecycle.py|tests/integration/guest/stage03_lifecycle.py|rev 1.0.0
# Copyright 2024-2027 Brian Verre, All Rights Reserved.

import base64
import contextlib
import hashlib
import json
import os
import pwd
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

from stage01 import GEO_FIXTURES, GuestHTTP, LabError, authenticate, bootstrap_owner, checked_command, emit, store_private
from stage03 import invoke
from version_probe import local_file


APP = "netbird-ha-server.service"
PG = "netbird-ha-postgresql.service"
REDIS = "netbird-ha-redis.service"
PAUSE = "netbird-ha-lab-fault.service"
SERVICES = (APP, PG, REDIS)
UNITS = Path("/etc/systemd/system")
MANAGEMENT_PORT = 18080
POSTGRES_PORT = 55432
REDIS_PORT = 56379
FAULT_PORT = 19877
DATABASES = ("netbird", "netbird_auth", "netbird_events")
FIRST = "0.85.1-ha.3.1"
SECOND = "0.85.1-ha.3.2"
POSTGRES_SHA256 = "50f0d04cad968f16506be802a4d0f958b002bcfb14b997e1b596eccee900c408"
ICU_SHA256 = "c1bf762996de9ecba9b9d871e4928a8090f023a3e9e7fa3240b3d90f892a01dc"


def checked_copy(fixture, field, checksum):
    source = local_file(fixture.source, fixture.plan[field])
    with source.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != checksum:
            raise LabError(f"the staged {field} did not match its pinned checksum")
    target = fixture.work / source.name
    shutil.copyfile(source, target)
    target.chmod(0o644)
    return target


def control(*args, timeout=35):
    return subprocess.run(["systemctl", *args], capture_output=True, check=False,
                          timeout=timeout, text=True)


def unit_stat(unit, property_name):
    result = control("show", unit, f"--property={property_name}", "--value")
    if result.returncode != 0:
        raise LabError(f"systemd failed to read {property_name} for {unit}")
    return result.stdout.strip()


def require_healthy(system_units):
    for unit in system_units:
        if control("is-active", "--quiet", unit).returncode:
            raise LabError(f"{unit} did not return to active state")


def assert_no_root_unit():
    if control("is-active", "--quiet", "postgresql-17-root.service").returncode == 0:
        raise LabError("the packaged root PostgreSQL unit is unexpectedly active")


def assert_unprivileged():
    identities = {}
    for unit in SERVICES:
        name = unit_stat(unit, "User")
        pid = int(unit_stat(unit, "MainPID"))
        uid = int(name) if name.isdigit() else pwd.getpwnam(name).pw_uid
        if pid <= 1 or uid <= 0:
            raise LabError(f"{unit} lacks an unprivileged main process")
        lines = Path(f"/proc/{pid}/status").read_text().splitlines()
        ids = next(line.partition(":")[2].split() for line in lines if line.startswith("Uid:"))
        if [int(value) for value in ids[:2]] != [uid, uid]:
            raise LabError(f"{unit} did not match its configured real and effective identity")
        identities[unit] = (name, uid)
    if len({uid for _, uid in identities.values()}) != len(SERVICES):
        raise LabError("services do not use three independent unprivileged identities")
    assert_no_root_unit()
    emit("installer_service_process_users", "PASS", service_count=len(identities), packaged_root_unit_idle=True)
    return identities


def runtime_profile(path, *, readiness_timeout, fault=False):
    def listen(unit, port, path=None):
        endpoint = {"address": "127.0.0.1", "port": port}
        readiness = {**endpoint, "kind": "http" if path else "tcp"}
        if path:
            readiness["path"] = path
        return {"unit": unit, "ports": [{**endpoint, "protocol": "tcp"}], "readiness": readiness}

    services = [listen(PG, POSTGRES_PORT), listen(REDIS, REDIS_PORT), listen(APP, MANAGEMENT_PORT, "/api/instance")]
    if fault:
        services.append(listen(PAUSE, FAULT_PORT))
    store_private(path, json.dumps({"services": services, "readiness_timeout_seconds": readiness_timeout}))


def require_root(fixture, generation, message):
    if fixture.current() != generation or (fixture.root / ".activation-pending.json").exists():
        raise LabError(message)


@contextlib.contextmanager
def test_units():
    if any((UNITS / unit).exists() for unit in (*SERVICES, PAUSE)):
        raise LabError("installer lifecycle tests require a fresh dedicated QEMU guest")
    fault_unit = UNITS / PAUSE
    store_private(fault_unit, "[Unit]\nDescription=NetBird installer acceptance delayed readiness\n"
                 "[Service]\nType=simple\nUser=nobody\nExecStart=/usr/bin/sleep infinity\nNoNewPrivileges=yes\n")
    try:
        if control("daemon-reload").returncode:
            raise LabError("systemd could not load the readiness fixture")
        yield
    finally:
        control("stop", PAUSE, APP, REDIS, PG)
        for unit in (*SERVICES, PAUSE):
            (UNITS / unit).unlink(missing_ok=True)
        control("daemon-reload")


def refuse_occupied_port(fixture, config):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connection:
        connection.bind(("127.0.0.1", MANAGEMENT_PORT))
        connection.listen()
        fixture.run(config, "activate", error=rb"port|address already in use|bind")
    require_root(fixture, None, "a failed port check changed activation state")
    emit("installer_occupied_port_refusal", "PASS")


def wait_pending(fixture, process):
    journal = fixture.root / ".activation-pending.json"
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline and process.poll() is None:
        if journal.is_file() and fixture.current() == SECOND and control("is-active", "--quiet", PAUSE).returncode == 0:
            return
        time.sleep(0.2)
    raise LabError("the activation did not reach a real pending candidate state before the fault deadline")


def interrupted_activation(fixture, config):
    with (fixture.work / "interrupted-activation.log").open("xb") as log:
        process = subprocess.Popen(fixture.command(config, "activate"), stdout=log, stderr=subprocess.STDOUT)
        try:
            wait_pending(fixture, process)
            process.send_signal(signal.SIGKILL)
            if process.wait(timeout=10) != -signal.SIGKILL:
                raise LabError("the fixture did not interrupt an active installer process")
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=10)
    if not (fixture.root / ".activation-pending.json").is_file():
        raise LabError("the interrupted activation lost the journal before recovery")
    fixture.run(config, "recover", timeout=80)
    require_root(fixture, FIRST, "recovery did not restore the original generation and remove the journal")
    require_healthy(SERVICES)
    if control("is-active", "--quiet", PAUSE).returncode == 0:
        raise LabError("the interrupted candidate's probe service remained active")
    emit("installer_interrupted_activation_recovery", "PASS", restored_generation=FIRST)


def failed_activation(fixture, config):
    fixture.run(config, "activate", timeout=80,
                error=rb"netbird-ha-lab-fault\.service did not pass its TCP readiness probe")
    require_root(fixture, FIRST, "failed activation did not restore the original generation and clear its journal")
    require_healthy(SERVICES)
    if control("is-active", "--quiet", PAUSE).returncode == 0:
        raise LabError("the automatically rolled-back candidate service remained active")
    emit("installer_failed_activation_rollback", "PASS", restored_generation=FIRST)


def fault_command(installer, config, fault):
    program = """
import os
from pathlib import Path
import runpy
import signal
import sys

fault, installer, *arguments = sys.argv[1:]
sys.argv = [installer, *arguments]
sys.path.insert(0, str(Path(installer).parent))
import activation

if fault == 'commit':
    unlink = Path.unlink

    def interrupt_pending_removal(path, *args, **kwargs):
        if path.name == activation.PENDING:
            os.kill(os.getpid(), signal.SIGKILL)
        return unlink(path, *args, **kwargs)

    Path.unlink = interrupt_pending_removal
elif fault == 'stop':
    systemctl = activation.systemctl

    def refuse_one_stop(*args, **kwargs):
        if args == ('stop', 'netbird-ha-lab-fault.service'):
            raise activation.InstallerError('fixture refused one native stop')
        return systemctl(*args, **kwargs)

    activation.systemctl = refuse_one_stop

runpy.run_path(installer, run_name='__main__')
"""
    return [sys.executable, "-c", program, fault, str(installer), "--config", str(config), "activate"]


def failed_stop_recovery(fixture, config):
    active = fixture.root / ".activation-state.json"
    before = active.read_bytes()
    invoke(fault_command(fixture.installer, config, "stop"), "installer stop failure", timeout=80,
           error=rb"fixture refused one native stop.*recovery remains pending")
    if (fixture.current() != FIRST or active.read_bytes() != before
            or not (fixture.root / ".activation-pending.json").is_file()):
        raise LabError("a failed stop changed the generation or lost recovery metadata")
    if any(control("is-active", "--quiet", unit).returncode == 0 for unit in SERVICES):
        raise LabError("the failed stop left other selected services running")
    fixture.run(config, "recover", timeout=80)
    require_root(fixture, FIRST, "recovery did not restore state after the failed stop")
    require_healthy(SERVICES)
    emit("installer_failed_stop_retains_recovery", "PASS", remaining_services_stopped=True)


def committed_activation_recovery(fixture, config):
    with (fixture.work / "committed-activation.log").open("xb") as log:
        result = subprocess.run(fault_command(fixture.installer, config, "commit"), stdout=log,
                                stderr=subprocess.STDOUT,
                                check=False, timeout=80)
    state = json.loads((fixture.root / ".activation-state.json").read_bytes())
    if (result.returncode != -signal.SIGKILL or fixture.current() != SECOND or state.get("generation") != SECOND
            or not (fixture.root / ".activation-pending.json").is_file()):
        raise LabError("the fixture did not interrupt final cleanup of a committed activation")
    require_healthy(SERVICES)
    processes = {unit: unit_stat(unit, "InvocationID") for unit in SERVICES}
    recovered = json.loads(fixture.run(config, "recover", timeout=80))
    require_root(fixture, SECOND, "recovery rolled back an already committed generation")
    if recovered.get("generation") != SECOND or not recovered.get("recovered"):
        raise LabError("recovery did not confirm the committed generation")
    if any(not invocation or unit_stat(unit, "InvocationID") != invocation for unit, invocation in processes.items()):
        raise LabError("committed activation recovery restarted a healthy service")
    require_healthy(SERVICES)
    emit("installer_committed_activation_recovery", "PASS", retained_generation=SECOND, restarted_services=False)


def product_profiles(fixture, pg_package):
    state = fixture.root / "service-state"
    base = f"http://127.0.0.1:{MANAGEMENT_PORT}"
    management = fixture.work / "management.yml"
    store_private(management, json.dumps({"server": {
        "listenAddress": f"127.0.0.1:{MANAGEMENT_PORT}", "exposedAddress": base,
        "healthcheckAddress": "127.0.0.1:19000", "metricsPort": 19090, "stunPorts": [13478],
        "logFile": "console", "logLevel": "warn", "authSecret": secrets.token_urlsafe(32),
        "dataDir": str(state / "netbird"), "disableAnonymousMetrics": True, "disableGeoliteUpdate": True,
        "store": {"engine": "sqlite", "encryptionKey": base64.b64encode(secrets.token_bytes(32)).decode()},
        "auth": {"issuer": f"{base}/oauth2", "dashboardRedirectURIs": [f"{base}/nb-auth"]},
    }}))
    redis = fixture.work / "redis.conf"
    store_private(redis, f"bind 127.0.0.1\nport {REDIS_PORT}\nprotected-mode yes\n"
                  f"dir {state / 'redis'}\nsave \"\"\nappendonly no\ndaemonize no\n")
    profile = fixture.work / "services.json"
    store_private(profile, json.dumps({
        "schema": 1, "install_root": str(fixture.root),
        "services": {"netbird": str(management), "redis": str(redis)},
        "postgresql": {"package": str(pg_package), "listen_address": "127.0.0.1",
                       "port": POSTGRES_PORT, "databases": list(DATABASES)},
    }))
    return profile, base


def seed_geo(fixture):
    directory = fixture.root / "service-state/netbird"
    uid, gid = directory.stat().st_uid, directory.stat().st_gid
    for filename, checksum in GEO_FIXTURES.items():
        source = local_file(fixture.source, f"geo/{filename}")
        with source.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != checksum:
                raise LabError("a staged Management geo fixture failed checksum verification")
        destination = directory / filename
        shutil.copyfile(source, destination)
        os.chown(destination, uid, gid)
        destination.chmod(0o600)


def service_control(fixture, profile, action, *, refusal=None):
    tool = local_file(fixture.scripts, fixture.plan["services_helper"])
    command = [sys.executable, str(tool), "--profile", str(profile), action]
    return invoke(command, f"native service helper {action}", timeout=85, error=refusal,
                  prefix="native service error:")


def sql(fixture, database, statement):
    pg = fixture.root / "postgresql/17-root"
    cmd = [
        "runuser", "-u", "nbha-postgres", "--", "/lib64/ld-linux-x86-64.so.2", "--library-path", str(pg / "lib"),
        str(pg / "bin/psql"), "-XAt", "-h", "/run/netbird-ha-postgresql", "-p", str(POSTGRES_PORT),
        "-U", "nbha-postgres", "-d", database, "-v", "ON_ERROR_STOP=1", "-c", statement,
    ]
    return checked_command(cmd, "PostgreSQL test SQL", timeout=12).decode().strip()


def native_versions(fixture):
    if sql(fixture, "postgres", "SHOW server_version_num") != "170011":
        raise LabError("running PostgreSQL did not report the pinned 17.11 version")
    redis = fixture.root / "current/bin/redis-cli"
    result = checked_command([str(redis), "-h", "127.0.0.1", "-p", str(REDIS_PORT), "INFO", "server"],
                             "Redis runtime INFO", timeout=8)
    if b"redis_version:8.12.2\r\n" not in result and b"redis_version:8.12.2\n" not in result:
        raise LabError("running Redis did not report the pinned 8.12.2 version")
    traefik = fixture.root / "current/bin/traefik"
    result = checked_command([str(traefik), "version"], "installed Traefik version", timeout=8)
    if b"3.8.2" not in result:
        raise LabError("installed Traefik did not report the pinned version")
    emit("installer_pinned_loaded_versions", "PASS", postgresql="17.11", redis="8.12.2", traefik="3.8.2")


def verify_databases(fixture):
    result = sql(fixture, "postgres", """SELECT datname || ':' || rolname || ':' ||
        (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication)::text
      FROM pg_database JOIN pg_roles ON datdba = pg_roles.oid
      WHERE datname IN ('netbird', 'netbird_auth', 'netbird_events') ORDER BY datname;""")
    expected = ["netbird:netbird_main:false", "netbird_auth:netbird_auth:false", "netbird_events:netbird_events:false"]
    if result.splitlines() != expected:
        raise LabError("PostgreSQL did not provision the three databases with scoped owners")
    emit("installer_postgresql_database_roles", "PASS", databases=3, privileged_owner=False)


def seed_persisted_state(fixture, http):
    discovery = http.json("/oauth2/.well-known/openid-configuration", "installed OAuth discovery")
    callback = http.base + "/nb-auth"
    email, password, owner, _ = bootstrap_owner(http, discovery, callback, "stage03")
    saved = secrets.token_hex(18)
    sql(fixture, "netbird", "CREATE TABLE install_marker(marker text PRIMARY KEY);"
        f" INSERT INTO install_marker VALUES ('{saved}');")
    path = fixture.root / "service-config/postgresql-secrets.json"
    if path.stat().st_uid != 0 or path.stat().st_mode & 0o077:
        raise LabError("installer generated a PostgreSQL credentials file with unsafe permissions")
    marker = (email, password, owner, saved, hashlib.sha256(path.read_bytes()).hexdigest())
    return marker


def check_persistence(fixture, http, seed):
    email, password, owner, saved, original_key_digest = seed
    current = sql(fixture, "netbird", "SELECT marker FROM install_marker;")
    path = fixture.root / "service-config/postgresql-secrets.json"
    if current != saved or hashlib.sha256(path.read_bytes()).hexdigest() != original_key_digest:
        raise LabError("installer changed the PostgreSQL data or role identity")
    discovery = http.json("/oauth2/.well-known/openid-configuration", "restarted OAuth discovery")
    token = authenticate(http, discovery, http.base + "/nb-auth", email, password)
    if http.json("/api/users/current", "restarted owner", token=token).get("id") != owner:
        raise LabError("installer changed the Management owner identity")


def refuse_active_upgrade(fixture, profile, http, persisted):
    alternate = json.loads(profile.read_text(encoding="utf-8"))
    app = json.loads(Path(alternate["services"]["netbird"]).read_text(encoding="utf-8"))
    app["server"]["metricsPort"] += 1
    source = fixture.work / "changed-management.yml"
    store_private(source, json.dumps(app))
    alternate["services"]["netbird"] = str(source)
    new_profile = fixture.work / "changed-services.json"
    store_private(new_profile, json.dumps(alternate))
    installed = fixture.root / "service-config/netbird.conf"
    original_hash = hashlib.sha256(installed.read_bytes()).hexdigest()
    original_pid = unit_stat(APP, "MainPID")
    service_control(fixture, new_profile, "prepare", refusal=rb"is running and its managed file netbird.conf would change")
    if hashlib.sha256(installed.read_bytes()).hexdigest() != original_hash or unit_stat(APP, "MainPID") != original_pid:
        raise LabError("refused active configuration change altered the installed config or process")
    check_persistence(fixture, http, persisted)
    emit("installer_active_config_change_refusal", "PASS", process_unchanged=True, config_unchanged=True)


def run_lifecycle(fixture):
    pg = checked_copy(fixture, "postgres_package", POSTGRES_SHA256)
    icu = checked_copy(fixture, "libicu_package", ICU_SHA256)
    if subprocess.run(["dpkg-query", "-W", "libicu76"], capture_output=True, check=False, timeout=5).returncode:
        checked_command(["dpkg", "--install", str(icu)], "install staged guest libicu76", timeout=35)
    profile, base = product_profiles(fixture, pg)
    http = GuestHTTP(base)
    ready = fixture.work / "ready.json"
    short_fault = fixture.work / "bad-readiness.json"
    long_fault = fixture.work / "interruption.json"
    runtime_profile(ready, readiness_timeout=30)
    runtime_profile(short_fault, readiness_timeout=10, fault=True)
    runtime_profile(long_fault, readiness_timeout=90, fault=True)
    first = fixture.config("first-install", runtime=ready)
    first_stage = fixture.config("first-stage")
    second = fixture.config("stage-candidate", release=SECOND, runtime=ready)
    fail = fixture.config("fail-candidate", release=SECOND, runtime=short_fault)
    interrupt = fixture.config("interrupt-candidate", release=SECOND, runtime=long_fault)

    with test_units():
        fixture.run(first_stage, "stage", timeout=100)
        service_control(fixture, profile, "prepare")
        seed_geo(fixture)
        refuse_occupied_port(fixture, first)
        fixture.run(first, "activate", timeout=90)
        require_root(fixture, FIRST, "clean activation did not publish its first generation")
        require_healthy(SERVICES)
        assert_unprivileged()
        service_control(fixture, profile, "provision")
        service_control(fixture, profile, "check")
        native_versions(fixture)
        verify_databases(fixture)
        persisted = seed_persisted_state(fixture, http)
        emit("installer_clean_activation", "PASS", generation=FIRST)
        refuse_active_upgrade(fixture, profile, http, persisted)

        fixture.run(first, "stage", timeout=100)
        service_control(fixture, profile, "prepare")
        service_control(fixture, profile, "provision")
        fixture.run(first, "activate", timeout=90)
        check_persistence(fixture, http, persisted)
        require_root(fixture, FIRST, "repeat activation changed the installed generation")
        emit("installer_repeat_preserves_state", "PASS", management_owner=True, database_record=True, pg_roles=True)

        fixture.run(second, "stage", timeout=100)
        failed_activation(fixture, fail)
        check_persistence(fixture, http, persisted)
        interrupted_activation(fixture, interrupt)
        check_persistence(fixture, http, persisted)
        failed_stop_recovery(fixture, fail)
        check_persistence(fixture, http, persisted)
        committed_activation_recovery(fixture, second)
        check_persistence(fixture, http, persisted)
