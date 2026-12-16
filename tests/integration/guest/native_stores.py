# native_stores.py|tests/integration/guest/native_stores.py|rev 1.0.0

"""Run a Go test suite with disposable Redis, PostgreSQL, and S3 fixtures in QEMU.

Stage native-stores.example.json beside the packages directory and the suite
manifest. Redis and PostgreSQL listen on guest loopback ports 56379 and 55432.
The optional Silo fixture uses guest loopback ports 59000 and 59001.
The private fixture manifest and service state are removed after the suite.
"""

import argparse
import contextlib
import hashlib
import http.client
import json
import os
import pwd
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from run_go_suite import load_suite, run_suite
from stage01 import LabError, checked_command, emit, require_guest, running, store_private
from version_probe import PG_ROOT, local_file


FIXTURE = Path("/run/netbranch-test/fixtures.json")
REDIS_PORT = 56379
POSTGRES_PORT = 55432
SILO_PORT = 59000
SILO_CONSOLE_PORT = 59001
INPUTS = {
    "redis_server": "468ade8985c8d76b07759d9ca00f0224cef6b9caa3cfadfe0bdfbe15f70ede25",
    "postgres_deb": "50f0d04cad968f16506be802a4d0f958b002bcfb14b997e1b596eccee900c408",
    "libicu_deb": "c1bf762996de9ecba9b9d871e4928a8090f023a3e9e7fa3240b3d90f892a01dc",
}
OPTIONAL_INPUTS = {
    "silo": "a601d12c92f67e1f283e4b5da9a341c6dae965b6c013fb6abe2274f13950a113",
}


def load_artifacts(configuration):
    directory = configuration.resolve().parent
    data = json.loads(configuration.read_text(encoding="utf-8"))
    digests = INPUTS | OPTIONAL_INPUTS
    if not isinstance(data, dict) or not INPUTS.keys() <= data.keys() <= digests.keys():
        raise LabError("native store configuration must name Redis, PostgreSQL, and ICU, with optional Silo")
    artifacts = {}
    for option, name in data.items():
        source = local_file(directory, name)
        with source.open("rb") as stream:
            actual = hashlib.file_digest(stream, "sha256").hexdigest()
        if actual != digests[option]:
            raise LabError(f"pinned digest did not match for {option}")
        artifacts[option] = source
    return artifacts


def make_fixture_directory():
    FIXTURE.parent.mkdir(mode=0o700, exist_ok=True)
    attributes = FIXTURE.parent.lstat()
    if not stat.S_ISDIR(attributes.st_mode) or attributes.st_uid != 0 or attributes.st_mode & 0o077:
        raise LabError("the fixture directory must be private and owned by root")


def require_free_ports(paths):
    ports = [REDIS_PORT, POSTGRES_PORT]
    if "silo" in paths:
        ports.extend((SILO_PORT, SILO_CONSOLE_PORT))
    for port in ports:
        try:
            with socket.socket() as listener:
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                listener.bind(("127.0.0.1", port))
        except OSError as exc:
            raise LabError(f"guest fixture port {port} is unavailable") from exc


def directory_for_service(parent, name, identity):
    path = parent / name
    path.mkdir(mode=0o700)
    os.chown(path, identity.pw_uid, identity.pw_gid)
    return path


def wait_ready(process, check, name, seconds=20):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline and process.poll() is None:
        if check():
            return
        time.sleep(0.1)
    raise LabError(f"{name} failed to become ready")


def redis_ping():
    try:
        with socket.create_connection(("127.0.0.1", REDIS_PORT), 0.5) as connection:
            connection.sendall(b"*1\r\n$4\r\nPING\r\n")
            with connection.makefile("rb") as response:
                return response.readline(16) == b"+PONG\r\n"
    except OSError:
        return False


def postgres_ready(pg, sockets):
    try:
        return subprocess.run(
            pg("pg_isready", "-h", str(sockets), "-p", str(POSTGRES_PORT), "-U", "postgres"),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False, timeout=2,
        ).returncode == 0
    except subprocess.TimeoutExpired:
        return False


def postgres_startup_diagnostic(process, log):
    state = "readiness timeout" if process.poll() is None else f"process exited {process.returncode}"
    with log.open("rb") as stream:
        diagnostic = stream.read(64 << 10).lower()
    labels = (
        (b"no space left on device", "disk or shared-memory capacity"),
        (b"permission denied", "runtime permissions"),
        (b"could not bind", "socket or listener bind"),
        (b"could not create lock file", "socket lock file"),
        (b"database system is ready to accept connections", "server started; readiness probe failed"),
    )
    detail = next((label for marker, label in labels if marker in diagnostic), None)
    return f"{state} ({detail})" if detail else state


def silo_ready():
    with contextlib.closing(http.client.HTTPConnection("127.0.0.1", SILO_PORT, timeout=0.5)) as connection:
        try:
            connection.request("GET", "/minio/health/ready")
            with connection.getresponse() as response:
                return response.status == 200
        except (OSError, http.client.HTTPException):
            return False


@contextlib.contextmanager
def redis_store(work, paths, identity, unprivileged):
    data_directory = directory_for_service(work, "redis", identity)
    binary = work / "redis-server"
    shutil.copyfile(paths["redis_server"], binary)
    binary.chmod(0o755)
    configuration = data_directory / "redis.conf"
    configuration.write_text(
        f"bind 127.0.0.1\nport {REDIS_PORT}\ndir {data_directory}\n"
        'protected-mode yes\nsave ""\nappendonly no\ndaemonize no\n',
        encoding="utf-8",
    )
    os.chown(configuration, identity.pw_uid, identity.pw_gid)
    with running([*unprivileged, str(binary), str(configuration)], work / "redis.log") as process:
        wait_ready(process, redis_ping, "Redis")
        emit("fixture_redis", "PASS", version="8.12.2", loopback=True)
        yield f"redis://127.0.0.1:{REDIS_PORT}/1"


@contextlib.contextmanager
def postgres_cluster(work, paths, identity, unprivileged, ready_seconds=20):
    payload = work / "payload"
    payload.mkdir(mode=0o755)
    for option in ("postgres_deb", "libicu_deb"):
        checked_command(
            ["dpkg-deb", "--extract", str(paths[option]), str(payload)],
            f"extract pinned {option}", 20,
        )
    payload.chmod(0o755)
    install = payload / PG_ROOT
    libraries = (install / "lib", payload / "usr/lib/x86_64-linux-gnu")
    # The loader setting stays in these unprivileged subprocesses so initdb
    # can execute its packaged postgres child from the same local payload.
    loader = ["env", "LD_LIBRARY_PATH=" + ":".join(map(str, libraries))]

    def pg(program, *arguments):
        return [*unprivileged, *loader, str(install / "bin" / program), *arguments]

    data = directory_for_service(work, "postgres-data", identity)
    sockets = directory_for_service(work, "postgres-sockets", identity)
    bootstrap = sockets / "bootstrap-password"
    store_private(bootstrap, secrets.token_hex(24) + "\n")
    os.chown(bootstrap, identity.pw_uid, identity.pw_gid)
    try:
        checked_command(
            pg("initdb", "-D", str(data), "--username=postgres", "--locale=C",
               "--encoding=UTF8", "--auth-local=trust", "--auth-host=scram-sha-256",
               "--pwfile", str(bootstrap)),
            "initialize disposable PostgreSQL", 45,
        )
    finally:
        bootstrap.unlink()
    configuration = data / "postgresql.conf"
    with configuration.open("a", encoding="utf-8") as profile:
        profile.write(
            f"\nlisten_addresses = '127.0.0.1'\nport = {POSTGRES_PORT}\n"
            f"unix_socket_directories = '{sockets}'\nunix_socket_permissions = 0700\n"
        )
    log = work / "postgres.log"
    with running(pg("postgres", "-D", str(data)), log) as process:
        try:
            wait_ready(process, lambda: postgres_ready(pg, sockets), "PostgreSQL", ready_seconds)
        except LabError as error:
            raise LabError(f"{error} ({postgres_startup_diagnostic(process, log)})") from error
        yield pg, sockets, install, libraries


@contextlib.contextmanager
def postgres_store(work, paths, identity, unprivileged, ready_seconds=20):
    with postgres_cluster(work, paths, identity, unprivileged, ready_seconds) as (pg, sockets, _, _):
        password = secrets.token_hex(24)
        statement = f"CREATE ROLE netbranch_test WITH LOGIN CREATEDB PASSWORD '{password}';\n"
        result = subprocess.run(
            pg("psql", "-X", "-h", str(sockets), "-p", str(POSTGRES_PORT), "-U", "postgres",
               "--dbname", "postgres", "--set", "ON_ERROR_STOP=1", "--file", "-"),
            input=statement, text=True, capture_output=True, check=False, timeout=15,
        )
        if result.returncode != 0:
            raise LabError("creation of the disposable PostgreSQL fixture role failed")
        emit("fixture_postgresql", "PASS", version="17.11", unprivileged=True, loopback=True)
        yield f"postgres://netbranch_test:{password}@127.0.0.1:{POSTGRES_PORT}/postgres?sslmode=disable"


@contextlib.contextmanager
def silo_store(work, paths, identity, unprivileged):
    data = directory_for_service(work, "silo-data", identity)
    credentials = directory_for_service(work, "silo-credentials", identity)
    access_key, secret_key = "netbranch" + secrets.token_hex(10), secrets.token_hex(24)
    for name, value in (("access-key", access_key), ("secret-key", secret_key)):
        path = credentials / name
        store_private(path, value)
        os.chown(path, identity.pw_uid, identity.pw_gid)

    binary = work / "silo"
    shutil.copyfile(paths["silo"], binary)
    binary.chmod(0o755)
    command = [
        *unprivileged, "env", "-i", "PATH=/usr/bin:/bin", f"HOME={data}",
        f"MINIO_ROOT_USER_FILE={credentials / 'access-key'}",
        f"MINIO_ROOT_PASSWORD_FILE={credentials / 'secret-key'}", "MINIO_BROWSER=off",
        "MINIO_UPDATE=off", str(binary), "server", str(data),
        "--address", f"127.0.0.1:{SILO_PORT}", "--console-address", f"127.0.0.1:{SILO_CONSOLE_PORT}",
    ]
    with running(command, work / "silo.log") as process:
        wait_ready(process, silo_ready, "Silo")
        emit("fixture_silo", "PASS", version="RELEASE.2026-09-16T00-00-00Z", loopback=True)
        yield {
            "s3_endpoint": f"http://127.0.0.1:{SILO_PORT}",
            "s3_access_key": access_key,
            "s3_secret_key": secret_key,
        }


def run(configuration, suite):
    require_guest()
    os.umask(0o077)
    paths = load_artifacts(configuration)
    load_suite(suite)
    make_fixture_directory()
    require_free_ports(paths)
    identity = pwd.getpwnam("nobody")
    unprivileged = [
        "setpriv", "--reuid", str(identity.pw_uid), "--regid", str(identity.pw_gid),
        "--clear-groups", "--no-new-privs",
    ]
    with tempfile.TemporaryDirectory(prefix="netbranch-native-stores-", dir="/var/tmp") as scratch:
        work = Path(scratch)
        work.chmod(0o755)
        with contextlib.ExitStack() as services:
            fixtures = {
                "required": True,
                "postgres_dsn": services.enter_context(postgres_store(work, paths, identity, unprivileged)),
                "redis_url": services.enter_context(redis_store(work, paths, identity, unprivileged)),
            }
            if "silo" in paths:
                fixtures.update(services.enter_context(silo_store(work, paths, identity, unprivileged)))
            store_private(FIXTURE, json.dumps(fixtures))
            try:
                return run_suite(suite)
            finally:
                FIXTURE.unlink()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--suite", required=True, type=Path)
    options = parser.parse_args()
    try:
        return run(options.config, options.suite)
    except (LabError, OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        emit("native_stores", "FAIL", reason=str(exc) if isinstance(exc, LabError) else type(exc).__name__)
        return 1


if __name__ == "__main__":
    sys.exit(main())
