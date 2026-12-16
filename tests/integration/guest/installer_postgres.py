# installer_postgres.py|tests/integration/guest/installer_postgres.py|rev 1.0.0

"""Create the externally managed PostgreSQL prerequisite inside a disposable guest."""

import contextlib
import hashlib
import json
from pathlib import Path
import pwd
import secrets
import shlex
import subprocess

from native_stores import INPUTS, POSTGRES_PORT, postgres_cluster
from stage01 import LabError, emit, require_guest, store_private
from version_probe import local_file

PACKAGE_PATHS = {
    "postgres_deb": "packages/postgresql-17-root_17.11-1+root1.0.0_amd64.deb",
    "libicu_deb": "packages/libicu76_76.1-4_amd64.deb",
}
DATABASES = {
    "management": {"name": "netbranch", "user": "netbranch_main"},
    "identity": {"name": "netbranch_auth", "user": "netbranch_auth"},
    "events": {"name": "netbranch_events", "user": "netbranch_events"},
}
PSQL = Path("/usr/bin/psql")


class GuestPostgreSQL:
    def __init__(self, work, pg, sockets):
        self.pg = pg
        self.sockets = sockets
        self.passwords = {role: secrets.token_hex(24) for role in DATABASES}
        self.passfile = work / "postgres.pgpass"
        self.profile = work / "postgres.json"
        for role, database in DATABASES.items():
            name, user = database["name"], database["user"]
            self.sql("postgres", f"CREATE ROLE {user} LOGIN PASSWORD '{self.passwords[role]}';\n"
                     f"CREATE DATABASE {name} OWNER {user};")
        store_private(self.passfile, "".join(
            f"127.0.0.1:{POSTGRES_PORT}:{db['name']}:{db['user']}:{self.passwords[role]}\n"
            for role, db in DATABASES.items()
        ))
        store_private(self.profile, json.dumps({
            "schema": 1, "host": "127.0.0.1", "port": POSTGRES_PORT, "sslmode": "disable",
            "passfile": str(self.passfile), "databases": DATABASES,
        }))

    def sql(self, database, statement):
        command = self.pg("psql", "-XAtw", "-h", str(self.sockets), "-p", str(POSTGRES_PORT),
                          "-U", "postgres", "-d", database, "-v", "ON_ERROR_STOP=1", "-f", "-")
        result = subprocess.run(command, input=statement, text=True, capture_output=True, check=False, timeout=15)
        if result.returncode:
            raise LabError("externally provisioned PostgreSQL refused fixture SQL")
        return result.stdout.strip()

    def dsn(self, role):
        database = DATABASES[role]
        return (f"postgres://{database['user']}:{self.passwords[role]}@127.0.0.1:{POSTGRES_PORT}/{database['name']}"
                "?sslmode=disable&connect_timeout=4")


@contextlib.contextmanager
def preinstalled_postgres(work, staged, package_paths=PACKAGE_PATHS):
    require_guest()
    paths = {name: local_file(staged, package_paths[name]) for name in PACKAGE_PATHS}
    for name, source in paths.items():
        with source.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != INPUTS[name]:
                raise LabError(f"the PostgreSQL prerequisite package failed verification ({name})")
    if PSQL.exists() or PSQL.is_symlink():
        raise LabError("installer fixture requires a clean QEMU image without an existing psql override")
    external = work / "external-postgres"
    external.mkdir(mode=0o755)
    external.chmod(0o755)
    identity = pwd.getpwnam("nobody")
    with postgres_cluster(external, paths, identity, ["runuser", "-u", identity.pw_name, "--"], ready_seconds=40) as (
            pg, sockets, install, libraries):
        arguments = ["/lib64/ld-linux-x86-64.so.2", "--library-path", ":".join(map(str, libraries)),
                     str(install / "bin/psql")]
        store_private(PSQL, "#!/bin/sh\nexec " + shlex.join(arguments) + ' "$@"\n')
        PSQL.chmod(0o755)
        try:
            database = GuestPostgreSQL(external, pg, sockets)
            if database.sql("postgres", "SHOW server_version_num;") != "170011":
                raise LabError("the independently provisioned PostgreSQL version did not match its pin")
            emit("fixture_preinstalled_postgresql", "PASS", version="17.11", separate_roles=3, loopback=True)
            yield database
        finally:
            PSQL.unlink()
