# stage05_standalone.py|tests/integration/guest/stage05_standalone.py|rev 0.85.1
# Copyright 2024-2027 Brian Verre, All Rights Reserved.

"""Run standalone Management with protected HA settings and native stores."""

import argparse
import base64
import json
import os
from pathlib import Path
import pwd
import secrets
import tempfile
from urllib.parse import urlsplit, urlunsplit

from native_stores import POSTGRES_PORT, load_artifacts, postgres_store, redis_store, require_free_ports
from stage01 import GuestHTTP, LabError, authenticate, bootstrap_owner, checked_command, emit, ready, require_guest, running, store_private
from stage03_transport import prepare_geo
from version_probe import PG_ROOT, local_file


PORT = 18168
METRICS_PORT = 18169
SIGNAL_PORT = 10000
DATABASES = ("stage05_management", "stage05_auth", "stage05_events")


def provision_databases(work, unprivileged, original_dsn):
    payload = work / "payload"
    pg = payload / PG_ROOT
    libraries = f"{pg / 'lib'}:{payload / 'usr/lib/x86_64-linux-gnu'}"
    create = " ".join(f"CREATE DATABASE {name} OWNER netbird_test;" for name in DATABASES)
    arguments = [*unprivileged, "env", f"LD_LIBRARY_PATH={libraries}", str(pg / "bin/psql"),
                 "-X", "-h", str(work / "postgres-sockets"), "-p", str(POSTGRES_PORT),
                 "-U", "postgres", "-d", "postgres", "-v", "ON_ERROR_STOP=1"]
    # Each CREATE DATABASE needs its own transaction. Separate command options
    # preserve that even when the client is launched once.
    for statement in create.strip().split(";"):
        if statement.strip():
            arguments += ["-c", statement + ";"]
    checked_command(arguments, "provision separate standalone Management databases", timeout=25)
    url = urlsplit(original_dsn)
    return [urlunsplit(url._replace(path="/" + name)) for name in DATABASES]


def private_input(work, file, value):
    path = work / file
    store_private(path, value)
    return str(path)


def configure(work, source, postgres, redis):
    main, auth, events = postgres
    ha_file = work / "management-ha.yml"
    store_private(ha_file, json.dumps({
        "clusterID": "stage05-standalone",
        "postgresDSNFile": private_input(work, "main-dsn", main),
        "eventPostgresDSNFile": private_input(work, "events-dsn", events),
        "redisURLFile": private_input(work, "redis-url", redis),
    }))
    data = work / "management-data"
    data.mkdir(mode=0o700)
    prepare_geo(source, data)
    endpoint = f"http://127.0.0.1:{PORT}"
    oidc = endpoint + "/oauth2"
    redirect = endpoint + "/nb-auth"
    config = work / "management.json"
    store_private(config, json.dumps({
        "Datadir": str(data),
        "DataStoreEncryptionKey": base64.b64encode(secrets.token_bytes(32)).decode(),
        "StoreConfig": {"Engine": "postgres"},
        "ManagementHAConfigFile": str(ha_file),
        "Signal": {"Proto": "http", "URI": f"127.0.0.1:{SIGNAL_PORT}"},
        "EmbeddedIdP": {
            "Enabled": True, "Issuer": oidc, "DashboardRedirectURIs": [redirect],
            "Storage": {"Type": "postgres", "Config": {"DSN": auth}},
        },
    }))
    return config, endpoint, redirect


def discovery(http):
    data = http.json("/oauth2/.well-known/openid-configuration", "standalone OIDC discovery")
    if data.get("issuer") != http.base + "/oauth2":
        raise LabError("standalone OIDC discovery returned the wrong issuer")
    return data


def wait_standalone(process, log, base):
    http = GuestHTTP(base)
    ready("standalone Management", 45, lambda: discovery(http), process, log)
    return http


def run(configuration):
    artifacts = load_artifacts(configuration)
    require_free_ports(artifacts)
    source = configuration.resolve().parent
    binary = local_file(source, "bin/netbird-management")
    if not os.access(binary, os.X_OK):
        raise LabError("the standalone Management executable is unavailable")
    identity = pwd.getpwnam("nobody")
    unprivileged = ["runuser", "-u", identity.pw_name, "--"]
    with tempfile.TemporaryDirectory(prefix="nbha05-standalone-", dir="/var/lib") as directory:
        work = Path(directory)
        work.chmod(0o755)
        with redis_store(work, artifacts, identity, unprivileged) as redis, \
             postgres_store(work, artifacts, identity, unprivileged) as postgres:
            databases = provision_databases(work, unprivileged, postgres)
            config, base, callback = configure(work, source, databases, redis)
            command = [str(binary), "management", "--config", str(config),
                       "--datadir", str(work / "management-data"),
                       "--port", str(PORT), "--metrics-port", str(METRICS_PORT),
                       "--disable-legacy-port", "--disable-anonymous-metrics", "--disable-geolite-update=true",
                       "--single-account-mode-domain", "netbird.selfhosted", "--log-file", "console"]
            initial_log = work / "standalone-first.log"
            with running(command, initial_log) as process:
                http = wait_standalone(process, initial_log, base)
                email, password, owner, _ = bootstrap_owner(http, discovery(http), callback, "stage05-standalone")
            if process.returncode != 0:
                raise LabError(f"standalone startup did not shut down cleanly ({process.returncode})")
            emit("management_ha_standalone_protected_file_and_bootstrap", "PASS", isolated_postgres_stores=True)

            restart_log = work / "standalone-restarted.log"
            with running(command, restart_log) as process:
                http = wait_standalone(process, restart_log, base)
                token = authenticate(http, discovery(http), callback, email, password)
                current = http.json("/api/users/current", "standalone owner after restart", token=token)
                if current.get("id") != owner:
                    raise LabError("standalone restart changed the durable owner identity")
            if process.returncode != 0:
                raise LabError(f"standalone restart did not shut down cleanly ({process.returncode})")
            emit("management_ha_standalone_durable_auth_restart", "PASS", same_owner=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=Path)
    options = parser.parse_args()
    try:
        require_guest()
        run(options.config)
    except (OSError, ValueError, LabError) as exc:
        emit("management_ha_standalone", "FAIL", reason=str(exc) if isinstance(exc, LabError) else type(exc).__name__)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
