# v2_cutover.py|tests/integration/guest/v2_cutover.py|rev 2.0.0
"""Isolated fingerprint and local marker witness used by v2_upgrade.py."""

import base64
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import pwd
import secrets
import shutil
import socket
import subprocess
import tempfile
import time
from urllib.parse import urlsplit

from revision_issuer import PROFILE, b64url
from revision_postgresql import WORK
from stage01 import LabError, store_private


def framed(*fields):
    h = hashlib.sha256()
    for field in fields:
        raw = str(field).encode()
        h.update(str(len(raw)).encode() + b":" + raw)
    return h.hexdigest()


def endpoint(path):
    url = urlsplit(Path(path).read_text().strip())
    return framed(url.hostname.lower(), url.port, url.path.removeprefix("/"))


def management(save, dsn, deployment, redis_url):
    key = base64.b64encode(secrets.token_bytes(32)).decode()
    activity = str(WORK / "events.dsn")
    ha = save("ha.json", {"clusterID": "fixture", "postgresDSNFile": dsn,
                          "eventPostgresDSNFile": activity, "redisURLFile": save("cache.url", redis_url.encode())})
    config = save("management.json", {"Identity": PROFILE, "StoreConfig": {"Engine": "postgres"},
                                       "DataStoreEncryptionKey": key, "DeploymentFile": deployment,
                                       "ManagementHAConfigFile": ha})
    previous = framed("management-ha-v2", key, endpoint(dsn), endpoint(activity), "authority", "",
                      "principal-v1", "user-only", "netbird-dashboard", "netbird-cli",
                      PROFILE["version"], PROFILE["issuer"], PROFILE["tenant"], PROFILE["jwksURL"],
                      framed(Path(PROFILE["caFile"]).read_text()), PROFILE["dashboardOrigin"],
                      PROFILE["clientOrigin"], PROFILE["refreshSeconds"], PROFILE["maxStaleSeconds"],
                      PROFILE["peerLeaseSeconds"])
    target = framed("management-ha-v3", previous, hashlib.sha256(Path(deployment).read_bytes()).hexdigest())
    return config, target


@contextmanager
def marker_server(binary, authority):
    """Set an isolated, per-run Redis marker on loopback. Retain no snapshots."""
    with tempfile.TemporaryDirectory(dir=WORK) as temp:
        directory = Path(temp)
        account = pwd.getpwnam("nobody")
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        executable = directory / "redis-server"
        shutil.copyfile(binary.resolve(strict=True), executable)
        executable.chmod(0o555)
        password = secrets.token_hex(32)
        settings = directory / "redis.conf"
        store_private(settings, f"bind 127.0.0.1\nport {port}\nprotected-mode yes\n"
                      f"user default off\nuser lab on >{password} ~* &* +@all\n"
                      'appendonly no\nsave ""\ndaemonize no\n')
        os.chown(settings, account.pw_uid, account.pw_gid)
        os.chown(directory, account.pw_uid, account.pw_gid)
        proc = subprocess.Popen([str(executable), str(settings)], cwd=directory, user=account.pw_uid,
                                group=account.pw_gid, extra_groups=[], stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
        try:
            key = ":".join(b64url(p) for p in (b"fixture", b"management", b"deployment"))
            key = f"netbird:ha:v1:{key}:authority"
            limit = time.monotonic() + 15
            while proc.poll() is None and time.monotonic() < limit:
                try:
                    conn = socket.create_connection(("127.0.0.1", port), timeout=5)
                    break
                except ConnectionRefusedError:
                    time.sleep(0.1)
            else:
                raise LabError("isolated Redis startup failed")
            with conn, conn.makefile("rb") as reader:
                conn.sendall(f"AUTH lab {password}\r\nSET {key} {authority} NX\r\n".encode("ascii"))
                if [reader.readline(64), reader.readline(64)] != [b"+OK\r\n", b"+OK\r\n"]:
                    raise LabError("isolated marker was not seeded")
                yield f"redis://lab:{password}@127.0.0.1:{port}/0", framed(f"127.0.0.1:{port}", 0, "false")
                conn.sendall(f"GET {key}\r\n".encode("ascii"))
                if (reader.readline(64) != f"${len(authority)}\r\n".encode()
                        or reader.readline(256) != authority.encode() + b"\r\n"):
                    raise LabError("Redis marker changed on cutover")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
