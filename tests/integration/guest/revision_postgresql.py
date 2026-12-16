# revision_postgresql.py|tests/integration/guest/revision_postgresql.py|rev 1.0.0
"""Install signed, distribution PostgreSQL packages for this isolated Debian guest."""

import argparse
import json
import os
from pathlib import Path
import platform
import pwd
import secrets
import subprocess

from remote_postgresql import (
    CLUSTER, SERVER_CERT, SERVER_KEY, UNIT, install_packages, scram_verifier, sql, verified_packages,
)
from stage01 import LabError, checked_command, emit, require_guest, store_private

WORK = Path("/var/lib/netbranch-lab")
STORES = {"management": "netbranch_management", "events": "netbranch_activity"}
HOST = "postgres.netbranch.test"
CA = WORK / "ca.crt"


def make_certificates():
    checked_command(["openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                     "-nodes", "-x509", "-sha256", "-days", "2", "-subj", "/CN=Disposable NetBranch QA",
                     "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign",
                     "-keyout", str(WORK / "ca.key"), "-out", str(CA)], "create local test CA", timeout=20)
    CA.chmod(0o644)
    for name, key, cert in ((HOST, SERVER_KEY, SERVER_CERT),
                            ("console.example", WORK / "portal.key", WORK / "portal.crt")):
        csr = WORK / "request.csr"
        extensions = WORK / "extensions"
        extensions.write_text(f"subjectAltName=DNS:{name}\nextendedKeyUsage=serverAuth\n"
                              "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n")
        checked_command(["openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                         "-nodes", "-subj", f"/CN={name}", "-keyout", str(key), "-out", str(csr)],
                        "create local test certificate request", timeout=20)
        checked_command(["openssl", "x509", "-req", "-in", str(csr), "-CA", str(CA), "-CAkey",
                         str(WORK / "ca.key"), "-CAcreateserial", "-days", "1", "-sha256",
                         "-extfile", str(extensions), "-out", str(cert)], "issue local test certificate", timeout=20)
        key.chmod(0o600)
        cert.chmod(0o644)
    (WORK / "ca.key").unlink()
    postgres = pwd.getpwnam("postgres")
    os.chown(SERVER_KEY, postgres.pw_uid, postgres.pw_gid)
    with Path("/etc/hosts").open("a") as hosts:
        hosts.write(f"\n127.0.0.1 {HOST} console.example postgres-wrong.netbranch.test\n")


def provision():
    WORK.mkdir()
    WORK.chmod(0o755)
    make_certificates()
    with (CLUSTER / "postgresql.conf").open("a", encoding="ascii") as settings:
        settings.write(f"""
listen_addresses = '127.0.0.1'
ssl = on
ssl_min_protocol_version = 'TLSv1.3'
ssl_cert_file = '{SERVER_CERT}'
ssl_key_file = '{SERVER_KEY}'
password_encryption = 'scram-sha-256'
""")
    rules = ["local all postgres peer", "local all all reject"]
    rules.extend(f"hostssl {name} {name} 127.0.0.1/32 scram-sha-256" for name in STORES.values())
    rules.append("host all all 0.0.0.0/0 reject")
    (CLUSTER / "pg_hba.conf").write_text("\n".join(rules) + "\n")
    checked_command(["systemctl", "start", UNIT], "start distribution PostgreSQL", timeout=60)
    passfile = WORK / "postgres.pgpass"
    passwords = []
    for role, name in STORES.items():
        password = secrets.token_hex(24)
        verifier = scram_verifier(password.encode())
        sql("postgres", f"""CREATE ROLE {name} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
            NOREPLICATION NOBYPASSRLS PASSWORD '{verifier}';
            CREATE DATABASE {name} OWNER {name} TEMPLATE template0 ENCODING 'UTF8';
            REVOKE ALL ON DATABASE {name} FROM PUBLIC;""")
        passwords.append(f"{HOST}:5432:{name}:{name}:{password}\n")
        store_private(WORK / f"{role}.dsn", f"postgres://{name}:{password}@{HOST}:5432/{name}"
                      f"?sslmode=verify-full&sslrootcert={CA}")
    store_private(passfile, "".join(passwords))
    profile = {"schema": 1, "host": HOST, "port": 5432, "sslmode": "verify-full", "sslrootcert": str(CA),
               "passfile": str(passfile), "databases": {key: {"name": name, "user": name}
                                                        for key, name in STORES.items()}}
    store_private(WORK / "postgresql.json", json.dumps(profile))
    for name in STORES.values():
        uri = f"host={HOST} port=5432 dbname={name} user={name} passfile={passfile}"
        args = ["/usr/bin/psql", "-XAtw", "-d"]
        query = "SELECT current_setting('server_version_num'),version FROM pg_stat_ssl WHERE pid=pg_backend_pid()"
        row = checked_command([*args, f"{uri} sslmode=verify-full sslrootcert={CA}", "-c", query],
                              "check PostgreSQL role and transport", timeout=12)
        if row.strip() != b"170012|TLSv1.3":
            raise LabError("the tested PostgreSQL role is missing PostgreSQL 17.12 or TLS 1.3")
        insecure = subprocess.run([*args, f"{uri} sslmode=disable", "-c", "SELECT 1"], capture_output=True,
                                  check=False, timeout=12)
        if not insecure.returncode or b"pg_hba.conf rejects connection" not in insecure.stderr:
            raise LabError("expected an explicit plaintext connection refusal")
    emit("revision_postgresql", "PASS", role_count=len(STORES), tls="TLSv1.3", version="17.12",
         plaintext_rejected=True, endpoint="loopback", separate_activity=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--packages", required=True, type=Path)
    args = parser.parse_args()
    require_guest()
    os.umask(0o077)
    release = platform.freedesktop_os_release()
    if release["ID"] != "debian" or release["VERSION_ID"] != "13":
        raise LabError("the PostgreSQL fixture requires the Debian 13 image")
    packages = args.packages.resolve(strict=True)
    paths = verified_packages({"packages": packages / "debs", "packages_index": packages / "Packages.xz",
                               "inrelease": packages / "InRelease",
                               "package_lock": packages / "debian-packages.lock.tsv"})
    install_packages(paths)
    provision()


if __name__ == "__main__":
    main()
