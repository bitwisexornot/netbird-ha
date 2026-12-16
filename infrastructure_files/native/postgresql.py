# postgresql.py|infrastructure_files/native/postgresql.py|rev 4.1.0

"""Validate an operator-managed PostgreSQL server before NetBranch activation."""

import ipaddress
from pathlib import Path
import re
import stat
import subprocess

from activation import InstallerError, check_path, read_json, trusted_file


MINIMUM_VERSION = 170011
DATABASES = {"management", "events"}
IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_-]{0,62}\Z")
HOST_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")
QUERY = """
SELECT current_setting('server_version_num'), current_database(), current_user,
       current_setting('transaction_read_only'), pg_is_in_recovery(),
       current_setting('transaction_isolation'), current_setting('server_encoding'),
       current_setting('password_encryption'),
       has_schema_privilege(current_schema(), 'USAGE') AND
       has_schema_privilege(current_schema(), 'CREATE'),
       rolcanlogin AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)
FROM pg_roles WHERE rolname = current_user
"""


def protected_path(value, label, *, private):
    if not isinstance(value, str) or not value.startswith("/") or value.startswith("//"):
        raise InstallerError(f"{label} requires an absolute protected path")
    path = Path(value)
    if path == Path("/") or str(path) != value or ".." in path.parts or any(ord(ch) < 32 for ch in value):
        raise InstallerError(f"{label} requires a canonical absolute path")
    check_path(path.parent)
    status = trusted_file(path, private=private)
    if private and stat.S_IMODE(status.st_mode) not in {0o400, 0o600}:
        raise InstallerError(f"{label} must have mode 0400 or 0600")
    return path


def load_postgresql(path):
    protected_path(str(path), "PostgreSQL profile", private=True)
    value = read_json(path, private=True)
    required = {"schema", "host", "port", "sslmode", "passfile", "databases"}
    if (not required <= value.keys() or not value.keys() <= required | {"sslrootcert"}
            or type(value["schema"]) is not int or value["schema"] != 1):
        raise InstallerError("PostgreSQL profile requires schema 1 and recognized connection fields")

    host, port = value["host"], value["port"]
    if not isinstance(host, str) or not host or len(host) > 253:
        raise InstallerError("PostgreSQL host must be a DNS name or IP address")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
        if not all(HOST_LABEL.fullmatch(label) for label in host.split(".")):
            raise InstallerError("PostgreSQL host must be a DNS name or IP address") from None
    if type(port) is not int or not 1 <= port <= 65535:
        raise InstallerError("PostgreSQL port must be between 1 and 65535")

    parameters = {"host": host, "port": port, "sslmode": value["sslmode"], "connect_timeout": 12,
                  "passfile": str(protected_path(value["passfile"], "PostgreSQL passfile", private=True))}
    if value["sslmode"] == "verify-full" and "sslrootcert" in value:
        parameters["sslrootcert"] = str(protected_path(value["sslrootcert"], "PostgreSQL CA", private=False))
    elif (value["sslmode"] != "disable" or address is None or not address.is_loopback
          or "sslrootcert" in value):
        raise InstallerError("PostgreSQL TLS requires verify-full and a CA; disable is available on loopback only")

    databases = value["databases"]
    if (not isinstance(databases, dict) or not DATABASES <= databases.keys()
            or not databases.keys() <= DATABASES | {"access_logs"}):
        raise InstallerError("PostgreSQL profile requires management and events databases")
    for database in databases.values():
        if (not isinstance(database, dict) or database.keys() != {"name", "user"}
                or any(not isinstance(item, str) or not IDENTIFIER.fullmatch(item)
                       for item in database.values())):
            raise InstallerError("PostgreSQL databases require a name and a role identifier")
    if any(len({db[key] for db in databases.values()}) != len(databases) for key in ("name", "user")):
        raise InstallerError("PostgreSQL database names and roles must each be distinct")
    return parameters, databases


def conninfo(parameters):
    fields = []
    for key, value in parameters.items():
        escaped = str(value).replace("\\", "\\\\").replace("'", "\\'")
        fields.append(f"{key}='{escaped}'")
    return " ".join(fields)


def verify_postgresql(path):
    parameters, databases = load_postgresql(path)
    # The distribution's client launcher may read user-selected cluster files.
    # Prefer the fixed PostgreSQL 17 binary on both supported distributions.
    client = Path("/usr/lib/postgresql/17/bin/psql")
    if client.exists():
        check_path(client.parent)
        trusted_file(client)
    else:
        client = Path("/usr/bin/psql")
    versions = []
    for purpose, database in sorted(databases.items()):
        connection = conninfo({**parameters, "dbname": database["name"], "user": database["user"]})
        try:
            valid = subprocess.run(
                [str(client), "--no-psqlrc", "--no-password", "--quiet", "--no-align",
                 "--tuples-only", "--field-separator=\t", "--set=ON_ERROR_STOP=1",
                 "--dbname", connection, "--command", QUERY],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=25, check=True,
                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
            ).stdout.decode("ascii").strip().split("\t")
        except FileNotFoundError as exc:
            raise InstallerError("install the PostgreSQL client providing /usr/bin/psql") from exc
        except subprocess.TimeoutExpired as exc:
            raise InstallerError(f"PostgreSQL preflight exceeded 25 seconds for {purpose}") from exc
        except subprocess.CalledProcessError as exc:
            raise InstallerError(f"PostgreSQL preflight failed for {purpose} (psql exit {exc.returncode})") from exc
        except (subprocess.SubprocessError, UnicodeError, OSError) as exc:
            raise InstallerError(f"could not verify PostgreSQL access for {purpose}") from exc
        version, *details = valid
        if not version.isascii() or not version.isdecimal() or len(version) > 8 or int(version) < MINIMUM_VERSION:
            raise InstallerError(f"PostgreSQL 17.11 or newer is required for {purpose}")
        if details != [database["name"], database["user"], "off", "f", "read committed",
                       "UTF8", "scram-sha-256", "t", "t"]:
            raise InstallerError(f"PostgreSQL role or database settings are not ready for {purpose}")
        versions.append(int(version))
    return min(versions)
