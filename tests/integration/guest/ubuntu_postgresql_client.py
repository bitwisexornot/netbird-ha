# ubuntu_postgresql_client.py|tests/integration/guest/ubuntu_postgresql_client.py|rev 1.0.0

"""Install the locked Ubuntu libpq client in a disposable offline guest."""

import argparse
import re
import subprocess
import tempfile
from pathlib import Path

from stage01 import LabError, checked_command, emit, require_guest
from stage03 import digest


PACKAGES = {"libpq5", "postgresql-client-18", "postgresql-client-common"}


def install_client(directory):
    if not {"ID=ubuntu", 'VERSION_ID="26.04"'} <= set(Path("/etc/os-release").read_text().splitlines()):
        raise LabError("the client fixture requires Ubuntu 26.04")

    packages = {}
    for line in (directory / "ubuntu-packages.lock.tsv").read_text().splitlines():
        name, version, checksum, filename = line.split("\t")
        if (name not in PACKAGES or name in packages or not re.fullmatch(r"[0-9a-f]{64}", checksum)
                or not re.fullmatch(rf"{name}_[A-Za-z0-9.+~:-]+_(?:all|amd64)\.deb", filename)):
            raise LabError("unexpected Ubuntu client package lock entry")
        package = directory / "debs" / filename
        if digest(package) != checksum:
            raise LabError("Ubuntu client package failed SHA-256 verification")
        packages[name] = (version, package)
    if packages.keys() != PACKAGES:
        raise LabError("Ubuntu client package lock is incomplete")

    # Local .deb arguments still use APT's file acquisition step. Remove every
    # repository and package list so this step can only read those arguments.
    with tempfile.TemporaryDirectory(prefix="netbranch-empty-apt-") as lists:
        result = subprocess.run(
            ["apt-get", "-y", "--no-install-recommends", "-o", "Dir::Etc::sourcelist=/dev/null",
             "-o", "Dir::Etc::sourceparts=/dev/null", "-o", f"Dir::State::lists={lists}",
             "-o", "Dpkg::Use-Pty=0", "install", *(str(package) for _, package in packages.values())],
            capture_output=True, check=False, text=True, timeout=110,
        )
    if result.returncode:
        detail = next((line for line in result.stderr.splitlines() if line.startswith("E: ")), "")
        raise LabError(f"offline Ubuntu client installation exited {result.returncode}. {detail[:240]}")
    for name, (expected, _) in packages.items():
        installed = checked_command(["dpkg-query", "-W", "-f=${Status}\t${Version}", name], f"check {name}")
        if installed.decode() != f"install ok installed\t{expected}":
            raise LabError("installed Ubuntu client version differs from the lock")
    installed = checked_command(["dpkg-query", "-W", "-f=${db:Status-Status}\t${Package}\n"], "inspect Ubuntu packages")
    if re.search(rb"^installed\tpostgresql-[0-9]+$", installed, re.MULTILINE):
        raise LabError("the installer guest unexpectedly contains a PostgreSQL server")
    version = checked_command(["/usr/bin/psql", "--version"], "check Ubuntu psql").decode().strip()
    emit("ubuntu_native_psql", "PASS", os="Ubuntu 26.04", client=version,
         packages={name: value for name, (value, _) in packages.items()}, local_server_installed=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("packages", type=Path)
    try:
        require_guest()
        install_client(parser.parse_args().packages.resolve())
    except LabError as exc:
        emit("ubuntu_native_psql", "FAIL", reason=str(exc))
        return 1
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        emit("ubuntu_native_psql", "FAIL", reason=f"fixture error ({type(exc).__name__})")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
