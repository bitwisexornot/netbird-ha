# install_site.py|infrastructure_files/native/dashboard/install_site.py|rev 4.1.0
"""Install one signed Dashboard export on a fresh edge host."""

import argparse
import importlib.util
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import subprocess
import tarfile
import tempfile

MAX_BYTES = 512 << 20
MAX_MEMBERS = 40000
ROOT = Path("/srv/netbranch")
KEY = Path("/etc/netbranch/dashboard-release.pem")
CONFIG = Path("/etc/netbranch/dashboard.json")


def verify_key():
    for entry in (KEY, *KEY.parents):
        metadata = entry.lstat()
        required = stat.S_ISREG if entry == KEY else stat.S_ISDIR
        if metadata.st_uid or metadata.st_mode & 0o022 or not required(metadata.st_mode):
            raise ValueError("unsafe release trust anchor")


def extract(bundle, site):
    seen = set()
    remaining = MAX_BYTES
    with tarfile.open(bundle, "r:gz") as archive:
        for entry in archive:
            name = PurePosixPath(entry.name)
            if (not name.parts or name.parts[0] != "site" or ".." in name.parts or
                    name in seen or len(seen) >= MAX_MEMBERS or entry.size < 0 or
                    entry.size > remaining or not (entry.isdir() or entry.isreg())):
                raise ValueError("invalid site archive entry")
            seen.add(name)
            remaining -= entry.size
            dest = site.joinpath(*name.parts[1:])
            if entry.isdir():
                dest.mkdir(parents=True, exist_ok=True)
            else:
                dest.parent.mkdir(parents=True, exist_ok=True)
                with archive.extractfile(entry) as source, dest.open("xb") as output:
                    shutil.copyfileobj(source, output)
                dest.chmod(0o644)
    spec = importlib.util.spec_from_file_location("dashboard_serve", Path(__file__).with_name("serve.py"))
    serve = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(serve)
    serve.verify_site(site, CONFIG)
    for entry in site.rglob("*"):
        if entry.is_dir():
            entry.chmod(0o755)
    site.chmod(0o755)


def service_directory(entry):
    metadata = entry.lstat()
    if (metadata.st_uid or metadata.st_mode & 0o022 or not stat.S_ISDIR(metadata.st_mode)
            or not metadata.st_mode & stat.S_IXOTH):
        raise ValueError("unsafe or inaccessible installation directory")


def install(bundle, signature):
    verify_key()
    for parent in reversed(ROOT.parents):
        service_directory(parent)
    try:
        ROOT.mkdir(mode=0o755)
    except FileExistsError:
        pass
    else:
        # A restrictive operator umask must not block the service's DynamicUser.
        ROOT.chmod(0o755)
    service_directory(ROOT)
    target = ROOT / "site"
    if target.exists() or target.is_symlink():
        raise ValueError("site destination occupied")
    with tempfile.TemporaryDirectory(prefix=".verify-", dir=ROOT) as directory:
        private = Path(directory)
        # Copy before verification. The release owner cannot switch archives
        # between signature verification and extraction.
        saved = private / "site.tar.gz"
        with bundle.open("rb") as source, saved.open("xb") as out:
            if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
                raise ValueError("regular file required")
            remaining = MAX_BYTES
            while data := source.read(1 << 20):
                remaining -= len(data)
                if remaining < 0:
                    raise ValueError("Dashboard release too large")
                out.write(data)
        subprocess.run(["/usr/bin/openssl", "pkeyutl", "-verify", "-rawin", "-pubin",
                        "-inkey", str(KEY), "-sigfile", str(signature), "-in", str(saved)],
                       check=True)
        extract(saved, private / "site")
        (private / "site").rename(target)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("signature", type=Path)
    args = parser.parse_args()
    if os.getuid() != 0:
        parser.error("install as root")
    try:
        install(args.archive, args.signature)
    except (OSError, ValueError, tarfile.TarError, subprocess.CalledProcessError):
        parser.exit(1, "Dashboard signature, site layout or installation rejected\n")
    print("Dashboard site installed")


if __name__ == "__main__":
    main()
