# infrastructure_files/native/dashboard/prepare-browser.py | rev 1.0.0
# Copyright 2024-2027 Brian Verre, All Rights Reserved.

"""Stage the locked Linux browser test assets on a Debian 13 acquisition host."""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import zipfile
from collections import deque
from pathlib import Path, PurePosixPath


ARCHIVES = {
    "chrome": ("chrome-headless-shell-linux64", "175781202ddace36fc99c5f7ea3d610bb43a6e0bebe318ac61fd4480b0d3f693"),
    "driver": ("chromedriver-linux64", "2c0b1f0fb3d0cbbdbb53616616c28826126e50edf83ef6f52f2688278f8c5c17"),
}
BROWSER_VERSION = "159.0.8154.59"
HERE = Path(__file__).resolve().parent
GUEST_LIBC = {"ld-linux-x86-64.so.2", "libc.so.6", "libm.so.6", "libdl.so.2", "libpthread.so.0",
              "libresolv.so.2", "librt.so.1", "libgcc_s.so.1", "libutil.so.1"}
NSS_MODULES = ("libnssckbi.so", "libsoftokn3.so", "libfreebl3.so", "libfreeblpriv3.so", "libnssdbm3.so")


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def unpack(archive, expected, version_hash, target):
    if sha256(archive) != version_hash:
        raise ValueError(f"unexpected {expected} SHA-256")
    with zipfile.ZipFile(archive) as bundle:
        for member in bundle.infolist():
            path = PurePosixPath(member.filename)
            if path.parts[0] != expected or ".." in path.parts or path.is_absolute():
                raise ValueError(f"unexpected {expected} archive path")
            if member.is_dir() or (len(path.parts) > 2 and path.as_posix() != f"{expected}/locales/en-US.pak"):
                continue
            out = target / path.relative_to(expected)
            out.parent.mkdir(parents=True, exist_ok=True)
            with bundle.open(member) as source, out.open("xb") as dest:
                shutil.copyfileobj(source, dest)
            out.chmod(0o755 if (member.external_attr >> 16) & 0o111 else 0o644)


def linked_libraries(path):
    contents = subprocess.check_output(["readelf", "-d", str(path)], text=True)
    return re.findall(r"\(NEEDED\).*\[([^\]]+)\]", contents)


def stage_runtime(target, debs):
    package_rows = json.loads((HERE / "browser-debian-lock.json").read_text(encoding="utf-8"))
    root = target / ".debian"
    root.mkdir()
    for package in package_rows:
        archive = (debs / package["file"]).resolve()
        if not archive.is_relative_to(debs) or sha256(archive) != package["sha256"]:
            raise ValueError("unexpected Debian runtime package SHA-256")
        subprocess.run(["dpkg-deb", "--extract", str(archive), str(root)], check=True)
    libs = target / "lib"
    libs.mkdir()
    entries = target / "certutil"
    shutil.copy2(root / "usr/bin/certutil", entries)
    cache = {path.name: path for path in (root / "usr/lib/x86_64-linux-gnu").glob("*.so*")}
    executables = [target / "chrome-headless-shell", target / "chromedriver", entries]
    bundled = {p.name for p in target.glob("*.so*")}
    pending = deque([*NSS_MODULES, *(item for p in executables for item in linked_libraries(p))])
    seen = GUEST_LIBC | bundled
    while pending:
        name = pending.popleft()
        if name in seen:
            continue
        seen.add(name)
        path = cache[name].resolve(strict=True)
        if not path.is_relative_to(root):
            raise ValueError(f"Debian library resolves outside verified packages ({name})")
        shutil.copy2(path, libs / name)
        pending.extend(linked_libraries(path))
    fonts = target / "fonts"
    fonts.mkdir()
    for font in sorted((root / "usr/share/fonts/truetype/liberation").glob("*.ttf")):
        shutil.copy2(font, fonts)
    notices = target / "debian-notices"
    notices.mkdir()
    for row in package_rows:
        package = row["package"]
        source = root / "usr/share/doc" / package / "copyright"
        if source.is_file():
            shutil.copyfile(source, notices / package)
    shutil.rmtree(root)
    return package_rows


def main():
    options = argparse.ArgumentParser(description=__doc__)
    options.add_argument("--chrome-zip", type=Path, required=True)
    options.add_argument("--driver-zip", type=Path, required=True)
    options.add_argument("--debs", type=Path, required=True, help="directory of packages from browser-debian-lock.json")
    options.add_argument("--output", type=Path, required=True)
    arguments = options.parse_args()
    output = arguments.output.resolve()
    if output.exists():
        options.error("browser output must be a new directory")
    with tempfile.TemporaryDirectory(prefix=".dashboard-browser-", dir=output.parent) as directory:
        target = Path(directory)
        for arg, key in ((arguments.chrome_zip, "chrome"), (arguments.driver_zip, "driver")):
            unpack(arg, *ARCHIVES[key], target)
        packages = stage_runtime(target, arguments.debs.resolve(strict=True))
        files = {p.relative_to(target).as_posix(): sha256(p) for p in sorted(target.rglob("*")) if p.is_file()}
        (target / "manifest.json").write_text(json.dumps({
            "version": BROWSER_VERSION,
            "debianPackages": packages,
            "sha256": files,
        }, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        os.chmod(target, 0o755)
        target.rename(output)


if __name__ == "__main__":
    main()
