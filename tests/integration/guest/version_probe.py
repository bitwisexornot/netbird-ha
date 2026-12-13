# tests/integration/guest/version_probe.py | rev 1.0.0
# Copyright 2024-2027 Brian Verre, All Rights Reserved.

import argparse
import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from stage01 import LabError, checked_command, emit, require_guest


PACKAGES = {
    "redis": ("8.12.2", "--version"),
    "coturn": ("4.19.2", "--version"),
    "traefik": ("3.8.2", "version"),
    "postgresql": ("17.11", "--version"),
}
PG_ROOT = Path("opt/postgresql/17-root")


def local_file(directory, name):
    if not isinstance(name, str) or not name:
        raise LabError("a staged package path must be a nonempty string")
    path = (directory / name).resolve()
    if not path.is_relative_to(directory) or not path.is_file():
        raise LabError("a staged package path is absent or outside the staged artifact tree")
    return path


def probe(work, runtime, name, artifact):
    version, version_flag = PACKAGES[name]
    if name == "postgresql":
        checked_command(["dpkg-deb", "--extract", str(artifact), str(runtime)], "extract PostgreSQL payload", 20)
        program = runtime / PG_ROOT / "bin/postgres"
    else:
        program = work / name
        shutil.copyfile(artifact, program)
        program.chmod(0o755)

    libraries = [runtime / PG_ROOT / "lib", runtime / "usr/lib/x86_64-linux-gnu", runtime / "lib/x86_64-linux-gnu"]
    user = ["runuser", "-u", "nobody", "--"]
    result = subprocess.run(user + [str(program), version_flag], cwd=work,
                            capture_output=True, check=False, timeout=10, text=True)
    if result.returncode == 127 and "loading shared libraries" in result.stderr:
        loader = ["/lib64/ld-linux-x86-64.so.2", "--library-path", ":".join(map(str, libraries))]
        result = subprocess.run(user + loader + [str(program), version_flag], cwd=work,
                                capture_output=True, check=False, timeout=10, text=True)
    if result.returncode != 0:
        raise LabError(f"native version probe failed with exit {result.returncode}")
    if not re.search(rf"(?<![\d.]){re.escape(version)}(?![\d.])", result.stdout + result.stderr):
        raise LabError(f"native version output did not confirm the expected {version} pin")
    emit(f"package_{name}", "PASS", version=version)


def run(configuration):
    require_guest()
    directory = configuration.resolve().parent
    data = json.loads(configuration.read_text())
    if not isinstance(data, dict) or set(data) - (set(PACKAGES) | {"runtime_packages"}):
        raise LabError("the package probe configuration has unexpected fields")
    runtime_packages = data.get("runtime_packages", [])
    if not isinstance(runtime_packages, list):
        raise LabError("runtime_packages must contain a list of local Debian package paths")

    failed = False
    # The Debian guest's /run tmpfs is small and may be mounted noexec.
    # Use the disposable qcow2 overlay for extracted files and large binaries.
    with tempfile.TemporaryDirectory(prefix="nb-package-probe-", dir="/var/tmp") as path:
        work = Path(path)
        # Only throwaway executables and public package files are copied here.
        # The non-root version processes must be able to traverse this directory.
        work.chmod(0o755)
        runtime = work / "payload"
        runtime.mkdir(mode=0o755)
        for relative in runtime_packages:
            artifact = local_file(directory, relative)
            checked_command(["dpkg-deb", "--extract", str(artifact), str(runtime)], "extract companion runtime package", 20)
        for name in PACKAGES:
            if name not in data:
                emit(f"package_{name}", "SKIP", reason="artifact omitted from the fixture configuration")
                continue
            try:
                probe(work, runtime, name, local_file(directory, data[name]))
            except LabError as exc:
                emit(f"package_{name}", "FAIL", reason=str(exc))
                failed = True
            except (OSError, subprocess.SubprocessError) as exc:
                emit(f"package_{name}", "FAIL", reason=f"probe error ({type(exc).__name__})")
                failed = True
    return int(failed)


def main():
    parser = argparse.ArgumentParser(description="Check staged native package versions inside a QEMU guest")
    parser.add_argument("--config", required=True, type=Path)
    args = parser.parse_args()
    try:
        return run(args.config)
    except LabError as exc:
        emit("packages", "FAIL", reason=str(exc))
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        emit("packages", "FAIL", reason=f"fixture error ({type(exc).__name__})")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
