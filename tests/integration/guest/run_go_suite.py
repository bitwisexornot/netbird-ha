# tests/integration/guest/run_go_suite.py | rev 1.0.0
# Copyright 2024-2027 Brian Verre, All Rights Reserved.

"""Execute precompiled Go test binaries inside a disposable QEMU guest."""

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

from stage01 import LabError, emit, require_guest


def load_suite(manifest):
    cases = json.loads(manifest.read_text(encoding="utf-8"))
    if not isinstance(cases, list) or not cases:
        raise LabError("the test suite must contain at least one case")
    root = manifest.resolve().parent
    suite = []
    names = set()
    for case in cases:
        if not isinstance(case, dict) or case.keys() - {"name", "binary", "run", "timeout"}:
            raise LabError("unexpected test suite case fields")
        name, path = case.get("name"), case.get("binary")
        pattern, timeout = case.get("run", ""), case.get("timeout", 120)
        if (not isinstance(name, str) or not re.fullmatch(r"[a-zA-Z0-9_.-]+", name)
                or name in names or not isinstance(path, str) or not isinstance(pattern, str)
                or type(timeout) is not int or not 1 <= timeout <= 1800):
            raise LabError("invalid or duplicate test suite case")
        names.add(name)
        binary = (root / path).resolve()
        if not binary.is_relative_to(root) or not binary.is_file():
            raise LabError(f"missing staged Go test binary for {name}")
        args = [str(binary), "-test.v", f"-test.timeout={timeout}s"]
        if pattern:
            args.append(f"-test.run={pattern}")
        suite.append((name, binary.parent, args, timeout))
    return suite


def run_suite(manifest):
    failures = 0
    for name, directory, args, timeout in load_suite(manifest):
        try:
            result = subprocess.run(
                args, cwd=directory, timeout=timeout + 10, check=False,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            )
            sys.stdout.buffer.write(result.stdout)
            sys.stdout.flush()
            passed = result.stdout.count(b"--- PASS:")
            skipped = result.stdout.count(b"--- SKIP:")
            success = result.returncode == 0 and passed > 0
            failures += not success
            emit(name, "PASS" if success else "FAIL", exit_code=result.returncode,
                 passed_tests=passed, skipped_tests=skipped)
        except (OSError, subprocess.TimeoutExpired) as exc:
            failures += 1
            emit(name, "FAIL", reason=type(exc).__name__)
    return int(failures != 0)


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("manifest", type=Path)
    options = args.parse_args()
    try:
        require_guest()
        return run_suite(options.manifest)
    except (OSError, ValueError, LabError) as exc:
        emit("go_suite", "FAIL", reason=str(exc) if isinstance(exc, LabError) else type(exc).__name__)
        return 1


if __name__ == "__main__":
    sys.exit(main())
