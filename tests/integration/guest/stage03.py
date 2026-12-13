# stage03.py|tests/integration/guest/stage03.py|rev 1.0.0
# Copyright 2024-2027 Brian Verre, All Rights Reserved.

"""Exercise the native installer and its persistent state in a disposable QEMU guest."""

import argparse
import contextlib
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from stage01 import LabError, checked_command, emit, require_guest, store_private
from version_probe import local_file


GRPC_SOURCE = "grpc-1.86.0.tar.gz"
GRPC_SHA256 = "03d350c8823a82a01612032a564a98d98bf20755d66dbc23107a853c5517cf32"
FIRST = "0.85.1-ha.3.1"
SECOND = "0.85.1-ha.3.2"
BINARIES = ("netbird-server", "redis-server", "redis-cli", "turnserver", "traefik")


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def cli_error(stderr, prefix):
    for line in stderr.decode("utf-8", errors="replace").splitlines():
        if line.casefold().startswith(prefix.casefold()) and len(line) <= 320 and line.isprintable():
            return f" ({line})"
    return ""


def invoke(argv, description, *, timeout=40, error=None, prefix=None):
    try:
        result = subprocess.run(argv, capture_output=True, check=False, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        raise LabError(f"{description} exceeded its bounded deadline") from exc
    detail = cli_error(result.stderr, prefix) if prefix and result.returncode else ""
    if error is None:
        if result.returncode != 0:
            raise LabError(f"{description} returned exit {result.returncode}{detail}")
    elif result.returncode <= 0 or not re.search(error, result.stdout + result.stderr, re.IGNORECASE):
        raise LabError(f"{description} did not return the expected refusal (exit {result.returncode}){detail}")
    return result.stdout


@contextlib.contextmanager
def isolated_network():
    namespace = "nbinstall-" + secrets.token_hex(4)
    checked_command(["ip", "netns", "add", namespace], "create offline namespace")
    try:
        checked_command(["ip", "-n", namespace, "link", "set", "lo", "up"], "enable isolated loopback")
        yield ("ip", "netns", "exec", namespace)
    finally:
        checked_command(["ip", "netns", "delete", namespace], "delete offline namespace")


class InstallerFixture:
    def __init__(self, work, configuration):
        self.work = work
        self.source = configuration.resolve().parent
        self.plan = json.loads(configuration.read_text(encoding="utf-8"))
        if not isinstance(self.plan, dict):
            raise LabError("the guest fixture settings must be a JSON object")
        script = local_file(self.source, self.plan["installer"])
        self.scripts = self.work / "native"
        shutil.copytree(script.parent, self.scripts)
        self.installer = self.scripts / script.name
        staged = (self.source / self.plan["artifact_dir"]).resolve()
        if not staged.is_relative_to(self.source) or not staged.is_dir():
            raise LabError("the payload directory must be inside the staged input tree")
        self.artifacts = self.work / "artifacts"
        (self.artifacts / "bin").mkdir(mode=0o700, parents=True)
        self.root = self.work / "install"
        self.cache = self.work / "cache"
        self.cache.mkdir(mode=0o700)
        self.payload = {}
        for binary in BINARIES:
            relative = f"bin/{binary}"
            artifact = self.artifacts / relative
            shutil.copyfile(local_file(staged, relative), artifact)
            artifact.chmod(0o755)
            self.payload[relative] = {"path": relative, "sha256": digest(artifact), "mode": "executable"}

    def config(self, name, *, release=FIRST, payloads=None, runtime=None, sources=(), cache=None, artifacts=None):
        path = self.work / f"{name}.json"
        settings = {
            "schema": 1,
            "install_root": str(self.root),
            "cache_dir": str(cache or self.cache),
            "artifact_dir": str(artifacts or self.artifacts),
            "release": release,
            "payloads": payloads if payloads is not None else self.payload,
            "sources": list(sources),
        }
        if runtime is not None:
            settings["runtime"] = str(runtime)
        store_private(path, json.dumps(settings))
        return path

    def command(self, config, action, prefix=()):
        return [*prefix, sys.executable, str(self.installer), "--config", str(config), action]

    def run(self, config, action, *, prefix=(), timeout=40, error=None):
        return invoke(self.command(config, action, prefix), f"installer {action}", timeout=timeout, error=error,
                      prefix="native installer:")

    def current(self):
        pointer = self.root / "current"
        return pointer.resolve().name if pointer.is_symlink() else None

    def preflight(self):
        source = local_file(self.source, self.plan["grpc_source"])
        if digest(source) != GRPC_SHA256:
            raise LabError("the test input did not match the pinned native gRPC archive")
        offered = self.artifacts / GRPC_SOURCE
        shutil.copyfile(source, offered)
        offered.chmod(0o644)
        seeded = self.cache / GRPC_SOURCE
        config = self.config("offline", sources=(GRPC_SOURCE,))
        with isolated_network() as offline:
            self.run(config, "check", prefix=offline)
            self.run(config, "dry-run", prefix=offline)
            if self.root.exists():
                raise LabError("check or dry-run created an installation root")
            emit("installer_check_and_dry_run", "PASS", root_untouched=True)

            copied = json.loads(self.run(config, "fetch", prefix=offline))
            offered.unlink()
            cached = json.loads(self.run(config, "fetch", prefix=offline))
            if (copied.get("status"), cached.get("status")) != ("verified-local", "verified-cache"):
                raise LabError("native gRPC fetch did not verify the locally seeded archive and then reuse the cache")
            emit("installer_local_fetch_and_cache_reuse", "PASS")

            extracted = json.loads(self.run(config, "extract-grpc", prefix=offline, timeout=210))
            reused = json.loads(self.run(config, "extract-grpc", prefix=offline, timeout=210))
            if (extracted.get("status"), reused.get("status")) != ("extracted-source-tree", "verified-source-tree"):
                raise LabError("native gRPC extraction did not distinguish verified reuse from initial extraction")
            emit("installer_native_grpc_extract_and_reuse", "PASS", verified_existing_tree=True)
            self.run(config, "stage", prefix=offline, timeout=100)
            if digest(seeded) != GRPC_SHA256 or self.current() is not None:
                raise LabError("offline staging modified the cache or activated a release")
            self.run(config, "stage", prefix=offline, timeout=100)
            emit("installer_offline_cache_reuse", "PASS", archive_verified=True, staged_twice=True)

            absent = self.work / "empty-cache"
            absent.mkdir(mode=0o700)
            unfetchable = self.config("unfetchable", cache=absent, sources=(GRPC_SOURCE,))
            self.run(unfetchable, "fetch", prefix=offline, timeout=55,
                     error=rb"download|fetch|connect|network|resolve|timed out")
            if (absent / GRPC_SOURCE).exists() or self.current() is not None:
                raise LabError("failed retrieval published a cache entry or activated a release")
            emit("installer_fetch_unavailable", "PASS", cache_unpublished=True)

        self.refusals()

    def refusals(self):
        target = "bin/netbird-server"
        valid = self.payload[target]
        missing = {**self.payload, target: {**valid, "path": "bin/missing-stage03-artifact"}}
        config = self.config("missing-payload", release=SECOND, payloads=missing)
        self.run(config, "stage", error=rb"missing|not found|no such file|cannot open")
        emit("installer_missing_input", "PASS")

        corrupt = self.work / "corrupt-artifacts"
        (corrupt / "bin").mkdir(mode=0o700, parents=True)
        with (self.artifacts / target).open("rb") as stream:
            header = stream.read(64)
        (corrupt / target).write_bytes(header + b"changed fixture bytes")
        config = self.config("bad-checksum", release=SECOND, artifacts=corrupt, payloads={target: valid})
        self.run(config, "stage", error=rb"checksum|sha256|sha-256|digest|integrity")
        emit("installer_tampered_input", "PASS")

        changed = {target: {**valid, "sha256": digest(corrupt / target)}}
        immutable = self.config("changed-release", artifacts=corrupt, payloads=changed)
        self.run(immutable, "stage", error=rb"already exists with different payload contents")
        emit("installer_release_overwrite_refusal", "PASS")

        wrong_arch = header[:18] + (183).to_bytes(2, "little") + header[20:]
        (corrupt / target).write_bytes(wrong_arch)
        invalid = {target: {**valid, "sha256": digest(corrupt / target)}}
        config = self.config("bad-architecture", release=SECOND, artifacts=corrupt, payloads=invalid)
        self.run(config, "stage", error=rb"amd64 ELF")
        emit("installer_incompatible_binary_abi", "PASS")

        config = self.config("bad-owner", release=SECOND)
        os.chown(config, 65534, 65534)
        self.run(config, "check", error=rb"private input must be owned by the installer")
        emit("installer_invalid_ownership", "PASS")

        if self.current() is not None:
            raise LabError("a preflight test activated a release")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", choices=("preflight", "lifecycle"))
    parser.add_argument("--config", required=True, type=Path)
    args = parser.parse_args()
    try:
        require_guest()
        os.umask(0o077)
        # Native installer security rejects writable ancestors such as /var/tmp.
        # The VM's /var/lib is root protected and backed by the disposable overlay.
        with tempfile.TemporaryDirectory(prefix="nb-installer-", dir="/var/lib") as directory:
            work = Path(directory)
            work.chmod(0o755)
            fixture = InstallerFixture(work, args.config)
            if args.case == "preflight":
                fixture.preflight()
            else:
                from stage03_lifecycle import run_lifecycle

                run_lifecycle(fixture)
        emit("installer_test_state_cleanup", "PASS")
    except LabError as exc:
        emit(args.case, "FAIL", reason=str(exc))
        return 1
    except (OSError, KeyError, ValueError, TypeError, subprocess.SubprocessError) as exc:
        emit(args.case, "FAIL", reason=f"fixture error ({type(exc).__name__})")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
