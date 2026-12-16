# stage03.py|tests/integration/guest/stage03.py|rev 1.0.0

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


LOCKED_SOURCE = "go-redis-9.24.1.zip"
FIRST = "0.85.1-ha.3.1"
SECOND = "0.85.1-ha.3.2"
BINARIES = ("netbranch-server", "redis-server", "redis-cli", "turnserver", "traefik")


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
    def __init__(self, work, configuration, postgres):
        self.work = work
        self.postgres = postgres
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
        self.downloads = self.work / "sources"
        self.downloads.mkdir(mode=0o700)
        self.payload = {}
        binaries = self.plan.get("binaries", ["netbranch-server"])
        if (not isinstance(binaries, list) or "netbranch-server" not in binaries
                or any(binary not in BINARIES for binary in binaries) or len(set(binaries)) != len(binaries)):
            raise LabError("invalid installer fixture binary selection")
        for binary in binaries:
            relative = f"bin/{binary}"
            artifact = self.artifacts / relative
            shutil.copyfile(local_file(staged, relative), artifact)
            artifact.chmod(0o755)
            self.payload[relative] = {"path": relative, "sha256": digest(artifact), "mode": "executable"}

    def config(self, name, *, release=FIRST, payloads=None, runtime=None, sources=(), source_dir=None, artifacts=None):
        path = self.work / f"{name}.json"
        settings = {
            "schema": 1,
            "install_root": str(self.root),
            "artifact_dir": str(artifacts or self.artifacts),
            "release": release,
            "payloads": payloads if payloads is not None else self.payload,
            "postgresql": str(self.postgres.profile),
        }
        if sources:
            settings.update(sources=list(sources), source_dir=str(source_dir or self.downloads))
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
        source = local_file(self.source, self.plan["source_archive"])
        offered = self.downloads / LOCKED_SOURCE
        shutil.copyfile(source, offered)
        offered.chmod(0o644)
        original_digest = digest(offered)
        config = self.config("offline", sources=(LOCKED_SOURCE,))
        self.run(config, "check")
        self.run(config, "dry-run")
        if self.root.exists():
            raise LabError("check or dry-run created an installation root")
        emit("installer_check_and_dry_run", "PASS", root_untouched=True)

        with isolated_network() as offline:
            verified = json.loads(self.run(config, "fetch", prefix=offline))
            if verified != {"sources": [LOCKED_SOURCE], "status": "verified"} or digest(offered) != original_digest:
                raise LabError("source fetch did not preserve its verified local input")
            emit("installer_offline_source_verification", "PASS")

            absent = self.work / "missing-sources"
            unfetchable = self.config("unfetchable", source_dir=absent, sources=(LOCKED_SOURCE,))
            self.run(unfetchable, "fetch", prefix=offline, timeout=55,
                     error=rb"download|fetch|connect|network|resolve|timed out")
            if (absent / LOCKED_SOURCE).exists() or self.current() is not None:
                raise LabError("failed retrieval published an archive or activated a release")
            emit("installer_fetch_unavailable", "PASS", archive_unpublished=True)

        self.run(config, "prepare", timeout=100)
        self.run(config, "prepare", timeout=100)
        if digest(offered) != original_digest or self.current() is not None:
            raise LabError("preparation modified the verified source or activated a release")
        emit("installer_offline_prepare_reuse", "PASS", archive_verified=True, prepared_twice=True)
        self.refusals()

    def refusals(self):
        target = "bin/netbranch-server"
        valid = self.payload[target]
        missing = {**self.payload, target: {**valid, "path": "bin/missing-stage03-artifact"}}
        config = self.config("missing-payload", release=SECOND, payloads=missing)
        self.run(config, "prepare", error=rb"missing|not found|no such file|cannot open")
        emit("installer_missing_input", "PASS")

        corrupt = self.work / "corrupt-artifacts"
        (corrupt / "bin").mkdir(mode=0o700, parents=True)
        with (self.artifacts / target).open("rb") as stream:
            header = stream.read(64)
        (corrupt / target).write_bytes(header + b"changed fixture bytes")
        config = self.config("bad-checksum", release=SECOND, artifacts=corrupt, payloads={target: valid})
        self.run(config, "prepare", error=rb"checksum|sha256|sha-256|digest|integrity")
        emit("installer_tampered_input", "PASS")

        changed = {target: {**valid, "sha256": digest(corrupt / target)}}
        immutable = self.config("changed-release", artifacts=corrupt, payloads=changed)
        self.run(immutable, "prepare", error=rb"already exists with different payload contents")
        emit("installer_release_overwrite_refusal", "PASS")

        wrong_arch = header[:18] + (183).to_bytes(2, "little") + header[20:]
        (corrupt / target).write_bytes(wrong_arch)
        invalid = {target: {**valid, "sha256": digest(corrupt / target)}}
        config = self.config("bad-architecture", release=SECOND, artifacts=corrupt, payloads=invalid)
        self.run(config, "prepare", error=rb"amd64 ELF")
        emit("installer_incompatible_binary_abi", "PASS")

        config = self.config("bad-owner", release=SECOND)
        os.chown(config, 65534, 65534)
        self.run(config, "check", error=rb"private input must be owned by the installer")
        emit("installer_invalid_ownership", "PASS")

        if self.current() is not None:
            raise LabError("a preflight test activated a release")


@contextlib.contextmanager
def installer_fixture(work, configuration):
    from installer_postgres import PACKAGE_PATHS, preinstalled_postgres

    plan = json.loads(configuration.read_text(encoding="utf-8"))
    if not isinstance(plan, dict):
        raise LabError("the guest fixture settings must be a JSON object")
    package_paths = {"postgres_deb": plan.get("postgres_package", PACKAGE_PATHS["postgres_deb"]),
                     "libicu_deb": plan.get("libicu_package", PACKAGE_PATHS["libicu_deb"])}
    with preinstalled_postgres(work, configuration.resolve().parent, package_paths) as postgres:
        yield InstallerFixture(work, configuration, postgres)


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
            with installer_fixture(work, args.config) as fixture:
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
