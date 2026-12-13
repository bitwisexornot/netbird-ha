# install.py|infrastructure_files/native/install.py|rev 1.0.0
# Copyright 2024-2027 Brian Verre, All Rights Reserved.

"""Verify source inputs and stage native NetBird HA release generations."""

import argparse
import contextlib
import dataclasses
import fcntl
import hashlib
import itertools
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import struct
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request

from activation import InstallerError, activate, preflight, recover, stage

GRPC = "grpc-1.86.0.tar.gz"
GRPC_TREE = "grpc-1.86.0"
GRPC_URL = "https://github.com/grpc/grpc/archive/refs/tags/v1.86.0.tar.gz"
GRPC_REDIRECT = "https://codeload.github.com/grpc/grpc/tar.gz/refs/tags/v1.86.0"
GRPC_SHA256 = "03d350c8823a82a01612032a564a98d98bf20755d66dbc23107a853c5517cf32"
LOCK_PATH = Path(__file__).with_name("sources.lock.json")
NOFOLLOW = os.O_CLOEXEC | os.O_NOFOLLOW
READDIR = NOFOLLOW | os.O_RDONLY | os.O_DIRECTORY
READFILE = NOFOLLOW | os.O_RDONLY | os.O_NONBLOCK
MAX_CONTROL_SIZE = 256 * 1024
MAX_PAYLOAD_SIZE = 512 * 1024 * 1024
MAX_SOURCE_ENTRIES = 16000
MAX_SOURCE_BYTES = 128 * 1024 * 1024


@dataclasses.dataclass(frozen=True)
class Payload:
    target: PurePosixPath
    source: PurePosixPath
    sha256: str
    executable: bool


@dataclasses.dataclass(frozen=True)
class Settings:
    install_root: Path
    cache_dir: Path
    artifact_dir: Path
    release: str
    payloads: tuple[Payload, ...]
    runtime: Path | None
    sources: tuple[str, ...]


def checked_fields(value, required, optional, label):
    if not isinstance(value, dict):
        raise InstallerError(f"{label} must be an object")
    if required - value.keys() or value.keys() - required - optional:
        raise InstallerError(f"{label} has missing or unexpected fields")


def unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise InstallerError("duplicate JSON key")
    return result


def parse_json(stream):
    raw = stream.read(MAX_CONTROL_SIZE + 1)
    if len(raw) > MAX_CONTROL_SIZE:
        raise InstallerError("control file exceeds 256 KiB")
    try:
        return json.loads(raw, object_pairs_hook=unique_object)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise InstallerError("invalid control JSON") from exc


def absolute_path(value, label):
    if not isinstance(value, str) or not value.startswith("/") or value.startswith("//") or value == "/":
        raise InstallerError(f"{label} must be an absolute path below the filesystem root")
    path = Path(value)
    if str(path) != value or ".." in path.parts or any(ord(character) < 32 for character in value):
        raise InstallerError(f"{label} must be a canonical filesystem path")
    return path


def relative_path(value, label):
    if not isinstance(value, str) or not value or any(ord(character) < 32 for character in value):
        raise InstallerError(f"{label} must be a nonempty relative path")
    path = PurePosixPath(value)
    if path.is_absolute() or str(path) != value or value == "." or ".." in path.parts:
        raise InstallerError(f"{label} must be a canonical relative path")
    return path


@contextlib.contextmanager
def directory_fd(path, *, trusted=False):
    """Walk every component without following symlinks."""
    fd = os.open("/", READDIR)
    try:
        for part in path.parts[1:]:
            child = os.open(part, READDIR, dir_fd=fd)
            os.close(fd)
            fd = child
            if trusted:
                metadata = os.fstat(fd)
                mode = stat.S_IMODE(metadata.st_mode)
                if metadata.st_uid not in {0, os.geteuid()} or (mode & 0o022 and not mode & stat.S_ISVTX):
                    raise InstallerError("directory hierarchy is not protected from other writers")
        yield fd
    finally:
        os.close(fd)


@contextlib.contextmanager
def source_file(root, relative, *, private=False):
    with directory_fd(root.joinpath(*relative.parts[:-1])) as parent:
        fd = os.open(relative.name, READFILE, dir_fd=parent)
        with os.fdopen(fd, "rb") as stream:
            metadata = os.fstat(stream.fileno())
            if not stat.S_ISREG(metadata.st_mode):
                raise InstallerError("input must be a regular file")
            if private and (metadata.st_uid != os.geteuid() or metadata.st_nlink != 1
                            or stat.S_IMODE(metadata.st_mode) not in {0o400, 0o600}):
                raise InstallerError("private input must be owned by the installer and mode 0400 or 0600")
            yield stream


def require_owned_directory(path, *, create=False):
    """Require private cache ownership and trusted parent write permissions."""
    with directory_fd(path.parent, trusted=True) as parent:
        if create:
            try:
                os.mkdir(path.name, 0o700, dir_fd=parent)
            except FileExistsError:
                pass
            else:
                os.fsync(parent)
        child = os.open(path.name, READDIR, dir_fd=parent)
        try:
            metadata = os.fstat(child)
            if metadata.st_uid != os.geteuid() or stat.S_IMODE(metadata.st_mode) != 0o700:
                raise InstallerError("directory must be owned by the installer and mode 0700")
        finally:
            os.close(child)


def valid_sha256(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def settings_from_file(path, action):
    path = absolute_path(str(path), "configuration path")
    with source_file(path.parent, PurePosixPath(path.name), private=True) as stream:
        data = parse_json(stream)
    checked_fields(data,
                   {"schema", "install_root", "cache_dir", "artifact_dir", "release"},
                   {"payloads", "runtime", "sources"}, "installer configuration")
    if type(data["schema"]) is not int or data["schema"] != 1:
        raise InstallerError("installer configuration schema must be 1")
    release = data["release"]
    if not isinstance(release, str) or re.fullmatch(r"[0-9A-Za-z][0-9A-Za-z._+-]{0,79}", release) is None:
        raise InstallerError("invalid release identifier")
    items = data.get("payloads", {})
    if not isinstance(items, dict) or len(items) > 256:
        raise InstallerError("payloads must be an object with at most 256 target files")
    payloads = []
    for target, entry in sorted(items.items()):
        checked_fields(entry, {"path", "sha256", "mode"}, set(), "payload entry")
        destination = relative_path(target, "payload target")
        if destination.parts[0] not in {"bin", "share"} or len(destination.parts) < 2:
            raise InstallerError("payload targets must be under bin/ or share/")
        source = relative_path(entry["path"], "payload path")
        if not valid_sha256(entry["sha256"]) or entry["mode"] not in ("data", "executable"):
            raise InstallerError("payload entries require a SHA-256 and data or executable mode")
        if (entry["mode"] == "executable") != (destination.parts[0] == "bin"):
            raise InstallerError("bin/ payloads must be executable and share/ payloads must be data")
        payloads.append(Payload(destination, source, entry["sha256"], entry["mode"] == "executable"))
    targets = {payload.target for payload in payloads}
    if action in {"check", "dry-run", "stage"} and PurePosixPath("bin/netbird-server") not in targets:
        raise InstallerError("required payload bin/netbird-server is missing")
    if any(targets.intersection(target.parents) for target in targets):
        raise InstallerError("payload targets must not overlap")
    sources = data.get("sources", [])
    if not isinstance(sources, list) or any(not isinstance(name, str) for name in sources):
        raise InstallerError("sources must be an array of locked artifact names")
    if len(set(sources)) != len(sources):
        raise InstallerError("sources must not contain duplicate artifact names")
    runtime = absolute_path(data["runtime"], "runtime configuration") if "runtime" in data else None
    roots = [absolute_path(data[name], name) for name in ("install_root", "cache_dir", "artifact_dir")]
    if any(left == right or left in right.parents or right in left.parents
           for left, right in itertools.combinations(roots, 2)):
        raise InstallerError("install, cache and artifact directories must be disjoint")
    return Settings(*roots, release, tuple(payloads), runtime, tuple(sources))


def source_lock():
    with LOCK_PATH.open("rb") as stream:
        data = parse_json(stream)
    checked_fields(data, {"schema", "artifacts"}, set(), "source lock")
    if type(data["schema"]) is not int or data["schema"] != 1 or not isinstance(data["artifacts"], dict):
        raise InstallerError("unsupported source lock")
    for name, entry in data["artifacts"].items():
        if len(relative_path(name, "locked artifact").parts) != 1:
            raise InstallerError("locked artifacts must be basenames")
        checked_fields(entry, {"sha256", "bytes"}, {"url", "commit"}, "locked artifact")
        if not valid_sha256(entry["sha256"]) or type(entry["bytes"]) is not int or not 0 < entry["bytes"] <= MAX_PAYLOAD_SIZE:
            raise InstallerError("invalid locked artifact digest or size")
        if name != GRPC and "url" in entry:
            raise InstallerError("only the pinned native gRPC input may declare a URL")
    grpc = data["artifacts"].get(GRPC, {})
    if grpc != {
        "sha256": GRPC_SHA256, "bytes": 16459844, "url": GRPC_URL,
        "commit": "a7de7690dfd1a3d94cf77d36399b18f35cf94052",
    }:
        raise InstallerError("native gRPC source pin does not match this installer")
    return data["artifacts"]


def consume(stream, expected, *, size=None, output=None, executable=False, deadline=None):
    digest = hashlib.sha256()
    total = 0
    read = stream.read if deadline is None else stream.read1
    block_size = 1024 * 1024 if deadline is None else 64 * 1024
    while block := read(block_size):
        if total == 0 and executable:
            if len(block) < 20 or block[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<H", block, 18)[0] != 62:
                raise InstallerError("executable payload is not little-endian Linux amd64 ELF")
        total += len(block)
        if total > (size if size is not None else MAX_PAYLOAD_SIZE):
            raise InstallerError("input exceeds its allowed size")
        if deadline is not None and time.monotonic() > deadline:
            raise InstallerError("native gRPC transfer timed out")
        digest.update(block)
        if output is not None:
            output.write(block)
    if (size is not None and size != total) or (executable and total == 0) or digest.hexdigest() != expected:
        raise InstallerError("input SHA-256 or size does not match the lock")


def verify_source(directory, name, entry, *, private=False):
    with source_file(directory, PurePosixPath(name), private=private) as stream:
        consume(stream, entry["sha256"], size=entry["bytes"])


def validate_sources(settings, lock, *, prefer_cache=True):
    for name in settings.sources:
        if name not in lock:
            raise InstallerError("artifact name is absent from the committed source lock")
        try:
            if name == GRPC and prefer_cache and os.path.lexists(settings.cache_dir / name):
                require_owned_directory(settings.cache_dir)
                verify_source(settings.cache_dir, name, lock[name], private=True)
            else:
                verify_source(settings.artifact_dir, name, lock[name])
        except FileNotFoundError as exc:
            raise InstallerError(f"required local source is missing: {name}") from exc
        except InstallerError as exc:
            raise InstallerError(f"{name}: {exc}") from exc


def check_payloads(settings, destination=None):
    for payload in settings.payloads:
        try:
            with source_file(settings.artifact_dir, payload.source) as source:
                if destination is None:
                    consume(source, payload.sha256, executable=payload.executable)
                    continue
                target = destination / payload.target
                target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                with target.open("xb") as output:
                    consume(source, payload.sha256, output=output, executable=payload.executable)
                    output.flush()
                    os.fchmod(output.fileno(), 0o555 if payload.executable else 0o444)
                    os.fsync(output.fileno())
        except FileNotFoundError as exc:
            raise InstallerError(f"required payload is missing: {payload.target}") from exc
        except InstallerError as exc:
            raise InstallerError(f"{payload.target}: {exc}") from exc


def sync_directory(path):
    with directory_fd(path) as directory:
        os.fsync(directory)


@contextlib.contextmanager
def cache_lock(directory, *, create=True):
    require_owned_directory(directory, create=create)
    with directory_fd(directory) as parent:
        fd = os.open(".source.lock", NOFOLLOW | os.O_RDWR | os.O_CREAT, 0o600, dir_fd=parent)
        try:
            metadata = os.fstat(fd)
            if (not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1
                    or metadata.st_uid != os.geteuid() or stat.S_IMODE(metadata.st_mode) != 0o600):
                raise InstallerError("unsafe gRPC cache lock file")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield
        except BlockingIOError as exc:
            raise InstallerError("gRPC source cache is busy") from exc
        finally:
            os.close(fd)


class GrpcRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, file_pointer, code, message, headers, url):
        if request.full_url != GRPC_URL or url != GRPC_REDIRECT:
            raise InstallerError("native gRPC fetch returned an unapproved redirect")
        return super().redirect_request(request, file_pointer, code, message, headers, url)


def download_grpc(output, entry):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), GrpcRedirect())
    request = urllib.request.Request(GRPC_URL, headers={"Accept-Encoding": "identity"})
    try:
        with opener.open(request, timeout=12) as response:
            if response.geturl() not in {GRPC_URL, GRPC_REDIRECT} or response.status != 200:
                raise InstallerError("native gRPC fetch returned an unexpected response")
            consume(response, entry["sha256"], size=entry["bytes"],
                    output=output, deadline=time.monotonic() + 90)
    except (urllib.error.URLError, TimeoutError) as exc:
        raise InstallerError(f"native gRPC fetch unavailable; pre-stage {GRPC} to continue offline") from exc


def populate_grpc(settings, entry):
    cache = settings.cache_dir
    with cache_lock(cache):
        destination = cache / GRPC
        if os.path.lexists(destination):
            verify_source(cache, GRPC, entry, private=True)
            return "verified-cache"
        with tempfile.TemporaryDirectory(prefix=".source-", dir=cache) as scratch:
            temporary = Path(scratch) / GRPC
            with temporary.open("xb") as output:
                try:
                    with source_file(settings.artifact_dir, PurePosixPath(GRPC)) as source:
                        consume(source, entry["sha256"], size=entry["bytes"], output=output)
                    origin = "verified-local"
                except FileNotFoundError:
                    download_grpc(output, entry)
                    origin = "verified-download"
                output.flush()
                os.fchmod(output.fileno(), 0o600)
                os.fsync(output.fileno())
            os.replace(temporary, destination)
            sync_directory(cache)
        return origin


def safe_link_target(path, records):
    parts = list(path.parent.parts)
    remaining = records[path].linkname.split("/")
    traversed = 0
    while remaining:
        part = remaining.pop(0)
        if part == "..":
            if not parts:
                raise InstallerError("gRPC symbolic link escapes its source tree")
            parts.pop()
        elif part not in {"", "."}:
            candidate = records.get(PurePosixPath(*parts, part))
            if candidate is None or not candidate.issym():
                parts.append(part)
                continue
            traversed += 1
            if traversed > 40:
                raise InstallerError("gRPC archive contains a symbolic-link cycle")
            remaining[:0] = candidate.linkname.split("/")


def tar_records(archive):
    records = {}
    total = 0
    for member in archive:
        path = relative_path(member.name, "gRPC tar member")
        if path.parts[0] != GRPC_TREE or len(records) >= MAX_SOURCE_ENTRIES:
            raise InstallerError("gRPC archive layout or entry count is invalid")
        name = PurePosixPath(*path.parts[1:])
        if name in records or member.sparse is not None or not (member.isdir() or member.isfile() or member.issym()):
            raise InstallerError("gRPC archive contains a duplicate or unsupported entry")
        if member.issym() and (not member.linkname or member.linkname.startswith("/")
                               or any(ord(character) < 32 for character in member.linkname)):
            raise InstallerError("gRPC archive contains an invalid symbolic link")
        total += member.size
        if total > MAX_SOURCE_BYTES:
            raise InstallerError("gRPC source tree exceeds its extraction size budget")
        records[name] = member
    tree_root = records.get(PurePosixPath("."))
    if tree_root is None or not tree_root.isdir():
        raise InstallerError("gRPC archive misses its source root")
    for name, member in records.items():
        for ancestor in name.parents:
            if ancestor not in records or not records[ancestor].isdir():
                raise InstallerError("gRPC archive member has an unsafe directory ancestor")
        if member.issym():
            safe_link_target(name, records)
    return records


def validate_extracted(destination, records, archive):
    found = {PurePosixPath(".")}
    for base, directories, files in os.walk(destination, followlinks=False):
        found.update(PurePosixPath((Path(base) / name).relative_to(destination)) for name in directories + files)
    if found != records.keys():
        raise InstallerError("existing gRPC source tree has missing or unrecognized entries")
    for name, member in records.items():
        path = destination / name
        metadata = path.lstat()
        if metadata.st_uid != os.geteuid():
            raise InstallerError("existing gRPC source tree has unexpected ownership")
        if member.isdir() and stat.S_ISDIR(metadata.st_mode) and stat.S_IMODE(metadata.st_mode) == 0o700:
            continue
        if member.issym() and stat.S_ISLNK(metadata.st_mode) and os.readlink(path) == member.linkname:
            continue
        expected_mode = 0o700 if member.mode & 0o111 else 0o600
        if (member.isfile() and stat.S_ISREG(metadata.st_mode) and metadata.st_nlink == 1
                and stat.S_IMODE(metadata.st_mode) == expected_mode):
            with archive.extractfile(member) as original:
                expected = hashlib.file_digest(original, "sha256").hexdigest()
            with source_file(destination, name) as actual:
                if hashlib.file_digest(actual, "sha256").hexdigest() == expected:
                    continue
        raise InstallerError("existing gRPC source tree failed verification")


def extract_source(settings, entry):
    cache = settings.cache_dir
    with cache_lock(cache, create=False):
        with source_file(cache, PurePosixPath(GRPC), private=True) as stream:
            consume(stream, entry["sha256"], size=entry["bytes"])
            stream.seek(0)
            with tarfile.open(fileobj=stream, mode="r:gz") as archive:
                records = tar_records(archive)
                destination = cache / GRPC_TREE
                if os.path.lexists(destination):
                    if destination.is_symlink() or not destination.is_dir():
                        raise InstallerError("existing gRPC source destination is unsafe")
                    validate_extracted(destination, records, archive)
                    return "verified-source-tree"
                with tempfile.TemporaryDirectory(prefix=".extract-", dir=cache) as scratch:
                    tree = Path(scratch) / GRPC_TREE
                    for name, member in sorted(records.items(), key=lambda item: len(item[0].parts)):
                        if member.isdir():
                            (tree / name).mkdir(mode=0o700)
                    for name, member in records.items():
                        path = tree / name
                        if member.isfile():
                            with archive.extractfile(member) as source, path.open("xb") as output:
                                shutil.copyfileobj(source, output)
                                os.fchmod(output.fileno(), 0o700 if member.mode & 0o111 else 0o600)
                                output.flush()
                                os.fsync(output.fileno())
                        elif member.issym():
                            path.symlink_to(member.linkname)
                    for name, member in sorted(records.items(), key=lambda item: -len(item[0].parts)):
                        if member.isdir():
                            sync_directory(tree / name)
                    os.rename(tree, destination)
                    sync_directory(cache)
        return "extracted-source-tree"


def install(settings, action):
    lock = source_lock()
    if action == "fetch":
        return {"source": GRPC, "status": populate_grpc(settings, lock[GRPC])}
    if action == "extract-grpc":
        return {"source": GRPC, "status": extract_source(settings, lock[GRPC])}

    if action in {"check", "dry-run", "stage"}:
        runtime = None if action == "stage" else settings.runtime
        platform = preflight(settings.install_root, runtime)
        validate_sources(settings, lock)
        if action != "stage":
            check_payloads(settings)
            result = {"status": "verified", "release": settings.release, "platform": platform,
                      "sources": len(settings.sources), "payloads": len(settings.payloads)}
            if action == "dry-run":
                result["plan"] = ["stage", "prepare services", "activate"]
            return result
        with tempfile.TemporaryDirectory(prefix="netbird-ha-prepare-", dir="/tmp") as scratch:
            tree = Path(scratch) / "release"
            tree.mkdir(mode=0o700)
            check_payloads(settings, tree)
            stage(settings.install_root, settings.release, tree)
        return {"status": "staged", "release": settings.release}

    if settings.runtime is None:
        raise InstallerError("activate and recover require a protected runtime configuration file")
    if action == "activate":
        return activate(settings.install_root, settings.release, settings.runtime)
    return recover(settings.install_root, settings.runtime)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, help="absolute path to mode 0400 or 0600 installer JSON")
    parser.add_argument("action", choices=("check", "dry-run", "fetch", "extract-grpc", "stage", "activate", "recover"))
    options = parser.parse_args()
    # Staged executables and their generation directories are readable by service users.
    # Controls and caches set narrower permissions when created.
    os.umask(0o022)
    try:
        settings = settings_from_file(options.config, options.action)
        print(json.dumps(install(settings, options.action), sort_keys=True))
        return 0
    except InstallerError as exc:
        print(f"native installer: {exc}", file=sys.stderr)
    except (OSError, tarfile.TarError, EOFError) as exc:
        detail = exc.strerror if isinstance(exc, OSError) else "invalid pinned source archive"
        print(f"native installer: {options.action}: {detail}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
