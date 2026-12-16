# install.py|infrastructure_files/native/install.py|rev 4.0.0

"""Verify pinned sources and prepare native NetBird HA releases."""

import argparse
import contextlib
import dataclasses
import hashlib
import itertools
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import struct
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

from activation import InstallerError, activate, preflight, prepare_release, recover, verify_generation
from postgresql import verify_postgresql

SOURCE_NAMES = ("coturn-4.19.2.zip", "go-redis-9.24.1.zip", "next.js-16.5.1.zip",
                "redis-full-8.12.2.tar.gz", "traefik-3.8.2.zip")
GITHUB_ARCHIVE = re.compile(
    r"/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/archive/refs/tags/([A-Za-z0-9_.-]+)\.zip\Z"
)
REDIS_ASSET = "https://github.com/redis/redis/releases/download/8.12.2/redis-full-8.12.2.tar.gz"
REDIS_REDIRECT = "/github-production-release-asset/156018/cd9e779a-78c0-4802-a315-38db37e673a1"
LOCK_PATH = Path(__file__).with_name("sources.lock.json")
NOFOLLOW = os.O_CLOEXEC | os.O_NOFOLLOW
READDIR = NOFOLLOW | os.O_RDONLY | os.O_DIRECTORY
READFILE = NOFOLLOW | os.O_RDONLY | os.O_NONBLOCK
# Optional, explicitly selected artifacts. This list confers no authority to
# launch, migrate, initialize or activate any component.
TOOLS = frozenset({"authority-upgrade", "authority-maintain", "principal-migrate",
                   "identity-cutover", "issuer-sync", "mcp-bridge", "mcp-observer", "credential-agent",
                   "credential-gateway", "netbird", "netbird-proxy", "netbird-roster", "resource-client", "resource-status", "portalguard"})
MAX_CONTROL_SIZE = 256 * 1024
MAX_PAYLOAD_SIZE = 512 * 1024 * 1024


@dataclasses.dataclass(frozen=True)
class Payload:
    target: PurePosixPath
    source: PurePosixPath
    sha256: str
    executable: bool


@dataclasses.dataclass(frozen=True)
class Settings:
    install_root: Path
    artifact_dir: Path
    source_dir: Path | None
    release: str
    payloads: tuple[Payload, ...]
    runtime: Path | None
    postgresql: Path | None
    sources: tuple[str, ...]
    tools: tuple[str, ...] = ()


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


def prepare_source_dir(path):
    with directory_fd(path.parent, trusted=True) as parent:
        try:
            os.mkdir(path.name, 0o755, dir_fd=parent)
        except FileExistsError:
            pass
        else:
            os.fsync(parent)
        child = os.open(path.name, READDIR, dir_fd=parent)
        try:
            metadata = os.fstat(child)
            if metadata.st_uid != os.geteuid() or metadata.st_mode & 0o022:
                raise InstallerError("source directory must be owned and protected by the download operator")
        finally:
            os.close(child)


def valid_sha256(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def settings_from_file(path, action):
    path = absolute_path(str(path), "configuration path")
    with source_file(path.parent, PurePosixPath(path.name), private=True) as stream:
        data = parse_json(stream)
    checked_fields(data,
                   {"schema", "install_root", "artifact_dir", "release"},
                   {"payloads", "runtime", "postgresql", "source_dir", "sources", "tools"}, "installer configuration")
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
    if action in {"check", "dry-run", "prepare"} and PurePosixPath("bin/netbird-server") not in targets:
        raise InstallerError("required payload bin/netbird-server is missing")
    tools = data.get("tools", [])
    if (not isinstance(tools, list) or any(not isinstance(t, str) or t not in TOOLS for t in tools)
            or len(set(tools)) != len(tools)):
        raise InstallerError("tools must be a unique list of supported binary names")
    if action in {"check", "dry-run", "prepare", "activate"} and tools:
        if "netbird-roster" in tools and "netbird-proxy" not in tools:
            raise InstallerError("roster helper requires the private proxy in the same release")
        declared = {f"bin/{t}" for t in tools}
        delivered = {str(t) for t in targets if t.name in TOOLS}
        if delivered != declared or PurePosixPath("bin/netbird-server") not in targets:
            raise InstallerError("selected tools require matching executable payloads and the server")
        source_names = [p.source for p in payloads if p.executable]
        if len(source_names) != len(set(source_names)):
            raise InstallerError("release executable inputs must be distinct")
    if any(targets.intersection(target.parents) for target in targets):
        raise InstallerError("payload targets must not overlap")
    sources = data.get("sources", [])
    if not isinstance(sources, list) or any(not isinstance(name, str) for name in sources):
        raise InstallerError("sources must be an array of locked artifact names")
    if len(set(sources)) != len(sources):
        raise InstallerError("sources must not contain duplicate artifact names")
    if action == "fetch" and not sources:
        raise InstallerError("fetch requires at least one selected source")
    runtime = absolute_path(data["runtime"], "runtime configuration") if "runtime" in data else None
    pg_profile = absolute_path(data["postgresql"], "PostgreSQL profile") if "postgresql" in data else None
    if action in {"check", "dry-run", "prepare", "activate"} and pg_profile is None:
        raise InstallerError("provide a protected profile for the existing PostgreSQL server")
    root = absolute_path(data["install_root"], "install_root")
    artifact_dir = absolute_path(data["artifact_dir"], "artifact_dir")
    source_dir = absolute_path(data["source_dir"], "source_dir") if "source_dir" in data else None
    if sources and source_dir is None:
        raise InstallerError("selected sources require an explicit source directory")
    directories = [root, artifact_dir, *([source_dir] if source_dir is not None else [])]
    if any(left == right or left in right.parents or right in left.parents
           for left, right in itertools.combinations(directories, 2)):
        raise InstallerError("installation, payload and source directories must be disjoint")
    return Settings(root, artifact_dir, source_dir, release, tuple(payloads), runtime, pg_profile, tuple(sources), tuple(tools))


def source_lock():
    with LOCK_PATH.open("rb") as stream:
        data = parse_json(stream)
    checked_fields(data, {"schema", "artifacts"}, set(), "source lock")
    if type(data["schema"]) is not int or data["schema"] != 1:
        raise InstallerError("unsupported source lock")
    artifacts = data["artifacts"]
    checked_fields(artifacts, set(SOURCE_NAMES), set(), "locked sources")
    for entry in artifacts.values():
        checked_fields(entry, {"sha256", "bytes", "url"}, set(), "locked source")
        if (not valid_sha256(entry["sha256"]) or type(entry["bytes"]) is not int
                or not 0 < entry["bytes"] <= MAX_PAYLOAD_SIZE):
            raise InstallerError("invalid locked source digest or size")
        if not isinstance(entry["url"], str):
            raise InstallerError("locked source URL must be a pinned GitHub tag or release")
        try:
            url = urllib.parse.urlsplit(entry["url"])
        except ValueError as exc:
            raise InstallerError("locked source URL is malformed") from exc
        if (url.scheme != "https" or url.netloc != "github.com" or url.query or url.fragment
                or not (GITHUB_ARCHIVE.fullmatch(url.path) or entry["url"] == REDIS_ASSET)):
            raise InstallerError("locked source URL must be a pinned GitHub tag or release")
    return artifacts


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
            raise InstallerError("pinned source download timed out")
        digest.update(block)
        if output is not None:
            output.write(block)
    if (size is not None and size != total) or (executable and total == 0) or digest.hexdigest() != expected:
        raise InstallerError("input SHA-256 or size does not match the lock")


def verify_source(directory, name, entry):
    with source_file(directory, PurePosixPath(name)) as stream:
        consume(stream, entry["sha256"], size=entry["bytes"])


def selected_sources(settings, lock):
    for name in settings.sources:
        if name not in lock:
            raise InstallerError(f"source is absent from the committed lock: {name}")
        yield name, lock[name]


def validate_sources(settings, lock):
    for name, entry in selected_sources(settings, lock):
        try:
            verify_source(settings.source_dir, name, entry)
        except FileNotFoundError as exc:
            raise InstallerError(f"pinned source is missing: {name}; run fetch first") from exc
        except InstallerError as exc:
            raise InstallerError(f"{name}: {exc}") from exc


def tool_inventory(settings):
    """Produce candidate hashes as the build user. A reviewer approves the final input."""
    result = {}
    for binary in ("netbird-server", *settings.tools):
        relative = PurePosixPath("bin", binary)
        with source_file(settings.artifact_dir, relative) as source:
            info = os.fstat(source.fileno())
            if not 0 < info.st_size <= MAX_PAYLOAD_SIZE:
                raise InstallerError("unexpected executable size")
            check_elf(source)
            digest = hashlib.file_digest(source, "sha256").hexdigest()
        result[str(relative)] = {"path": str(relative), "sha256": digest, "mode": "executable"}
    return {"payloads": result}


def check_elf(source):
    header = source.read(20)
    source.seek(0)
    if (len(header) != 20 or header[:6] != b"\x7fELF\x02\x01" or header[18:20] != b"\x3e\x00"
            or header[16:18] not in {b"\x02\x00", b"\x03\x00"}):
        raise InstallerError("selected programs require Linux amd64 ELF executables")


def check_payloads(settings, destination=None):
    for payload in settings.payloads:
        try:
            with source_file(settings.artifact_dir, payload.source) as source:
                if settings.tools and payload.executable and payload.target.name in (*settings.tools, "netbird-server"):
                    check_elf(source)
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


class GitHubRedirect(urllib.request.HTTPRedirectHandler):
    def __init__(self, origin):
        self.origin = origin

    def allowed(self, url):
        if url == self.origin:
            return True
        try:
            target = urllib.parse.urlsplit(url)
        except ValueError:
            return False
        if target.scheme != "https" or target.fragment:
            return False
        if self.origin == REDIS_ASSET:
            return target.netloc == "release-assets.githubusercontent.com" and target.path == REDIS_REDIRECT
        repo, tag = GITHUB_ARCHIVE.fullmatch(urllib.parse.urlsplit(self.origin).path).groups()
        return (target.netloc == "codeload.github.com"
                and target.path == f"/{repo}/zip/refs/tags/{tag}" and not target.query)

    def redirect_request(self, request, file_pointer, code, message, headers, url):
        if request.full_url != self.origin or url == self.origin or not self.allowed(url):
            raise InstallerError("pinned GitHub source returned an unapproved redirect")
        return super().redirect_request(request, file_pointer, code, message, headers, url)


def download_source(output, entry):
    redirect = GitHubRedirect(entry["url"])
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), redirect)
    request = urllib.request.Request(entry["url"], headers={"Accept-Encoding": "identity"})
    try:
        with opener.open(request, timeout=20) as response:
            if response.status != 200 or not redirect.allowed(response.geturl()):
                raise InstallerError("pinned GitHub source returned an unexpected response")
            consume(response, entry["sha256"], size=entry["bytes"], output=output,
                    deadline=time.monotonic() + 180)
    except (urllib.error.URLError, TimeoutError) as exc:
        raise InstallerError("pinned GitHub source download failed") from exc


def fetch_sources(settings, lock):
    sources = tuple(selected_sources(settings, lock))
    prepare_source_dir(settings.source_dir)
    for name, entry in sources:
        destination = settings.source_dir / name
        try:
            verify_source(settings.source_dir, name, entry)
            continue
        except FileNotFoundError:
            pass
        except InstallerError as exc:
            raise InstallerError(f"{name}: {exc}") from exc

        with tempfile.TemporaryDirectory(prefix=".netbird-source-", dir=settings.source_dir) as scratch:
            temporary = Path(scratch) / name
            try:
                with temporary.open("xb") as output:
                    download_source(output, entry)
                    output.flush()
                    os.fchmod(output.fileno(), 0o644)
                    os.fsync(output.fileno())
                try:
                    os.link(temporary, destination)
                except FileExistsError:
                    verify_source(settings.source_dir, name, entry)
                with directory_fd(settings.source_dir) as directory:
                    os.fsync(directory)
            except InstallerError as exc:
                raise InstallerError(f"{name}: {exc}") from exc
    return {"sources": list(settings.sources), "status": "verified"}


def install(settings, action):
    if action == "inventory":
        return tool_inventory(settings)
    if action == "fetch":
        return fetch_sources(settings, source_lock())
    if action in {"activate", "recover"} and settings.runtime is None:
        raise InstallerError("activate and recover require a protected runtime configuration file")
    if action == "recover":
        return recover(settings.install_root, settings.runtime)

    # Recovery must remain available while external PostgreSQL is unavailable.
    platform = preflight(settings.install_root, settings.runtime if action in {"check", "dry-run"} else None)
    pg_version = verify_postgresql(settings.postgresql)
    if action == "activate":
        if settings.tools:
            installed = verify_generation(settings.install_root, settings.release)["files"]
            expected = {str(item.target): item.sha256 for item in settings.payloads}
            if expected != {target: item["sha256"] for target, item in installed.items()}:
                raise InstallerError("prepared generation differs from the approved executable profile")
        return activate(settings.install_root, settings.release, settings.runtime)

    validate_sources(settings, source_lock())
    if action == "prepare":
        with tempfile.TemporaryDirectory(prefix="netbird-ha-prepare-", dir="/tmp") as scratch:
            tree = Path(scratch) / "release"
            tree.mkdir(mode=0o700)
            check_payloads(settings, tree)
            prepare_release(settings.install_root, settings.release, tree)
        return {"status": "prepared", "release": settings.release}

    check_payloads(settings)
    result = {"status": "verified", "release": settings.release, "platform": platform,
              "postgresql_version_num": pg_version, "sources": len(settings.sources),
              "payloads": len(settings.payloads)}
    if action == "dry-run":
        result["plan"] = ["prepare release", "prepare services", "activate"]
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, help="absolute path to mode 0400 or 0600 installer JSON")
    parser.add_argument("action", choices=("check", "dry-run", "fetch", "inventory", "prepare", "activate", "recover"))
    options = parser.parse_args()
    # Controls and source downloads set explicit permissions when created.
    os.umask(0o022)
    try:
        settings = settings_from_file(options.config, options.action)
        print(json.dumps(install(settings, options.action), sort_keys=True))
        return 0
    except InstallerError as exc:
        print(f"native installer: {exc}", file=sys.stderr)
    except OSError as exc:
        print(f"native installer: {options.action}: {exc.strerror}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
