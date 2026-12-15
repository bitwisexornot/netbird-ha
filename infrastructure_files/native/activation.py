# activation.py|infrastructure_files/native/activation.py|rev 3.0.0

"""Publish verified native releases and manage their systemd activation."""

from contextlib import contextmanager
import fcntl
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import platform
import pwd
import re
import shutil
import socket
import stat
import struct
import subprocess
import tempfile
import time


class InstallerError(ValueError):
    """An installer input, integrity, or lifecycle error."""


class SystemdTimeout(InstallerError):
    """A bounded systemd operation expired."""


GENERATION = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,79}\Z")
ISSUER_ROLE = re.compile(r"issuer-(?:cli|dashboard|resource-[a-z][a-z0-9]{0,9})\Z")
UNIT = re.compile(r"netbird-ha-[a-z0-9][a-z0-9-]*\.service\Z")
RELEASE_MANIFEST = ".release.json"
PENDING = ".activation-pending.json"
ACTIVE = ".activation-state.json"
SYSTEMCTL = "/usr/bin/systemctl"
VIABILITY_WINDOW_SECONDS = 0.5
LEGACY_DATABASE_UNIT = "netbird-ha-postgresql.service"


def trusted_dir(path, *, private=False):
    value = path.lstat()
    unsafe_mode = 0o077 if private else 0o022
    if not stat.S_ISDIR(value.st_mode) or value.st_uid != 0 or value.st_mode & unsafe_mode:
        raise InstallerError(f"expected a protected root-owned directory at {path}")


def trusted_file(path, *, private=False):
    value = path.lstat()
    unsafe_mode = 0o077 if private else 0o022
    if (not stat.S_ISREG(value.st_mode) or value.st_uid != 0 or value.st_nlink != 1
            or value.st_mode & (unsafe_mode | 0o7000)):
        raise InstallerError(f"expected a protected root-owned regular file at {path}")
    return value


def check_path(path, *, missing=False, create=False):
    if not path.is_absolute() or ".." in path.parts or path == Path("/"):
        raise InstallerError("use an absolute protected path below the filesystem root")
    for part in reversed((path, *path.parents[:-1])):
        try:
            trusted_dir(part)
        except FileNotFoundError:
            if create:
                part.mkdir(mode=0o755, exist_ok=True)
                trusted_dir(part)
                sync_dir(part.parent)
            elif missing:
                return
            else:
                raise InstallerError(f"required directory does not exist at {part}") from None


def host_abi():
    try:
        info = platform.freedesktop_os_release()
    except OSError:
        raise InstallerError("unable to identify the native distribution") from None
    distro = (info.get("ID"), info.get("VERSION_ID"))
    libc_name, _, libc_version = (os.confstr("CS_GNU_LIBC_VERSION") or "").partition(" ")
    if (platform.system() != "Linux" or platform.machine() != "x86_64"
            or distro[0] not in {"debian", "ubuntu"} or libc_name != "glibc"):
        raise InstallerError("native install requires glibc-based amd64 Debian or Ubuntu")
    return {"distribution": distro[0], "version": distro[1], "architecture": "amd64", "glibc": libc_version}


def generation_name(name):
    if not isinstance(name, str) or not GENERATION.fullmatch(name):
        raise InstallerError("invalid release generation")
    return name


def sync_dir(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


@contextmanager
def locked_root(root, *, create=False):
    if os.geteuid() != 0:
        raise InstallerError("run native installation changes as root")
    check_path(root, create=create)
    lock_path = root / ".lock"
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        status = trusted_file(lock_path, private=True)
        if not os.path.samestat(status, os.fstat(fd)):
            raise InstallerError("installation lock identity changed")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise InstallerError("another installer process holds the installation lock") from None
        yield
    finally:
        os.close(fd)


def read_json(path, *, private=False, missing=False, limit=1_048_576):
    try:
        status = trusted_file(path, private=private)
    except FileNotFoundError:
        if missing:
            return None
        raise InstallerError(f"required configuration does not exist at {path}") from None
    if status.st_size > limit:
        raise InstallerError(f"configuration is too large at {path}")

    def unique_object(pairs):
        value = dict(pairs)
        if len(pairs) != len(value):
            raise InstallerError(f"duplicate JSON key at {path}")
        return value

    try:
        with path.open("rb") as stream:
            data = stream.read(limit + 1)
        if len(data) > limit:
            raise InstallerError(f"configuration is too large at {path}")
        value = json.loads(data, object_pairs_hook=unique_object)
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        raise InstallerError(f"invalid JSON at {path}") from None
    if not isinstance(value, dict):
        raise InstallerError(f"expected a JSON object at {path}")
    return value


def write_json(path, value, mode=0o600):
    data = (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()
    fd, temporary = tempfile.mkstemp(prefix=".write-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        sync_dir(path.parent)
    finally:
        Path(temporary).unlink(missing_ok=True)


def read_current(root):
    pointer = root / "current"
    try:
        value = pointer.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISLNK(value.st_mode) or value.st_uid != 0:
        raise InstallerError("current must be a root-owned installation symlink")
    target = os.readlink(pointer)
    prefix = "releases/"
    if not target.startswith(prefix) or not GENERATION.fullmatch(target[len(prefix):]):
        raise InstallerError("current points outside the versioned installation")
    return target[len(prefix):]


def write_current(root, generation):
    read_current(root)
    pointer = root / "current"
    if generation is None:
        pointer.unlink(missing_ok=True)
    else:
        with tempfile.TemporaryDirectory(prefix=".pointer-", dir=root) as temporary:
            link = Path(temporary) / "current"
            link.symlink_to(f"releases/{generation_name(generation)}")
            os.replace(link, pointer)
    sync_dir(root)


def payload_inventory(source, destination=None):
    trusted_dir(source, private=destination is not None)
    files = {}
    directories = []
    def walk_error(error):
        raise error

    for parent, children, names in os.walk(source, followlinks=False, onerror=walk_error):
        root = Path(parent)
        relative_dir = root.relative_to(source)
        if destination is None and stat.S_IMODE(root.lstat().st_mode) != 0o755:
            raise InstallerError(f"installed payload directory mode changed at {relative_dir}")
        for child in sorted(children):
            trusted_dir(root / child)
            relative = relative_dir / child
            directories.append(relative.as_posix())
            if destination is not None:
                (destination / relative).mkdir(mode=0o755)
        for name in sorted(names):
            path = root / name
            relative = relative_dir / name
            if relative.as_posix() == RELEASE_MANIFEST:
                if destination is not None:
                    raise InstallerError("prepared payload may not include installer metadata")
                continue
            status = trusted_file(path)
            mode = 0o755 if status.st_mode & 0o111 else 0o644
            with path.open("rb") as stream:
                if mode == 0o755:
                    header = stream.read(20)
                    if header[:4] == b"\x7fELF" and (
                            header[4:6] != b"\x02\x01" or header[18:20] != b"\x3e\x00"):
                        raise InstallerError(f"payload{os.sep}{relative} is not a Linux amd64 ELF executable")
                    stream.seek(0)
                digest = hashlib.sha256()
                if destination is not None:
                    with (destination / relative).open("xb") as output:
                        total = copy_payload(stream, digest, output)
                        os.fchmod(output.fileno(), mode)
                        output.flush()
                        os.fsync(output.fileno())
                else:
                    total = copy_payload(stream, digest)
                    if stat.S_IMODE(status.st_mode) != mode:
                        raise InstallerError(f"installed payload mode changed at {relative}")
                if total != status.st_size or os.fstat(stream.fileno()).st_mtime_ns != status.st_mtime_ns:
                    raise InstallerError(f"payload changed during reading at {relative}")
            files[relative.as_posix()] = {"sha256": digest.hexdigest(), "size": total, "mode": mode}
    if not files:
        raise InstallerError("an installable generation must contain payload files")
    return {"directories": sorted(directories), "files": files}


def copy_payload(stream, digest, output=None):
    total = 0
    while block := stream.read(1024 * 1024):
        digest.update(block)
        total += len(block)
        if output is not None:
            output.write(block)
    return total


def verify_generation(root, generation):
    path = root / "releases" / generation_name(generation)
    trusted_dir(path.parent)
    trusted_dir(path)
    manifest = read_json(path / RELEASE_MANIFEST)
    if manifest != {"schema": 1, "generation": generation, **payload_inventory(path)}:
        raise InstallerError(f"installed generation {generation} failed its payload integrity check")
    return manifest


def prepare_release(root, generation, prepared):
    """Publish a private prepared payload tree using a same-filesystem rename."""
    host_abi()
    generation_name(generation)
    with locked_root(root, create=True):
        if read_json(root / PENDING, private=True, missing=True) is not None:
            raise InstallerError("run recover before preparing another release")
        releases = root / "releases"
        releases.mkdir(mode=0o755, exist_ok=True)
        trusted_dir(releases)
        sync_dir(root)
        for pattern in (".prepare-*", ".stage-*"):
            for abandoned in releases.glob(pattern):
                trusted_dir(abandoned, private=True)
                shutil.rmtree(abandoned)
        final = releases / generation
        with tempfile.TemporaryDirectory(prefix=".prepare-", dir=releases) as temporary:
            workspace = Path(temporary) / "payload"
            workspace.mkdir(mode=0o755)
            manifest = {"schema": 1, "generation": generation, **payload_inventory(prepared, workspace)}
            if final.exists() or final.is_symlink():
                if verify_generation(root, generation) != manifest:
                    raise InstallerError(f"generation {generation} already exists with different payload contents")
                return final
            write_json(workspace / RELEASE_MANIFEST, manifest, 0o644)
            for directory in sorted(manifest["directories"], key=lambda path: path.count("/"), reverse=True):
                sync_dir(workspace / directory)
            sync_dir(workspace)
            os.replace(workspace, final)
            sync_dir(releases)
        return final


def endpoint(value, *, readiness=False):
    if not isinstance(value, dict) or not {"address", "port"} <= value.keys():
        raise InstallerError("each service socket requires an IP address and port")
    address = value["address"]
    port = value["port"]
    try:
        ip = ipaddress.ip_address(address) if isinstance(address, str) and "%" not in address else None
    except ValueError:
        ip = None
    if ip is None or type(port) is not int or port not in range(1, 65536):
        raise InstallerError("each service socket requires a numeric IP address and a port from 1 to 65535")
    if readiness:
        kind = value.get("kind")
        if kind not in ("http", "tcp") or ip.is_unspecified:
            raise InstallerError("service readiness requires a TCP or HTTP probe on a concrete local IP address")
        result = {"address": str(ip), "port": port, "kind": kind}
        expected = {"address", "port", "kind"}
        if kind == "http":
            path = value.get("path")
            if not isinstance(path, str) or not re.fullmatch(r"/[A-Za-z0-9._/~%-]*", path) or path.startswith("//"):
                raise InstallerError("HTTP readiness requires a local absolute HTTP path")
            result["path"] = path
            expected.add("path")
    else:
        protocol = value.get("protocol")
        if protocol not in ("tcp", "udp"):
            raise InstallerError("service port protocol must be tcp or udp")
        result = {"address": str(ip), "port": port, "protocol": protocol}
        expected = {"address", "port", "protocol"}
    if value.keys() != expected:
        raise InstallerError("unexpected service socket or readiness settings")
    return result


def validate_runtime(value):
    allowed = {"schema", "services", "readiness_timeout_seconds"}
    if (not isinstance(value, dict) or not value.keys() <= allowed
            or type(value.get("schema", 1)) is not int or value.get("schema", 1) != 1):
        raise InstallerError("invalid activation runtime profile")
    services = value.get("services")
    if not isinstance(services, list) or not services or len(services) > 16:
        raise InstallerError("activation requires between 1 and 16 native service declarations")
    timeout = value.get("readiness_timeout_seconds", 30)
    if type(timeout) is not int or timeout not in range(1, 181):
        raise InstallerError("readiness timeout must be between 1 and 180 seconds")
    validated = {}
    for service in services:
        if not isinstance(service, dict) or service.keys() != {"unit", "ports", "readiness"}:
            raise InstallerError("each service requires a unit name, ports, and readiness")
        unit = service["unit"]
        if not isinstance(unit, str) or not UNIT.fullmatch(unit) or unit in validated:
            raise InstallerError("service names must be unique netbird-ha-*.service unit names")
        ports = service["ports"]
        reader = ISSUER_ROLE.fullmatch(unit.removeprefix("netbird-ha-").removesuffix(".service"))
        if not reader and unit.startswith("netbird-ha-issuer-"):
            raise InstallerError("issuer service requires an enrolled reader role")
        if reader or unit == "netbird-ha-roster.service":
            required = {"kind": "issuer" if reader else "roster"}
            if service["readiness"] != required or ports != []:
                raise InstallerError("use the dedicated local service check and an empty port list")
            validated[unit] = {"unit": unit, "ports": [], "readiness": required}
            continue
        if not isinstance(ports, list) or not ports or len(ports) > 16:
            raise InstallerError(f"{unit} requires between 1 and 16 port declarations")
        ports = [endpoint(port) for port in ports]
        probe = endpoint(service["readiness"], readiness=True)
        probe_ip = ipaddress.ip_address(probe["address"])
        if not any(port["protocol"] == "tcp" and port["port"] == probe["port"]
                   and port_covers_address(port, probe_ip) for port in ports):
            raise InstallerError(f"readiness for {unit} must probe one of its declared TCP ports")
        validated[unit] = {"unit": unit, "ports": ports, "readiness": probe}
    return {"schema": 1, "services": list(validated.values()), "readiness_timeout_seconds": timeout}


def port_covers_address(port, address):
    declared = ipaddress.ip_address(port["address"])
    return declared == address or (declared.is_unspecified and declared.version == address.version)


def runtime_profile(path, *, recovery=False):
    check_path(path.parent)
    profile = validate_runtime(read_json(path, private=True))
    if stat.S_IMODE(trusted_file(path, private=True).st_mode) not in (0o400, 0o600):
        raise InstallerError("activation runtime profile must use mode 0400 or 0600")
    for service in profile["services"]:
        if service["unit"] == LEGACY_DATABASE_UNIT:
            if not recovery:
                raise InstallerError("PostgreSQL must be managed independently of NetBird activation")
            continue
        if not service["ports"]:
            continue
        address = service["readiness"]["address"]
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        try:
            with socket.socket(family, socket.SOCK_STREAM) as probe:
                probe.bind((address, 0))
        except OSError as error:
            raise InstallerError(f"readiness address for {service['unit']} is not bindable locally "
                                 f"(errno {error.errno})") from None
    return profile


def systemctl(*arguments, timeout=30, operation=None):
    try:
        result = subprocess.run([SYSTEMCTL, "--no-pager", *arguments], stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=timeout, check=False, encoding="utf-8",
                                errors="replace")
    except subprocess.TimeoutExpired:
        raise SystemdTimeout(f"systemd {operation or arguments[0]} timed out") from None
    except OSError:
        raise InstallerError("unable to run systemctl on this native system") from None
    if result.returncode:
        raise InstallerError(f"systemd {operation or arguments[0]} failed (exit {result.returncode})")
    return result.stdout


def service_status(unit, *, require_loaded=True, timeout=30):
    output = systemctl("show", "--property=LoadState,ActiveState,User,MainPID", unit,
                       timeout=timeout, operation=f"inspection of {unit}")
    values = dict(line.split("=", 1) for line in output.splitlines() if "=" in line)
    if values.get("LoadState") != "loaded":
        if not require_loaded and values.get("LoadState") == "not-found":
            return {"active": False, "uid": None, "pid": 0}
        raise InstallerError(f"install the native unit {unit} before activation")
    user = values.get("User", "")
    try:
        uid = pwd.getpwuid(int(user)).pw_uid if user.isdecimal() else pwd.getpwnam(user).pw_uid
    except (ValueError, KeyError):
        raise InstallerError(f"configure {unit} with an existing unprivileged system user") from None
    if not uid:
        raise InstallerError(f"{unit} must run under an unprivileged system user")
    pid_value = values.get("MainPID", "0")
    return {"active": values.get("ActiveState") == "active", "uid": uid,
            "pid": int(pid_value) if pid_value.isdecimal() else 0}


def check_ports(services):
    opened = []
    try:
        for service in services:
            for port in service["ports"]:
                address = port["address"]
                number = port["port"]
                protocol = port["protocol"]
                family = socket.AF_INET6 if ":" in address else socket.AF_INET
                kind = socket.SOCK_STREAM if protocol == "tcp" else socket.SOCK_DGRAM
                handle = socket.socket(family, kind)
                opened.append(handle)
                if family == socket.AF_INET6 and address != "::":
                    handle.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                if protocol == "tcp":
                    handle.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                try:
                    handle.bind((address, number))
                    if protocol == "tcp":
                        handle.listen(1)
                except OSError as error:
                    raise InstallerError(f"cannot bind {protocol} {address}:{number} for {service['unit']} "
                                         f"(errno {error.errno})") from None
    finally:
        for handle in opened:
            handle.close()


def preflight(root, runtime=None):
    """Inspect native ABI and protected paths without changing installation state."""
    result = host_abi()
    check_path(root, missing=True)
    if runtime is not None:
        profile = runtime_profile(runtime)
        inactive = [service for service in profile["services"]
                    if not service_status(service["unit"], require_loaded=False)["active"]]
        check_ports(inactive)
        result["services"] = len(profile["services"])
    return result


def ready_probe(probe, timeout):
    try:
        if probe["kind"] == "tcp":
            with socket.create_connection((probe["address"], probe["port"]), timeout=timeout):
                return True
        client = http.client.HTTPConnection(probe["address"], probe["port"], timeout=timeout)
        try:
            client.request("GET", probe["path"])
            return 200 <= client.getresponse().status < 300
        finally:
            client.close()
    except (OSError, http.client.HTTPException):
        return False


def own_listener(pid, probe):
    """Verify the readiness endpoint belongs to the direct systemd service process."""
    address = ipaddress.ip_address(probe["address"])
    port = f"{probe['port']:04X}".encode()
    listeners = set()
    tables = ("tcp", "tcp6") if address.version == 4 else ("tcp6",)
    for table in tables:
        path = Path("/proc/net") / table
        try:
            stream = path.open("rb")
        except FileNotFoundError:
            continue
        with stream:
            next(stream, None)
            for line in stream:
                fields = line.split()
                encoded, _, socket_port = fields[1].partition(b":")
                if socket_port != port or fields[3] != b"0A":
                    continue
                # Linux displays each address word in the native amd64 byte order.
                data = bytes.fromhex(encoded.decode("ascii"))
                local = ipaddress.ip_address(b"".join(data[i:i + 4][::-1] for i in range(0, len(data), 4)))
                mapped = local.ipv4_mapped if local.version == 6 else None
                if local == address or local.is_unspecified or mapped == address:
                    listeners.add(b"socket:[" + fields[9] + b"]")
        if listeners:
            # An IPv4 listener takes precedence over an IPv6-only wildcard on the same port.
            break
    if not listeners:
        return False

    found = set()
    try:
        for fd in Path(f"/proc/{pid}/fd").iterdir():
            try:
                found.add(os.readlink(os.fsencode(fd)))
            except FileNotFoundError:
                continue
    except FileNotFoundError:
        return False
    return listeners <= found


def local_ready(unit, pid, uid, timeout):
    """Check the exact service identity. A different process cannot supply the socket."""
    role = unit.removeprefix("netbird-ha-").removesuffix(".service")
    account = pwd.getpwuid(uid)
    if account.pw_name != "nbha-" + role or account.pw_gid == 0:
        raise InstallerError("local readiness requires the dedicated service account")
    try:
        if role == "roster":
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout)
                sock.connect("/run/netbird-ha-roster/peer.sock")
                peer = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
                return struct.unpack("3i", peer)[:2] == (pid, uid)
        if not ISSUER_ROLE.fullmatch(role):
            return False
        args = Path(f"/proc/{pid}/cmdline").read_bytes().rstrip(b"\0").decode("ascii").split("\0")
        if len(args) != 5 or args[1:4] != ["--action", "run", "--config"]:
            return False
        binary = Path(args[0])
        root = binary.parents[2]
        if (not binary.is_absolute() or ".." in binary.parts or binary != root / "current/bin/issuer-sync" or
                not binary.samefile(f"/proc/{pid}/exe") or
                args[4] != str(root / "service-config" / (role + ".conf"))):
            return False
        # Never execute with installer rights. No shell or inherited DB settings.
        check = subprocess.run([binary, "--action", "ready", "--config", args[4]], cwd="/",
                               user=uid, group=account.pw_gid, extra_groups=[], env={},
                               stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, timeout=timeout, check=False)
        return check.returncode == 0
    except (IndexError, UnicodeError, OSError, subprocess.TimeoutExpired):
        return False


def ready_pid(service, deadline):
    unit = service["unit"]
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return None
    try:
        details = service_status(unit, timeout=min(remaining, 2))
    except SystemdTimeout:
        return None
    pid = details["pid"]
    if not details["active"] or pid <= 0:
        return None
    probe = service["readiness"]
    # A simple unit can expose a MainPID before systemd drops privileges and
    # execs the service. Evaluate its identity once it owns a listener.
    if service["ports"] and not own_listener(pid, probe):
        return None
    try:
        proc_status = Path(f"/proc/{pid}/status").read_bytes()
    except FileNotFoundError:
        return None
    uid = re.search(rb"^Uid:[ \t]+(\d+)[ \t]+(\d+)[ \t]", proc_status, re.MULTILINE)
    if uid is None or int(uid[1]) != details["uid"] or int(uid[2]) != details["uid"]:
        if not service["ports"]:
            return None
        raise InstallerError(f"{unit} process does not run as its declared unprivileged user")
    remaining = deadline - time.monotonic()
    if not service["ports"]:
        return pid if remaining > 0 and local_ready(unit, pid, details["uid"], min(remaining, 3)) else None
    return pid if remaining > 0 and ready_probe(probe, min(remaining, 1)) else None


def verify_service_group(services, healthy, timeout):
    """Check the same ready processes again after all units have started."""
    deadline = time.monotonic() + timeout
    stable_until = time.monotonic() + VIABILITY_WINDOW_SECONDS
    while True:
        last_sweep = time.monotonic() >= stable_until
        for service in services:
            unit = service["unit"]
            try:
                pid = ready_pid(service, deadline)
            except InstallerError as error:
                raise InstallerError(f"{unit} failed the common readiness window ({error})") from None
            if pid != healthy[unit]:
                raise InstallerError(f"{unit} lost readiness or changed process before activation commit")
        if last_sweep:
            return
        time.sleep(min(0.15, max(0, stable_until - time.monotonic())))


def start_services(services, timeout):
    healthy = {}
    for service in services:
        unit = service["unit"]
        systemctl("start", unit, timeout=timeout, operation=f"start of {unit}")
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if (pid := ready_pid(service, end)) is not None:
                healthy[unit] = pid
                break
            time.sleep(min(0.2, max(0, end - time.monotonic())))
        else:
            raise InstallerError(f"{unit} did not pass its {service['readiness']['kind'].upper()} readiness probe")
    if healthy:
        verify_service_group(services, healthy, timeout)


def stop_services(services, timeout):
    failures = []
    for service in reversed(services):
        unit = service["unit"]
        try:
            systemctl("stop", unit, timeout=timeout, operation=f"stop of {unit}")
        except InstallerError as error:
            failures.append(str(error))
    if failures:
        raise InstallerError(", ".join(failures))


def validate_state(state, current):
    if state is None and current is None:
        return None
    if (not isinstance(state, dict) or state.keys() != {"schema", "generation", "runtime"}
            or state["schema"] != 1 or current is None or state["generation"] != current):
        raise InstallerError("current release and committed activation metadata disagree")
    validate_runtime(state["runtime"])
    return state


def state_for(root, current):
    return validate_state(read_json(root / ACTIVE, private=True, missing=True), current)


def committed_state(generation, runtime):
    return {"schema": 1, "generation": generation, "runtime": runtime}


def clear_pending(root):
    (root / PENDING).unlink()
    sync_dir(root)


def affected_services(previous_state, profile):
    earlier = previous_state["runtime"]["services"] if previous_state is not None else []
    affected = {service["unit"]: service for service in earlier}
    affected.update((service["unit"], service) for service in profile["services"])
    return affected


def activation_journal(root, profile):
    journal = read_json(root / PENDING, private=True, missing=True)
    if journal is None:
        return None
    fields = {"schema", "previous", "candidate", "active_units", "previous_state", "services", "runtime"}
    if journal.keys() != fields or journal["schema"] != 1:
        raise InstallerError("invalid pending activation metadata")
    if journal["runtime"] != profile:
        raise InstallerError("recover with the same runtime profile used for the interrupted activation")
    previous = journal["previous"]
    if previous is not None:
        verify_generation(root, previous)
    generation_name(journal["candidate"])
    previous_state = validate_state(journal["previous_state"], previous)
    affected = affected_services(previous_state, profile)
    active = journal["active_units"]
    if (journal["services"] != list(affected.values()) or not isinstance(active, list)
            or not all(isinstance(unit, str) and unit in affected for unit in active)
            or len(set(active)) != len(active)):
        raise InstallerError("invalid pending activation service state")
    return journal


def independent_services(services):
    return [service for service in services if service["unit"] != LEGACY_DATABASE_UNIT]


def rollback(root, journal):
    runtime = journal["runtime"]
    timeout = runtime["readiness_timeout_seconds"]
    stop_services(independent_services(journal["services"]), timeout)
    write_current(root, journal["previous"])
    previous_state = journal["previous_state"]
    if previous_state is None:
        (root / ACTIVE).unlink(missing_ok=True)
    else:
        write_json(root / ACTIVE, previous_state)
    planned = {service["unit"]: service for service in journal["services"]}
    if previous_state is not None:
        for service in previous_state["runtime"]["services"]:
            planned[service["unit"]] = service
        timeout = previous_state["runtime"]["readiness_timeout_seconds"]
    active = [planned[unit] for unit in journal["active_units"]]
    start_services(independent_services(active), timeout)
    clear_pending(root)


def activate(root, generation, runtime):
    """Switch a prepared release into service and reverse a failed switch."""
    host_abi()
    profile = runtime_profile(runtime)
    services = profile["services"]
    timeout = profile["readiness_timeout_seconds"]
    with locked_root(root):
        if read_json(root / PENDING, private=True, missing=True) is not None:
            raise InstallerError("run recover before another activation")
        verify_generation(root, generation)
        previous = read_current(root)
        previous_state = state_for(root, previous)
        if previous is not None and previous != generation:
            verify_generation(root, previous)
        affected = affected_services(previous_state, profile)
        active = [unit for unit in affected if unit != LEGACY_DATABASE_UNIT and service_status(unit)["active"]]
        if (previous == generation and previous_state["runtime"] == profile
                and len(active) == len(services)):
            start_services(services, timeout)
            return {"generation": generation, "changed": False, "ready_services": active}

        journal = {"schema": 1, "previous": previous, "candidate": generation,
                   "active_units": active, "previous_state": previous_state,
                   "services": list(affected.values()), "runtime": profile}
        write_json(root / PENDING, journal)
        try:
            stop_services(independent_services(journal["services"]), timeout)
            check_ports(services)
            write_current(root, generation)
            start_services(services, timeout)
            write_json(root / ACTIVE, committed_state(generation, profile))
        except (InstallerError, OSError, KeyboardInterrupt) as error:
            try:
                rollback(root, journal)
            except (InstallerError, OSError, KeyboardInterrupt) as recovery_error:
                raise InstallerError(f"activation failed ({error}); recovery remains pending ({recovery_error})") from None
            raise InstallerError(f"activation failed ({error}); previous installation state restored") from None
        clear_pending(root)
        return {"generation": generation, "changed": True,
                "ready_services": [service["unit"] for service in services]}


def recover(root, runtime):
    """Finish a committed activation or roll back an interrupted switch."""
    host_abi()
    profile = runtime_profile(runtime, recovery=True)
    with locked_root(root):
        journal = activation_journal(root, profile)
        if journal is None:
            current = read_current(root)
            state_for(root, current)
            return {"generation": current, "recovered": False}
        candidate = journal["candidate"]
        state = committed_state(candidate, profile)
        # Identical metadata does not distinguish a repeated activation from
        # its prior state. For that case journal removal is the commit point.
        if (state != journal["previous_state"] and read_current(root) == candidate
                and read_json(root / ACTIVE, private=True, missing=True) == state):
            verify_generation(root, candidate)
            clear_pending(root)
            return {"generation": candidate, "recovered": True}
        rollback(root, journal)
        return {"generation": journal["previous"], "recovered": True}
