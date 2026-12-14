# services.py|infrastructure_files/native/services.py|rev 1.0.0
"""Prepare the native NetBird HA systemd services."""

import argparse
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import ssl
import stat
import subprocess
import sys
import tempfile

from activation import InstallerError, PENDING, host_abi, locked_root
from postgresql import verify_postgresql


SERVICE_USER = "nbha-server"
UNIT_DIR = Path("/etc/systemd/system")
TEMPLATES = Path(__file__).resolve().parent / "systemd"
UNITS = {
    "netbird": ("server", SERVICE_USER, "NetBird HA Server", "netbird-server", "--config", True),
    "redis": ("redis", "nbha-redis", "NetBird HA Redis", "redis-server", "", False),
    "coturn": ("coturn", "nbha-coturn", "NetBird HA TURN", "turnserver", "-c", True),
    "traefik": ("traefik", "nbha-traefik", "NetBird HA Traefik", "traefik", "--configFile=", True),
}
PATH_PATTERN = re.compile(r"/[a-zA-Z0-9_.+/-]+\Z")
NATIVE_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8"}


class ServiceError(Exception):
    """Return an operator-safe diagnostic."""


def parse_json(raw, label):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ServiceError(f"duplicate {label} member")
            result[key] = value
        return result

    try:
        value = json.loads(raw, object_pairs_hook=unique)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise ServiceError(f"invalid {label}") from exc
    if not isinstance(value, dict):
        raise ServiceError(f"{label} must be an object")
    return value


def checked_path(text):
    if not isinstance(text, str) or not PATH_PATTERN.fullmatch(text):
        raise ServiceError("service paths must be absolute paths with simple characters")
    path = Path(text)
    if path == Path("/") or str(path) != text or ".." in path.parts:
        raise ServiceError("service path must be normalized")
    return path


def check_parents(path):
    for parent in reversed(path.parents):
        try:
            info = parent.lstat()
        except FileNotFoundError:
            continue
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ServiceError(f"unsafe parent for service path {path}")


def protected_read(path, limit=1024 * 1024, *, private=True):
    check_parents(path)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as file:
            info = os.fstat(file.fileno())
            unsafe = 0o077 if private else 0o022
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                    or info.st_nlink != 1 or info.st_mode & (unsafe | 0o7000)):
                raise ServiceError("service input must be a protected root-owned regular file")
            raw = file.read(limit + 1)
    except OSError as exc:
        raise ServiceError("cannot read protected service input") from exc
    if not raw or len(raw) > limit:
        raise ServiceError("service input is empty or exceeds its size limit")
    return raw


def private_read(path, limit=1024 * 1024):
    return protected_read(path, limit)


def verify_directory(path, mode, uid=0, gid=0, create=True):
    if create:
        try:
            path.mkdir(mode=mode)
            os.chown(path, uid, gid)
            path.chmod(mode)
        except FileExistsError:
            pass
    info = path.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or (info.st_uid, info.st_gid) != (uid, gid)
        or stat.S_IMODE(info.st_mode) != mode
    ):
        raise ServiceError(f"unexpected ownership or mode for directory {path}")


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def publish(path, payload, mode, uid=0, gid=0):
    if path.exists() or path.is_symlink():
        info = path.lstat()
        if (
            not stat.S_ISREG(info.st_mode)
            or (info.st_uid, info.st_gid) != (uid, gid)
            or stat.S_IMODE(info.st_mode) != mode
        ):
            raise ServiceError(f"unexpected ownership or mode for {path}")
        if path.read_bytes() == payload:
            return False
    fd, name = tempfile.mkstemp(prefix=f".{path.name}-", dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(fd, "wb") as file:
            os.fchown(file.fileno(), uid, gid)
            os.fchmod(file.fileno(), mode)
            file.write(payload)
            file.flush()
            os.fsync(file.fileno())
        os.replace(temporary, path)
        sync_dir(path.parent)
    finally:
        temporary.unlink(missing_ok=True)
    return True


def checked_command(command, label, timeout=30, stdin=None):
    try:
        return subprocess.run(
            [str(item) for item in command],
            input=stdin,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=NATIVE_ENV,
            timeout=timeout,
            check=True,
        ).stdout
    except subprocess.TimeoutExpired as exc:
        raise ServiceError(f"{label} timed out") from exc
    except (OSError, subprocess.CalledProcessError) as exc:
        raise ServiceError(f"{label} failed") from exc


def get_user(name):
    try:
        user = pwd.getpwnam(name)
    except KeyError:
        checked_command(
            ["useradd", "--system", "--user-group", "--no-create-home",
             "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", name],
            f"create service account {name}",
        )
        user = pwd.getpwnam(name)
    if user.pw_uid == 0 or user.pw_gid == 0 or user.pw_shell not in ("/usr/sbin/nologin", "/sbin/nologin"):
        raise ServiceError(f"service account {name} must be unprivileged with a non-login shell")
    return user


def managed_edge_files(root, profile):
    try:
        import edge
    except ModuleNotFoundError as exc:
        raise ServiceError("the native edge renderer must accompany services.py") from exc
    try:
        files = edge.render_config(profile, root / "service-config")
    except edge.EdgeError as exc:
        raise ServiceError(str(exc)) from exc
    certificate = protected_read(checked_path(profile["tls"]["certificate"]), private=False)
    key = private_read(checked_path(profile["tls"]["key"]))
    hostname = profile["hostname"]
    match = checked_command(
        ["/usr/bin/openssl", "x509", "-noout", "-checkhost", hostname],
        "validate native edge certificate hostname", stdin=certificate,
    )
    if match.strip() != f"Hostname {hostname} does match certificate".encode("ascii"):
        raise ServiceError("native edge certificate must cover the configured hostname")
    checked_command(
        ["/usr/bin/openssl", "x509", "-noout", "-checkend", "0"],
        "validate native edge certificate expiration", stdin=certificate,
    )
    bundle = certificate.rstrip() + b"\n" + key.rstrip() + b"\n"
    # Parse the exact definitive payload before creating unit files. One
    # managed bundle lets rotation replace the cert and key in a single rename.
    try:
        with tempfile.TemporaryFile() as pem:
            pem.write(bundle)
            pem.flush()
            ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(
                f"/proc/self/fd/{pem.fileno()}", password=lambda: b"",
            )
    except (OSError, ValueError) as exc:
        raise ServiceError("native edge certificate and key must be a matching unencrypted PEM pair") from exc
    files[edge.TLS_FILE] = bundle
    return files


def load_profile(path):
    profile = parse_json(private_read(checked_path(path)), "service profile")
    if not set(profile) <= {"schema", "install_root", "services", "postgresql", "edge"} or type(profile.get("schema")) is not int or profile["schema"] != 1:
        raise ServiceError("service profile requires schema 1 and only recognized settings")

    root = checked_path(profile.get("install_root"))
    check_parents(root)
    verify_directory(root, 0o755, create=False)

    services = profile.get("services", {})
    if not isinstance(services, dict) or not set(services) <= UNITS.keys():
        raise ServiceError("services must be a map of supported service names to configuration files")
    if "traefik" in services:
        raise ServiceError("configure Traefik through the checked edge settings")
    configs = {name: {f"{name}.conf": private_read(checked_path(path))} for name, path in services.items()}
    if "edge" in profile:
        configs["traefik"] = managed_edge_files(root, profile["edge"])

    pg = checked_path(profile["postgresql"]) if "postgresql" in profile else None
    if "netbird" in configs and pg is None:
        raise ServiceError("NetBird requires a protected profile for the existing PostgreSQL server")
    if not configs:
        raise ServiceError("no native services are configured")
    return root, configs, pg


def render(template, values):
    text = (TEMPLATES / template).read_text(encoding="utf-8")
    return re.sub(r"@([A-Z_]+)@", lambda match: str(values[match[1]]), text).encode()


def install_unit(name, data):
    path = UNIT_DIR / name
    if path.is_symlink():
        raise ServiceError(f"refusing to overwrite an existing unit symlink {name}")
    if path.exists() and not path.read_bytes().startswith(b"# native.service.in|"):
        raise ServiceError(f"refusing to overwrite an existing unmanaged unit {name}")
    return publish(path, data, 0o644)


def native_layout(root, name, files):
    suffix, account, description, executable, flag, bind = UNITS[name]
    state = root / "service-state" / name
    filename = f"{name}.conf"
    if name == "traefik":
        from edge import STATIC_FILE

        filename = STATIC_FILE
        entry_points = json.loads(files[filename])["entryPoints"].values()
        bind = any(int(entry["address"].rsplit(":", 1)[1]) < 1024 for entry in entry_points)
    config = root / "service-config" / filename
    arguments = f"{flag}{config}" if flag.endswith("=") else " ".join(filter(None, (flag, str(config))))
    if name == "redis":
        arguments += f" --daemonize no --supervised no --dir {state}"
    capability = "CapabilityBoundingSet="
    if bind:
        capability = "AmbientCapabilities=CAP_NET_BIND_SERVICE\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE"
    data = render("native.service.in", {
        "DESCRIPTION": description,
        "USER": account,
        "STATE": state,
        "EXEC": f"{root}/current/bin/{executable} {arguments}",
        "CAPABILITIES": capability,
    })
    return f"netbird-ha-{suffix}.service", account, state, config, data


def prepare_native(root, configs):
    for name, files in configs.items():
        unit, account, state, config, data = native_layout(root, name, files)
        user = get_user(account)
        verify_directory(state, 0o700, user.pw_uid, user.pw_gid)
        for filename, contents in files.items():
            publish(config.parent / filename, contents, 0o640, gid=user.pw_gid)
        install_unit(unit, data)


def service_running(unit):
    status = checked_command(["systemctl", "show", "--property=ActiveState", "--value", unit],
                             f"inspect systemd state for {unit}").strip()
    return status in {b"active", b"activating", b"reloading", b"deactivating", b"refreshing"}


def unit_definition(contents):
    # Older native units have an additional header comment and an empty optional
    # dependency after network.target. Their effective directives are unchanged.
    contents = re.sub(rb"\A(?:#[^\n]*\n)+", b"", contents)
    return contents.replace(b"\nAfter=network.target \n", b"\nAfter=network.target\n")


def require_active_match(unit, files):
    if not service_running(unit):
        return
    for path, contents in files.items():
        try:
            mode = path.lstat().st_mode
        except FileNotFoundError:
            mode = 0
        actual = path.read_bytes() if stat.S_ISREG(mode) else None
        matches = actual == contents
        if actual is not None and path.parent == UNIT_DIR and actual.startswith(b"# native.service.in|"):
            matches = unit_definition(actual) == unit_definition(contents)
        if not matches:
            raise ServiceError(
                f"{unit} is running and its managed file {path.name} would change; "
                "stop the affected unit in a planned maintenance window before preparing changed configuration"
            )


def guard_active_settings(root, configs):
    for name, configs_by_name in configs.items():
        unit, _, _, config, data = native_layout(root, name, configs_by_name)
        files = {config.parent / filename: contents for filename, contents in configs_by_name.items()}
        files[UNIT_DIR / unit] = data
        require_active_match(unit, files)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", required=True)
    parser.add_argument("action", choices=("check", "prepare"))
    args = parser.parse_args()
    try:
        if os.geteuid() != 0:
            raise ServiceError("native service preparation requires root")
        host_abi()
        root, configs, postgres = load_profile(args.profile)
        if postgres is not None:
            version = verify_postgresql(postgres)
            print(f"Existing PostgreSQL server version {version} and application roles verified")
        if args.action == "check":
            print("Native service profile verified")
            return 0
        with locked_root(root):
            pending = root / PENDING
            if pending.exists() or pending.is_symlink():
                raise ServiceError("complete pending installer recovery before changing services")
            guard_active_settings(root, configs)
            verify_directory(root / "service-config", 0o711)
            verify_directory(root / "service-state", 0o755)
            prepare_native(root, configs)
            checked_command(["systemctl", "daemon-reload"], "reload native systemd units")
            print("Native units prepared. Use the installer runtime profile to activate services.")
        return 0
    except (ServiceError, InstallerError, OSError) as exc:
        print(f"Native service error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
