# services.py|infrastructure_files/native/services.py|rev 2.1.0
"""Prepare the native NetBird HA systemd services."""

import argparse
import grp
import hashlib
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
import uuid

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
# Preparation writes disabled units only. No import, grant, bootstrap,
# migration, operator approval or initial synchronization command is a unit.
READERS = {"issuer-cli", "issuer-dashboard", "issuer-resource"}
GATEWAYS = {"credential-setup", "credential-machine", "credential-pat"}
for role in READERS:
    UNITS[role] = (role, f"nbha-{role}", f"NetBird HA {role}", "issuer-sync", "--action run --config", False)
for role in GATEWAYS:
    family = role.removeprefix("credential-")
    UNITS[role] = (role, f"nbha-{role}", f"NetBird HA {role}", "credential-gateway",
                   f"--family {family} --config", False)
UNITS["roster"] = ("roster", "nbha-roster", "NetBird HA local roster", "netbird-roster", "", False)
UNITS["proxy"] = ("proxy", "nbha-proxy", "NetBird HA private resource proxy", "netbird-proxy",
                  "--private --health-addr 127.0.0.1:18446 "
                  "--cert-dir /etc/netbird-ha/proxy-tls --private-config", False)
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


def shared_reference(profile, key):
    path = checked_path(profile.get(key + "File"))
    data = protected_read(path, private=False)
    info = path.lstat()
    if stat.S_IMODE(info.st_mode) not in {0o400, 0o440, 0o600, 0o640}:
        raise ServiceError("deployment references must be root-protected")
    if hashlib.sha256(data).hexdigest() != profile.get(key + "SHA256"):
        raise ServiceError("deployment reference digest mismatch")
    return parse_json(data, "deployment reference")


def deployment_profile(data):
    profile = parse_json(data, "deployment profile")
    if type(profile.get("version")) is not int or profile["version"] != 2:
        raise ServiceError("expected a version 2 deployment profile")
    required = {"version", "organizationID", "deploymentID", "dashboardStream", "cliStream",
                "issuer", "tenant", "minimumKeyset", "minimumEpoch", "publicSHA256", "admissionWaitMS"}
    optional = {"endpointPolicy", "generation", "resourceFile", "resourceSHA256", "credentialFile", "credentialSHA256",
                "placementFile", "placementSHA256", "placementWitness"}
    if not required <= profile.keys() <= (required | optional):
        raise ServiceError("deployment fields incomplete or unknown")
    ids = [profile[name] for name in ("organizationID", "deploymentID", "dashboardStream", "cliStream")]
    try:
        if any(not isinstance(v, str) or not uuid.UUID(v).int or str(uuid.UUID(v)) != v for v in ids) or len(set(ids)) != 4:
            raise ValueError
    except ValueError as exc:
        raise ServiceError("deployment identifiers must be distinct canonical UUIDs") from exc
    if (not isinstance(profile["tenant"], str) or not profile["tenant"] or
            not isinstance(profile["issuer"], str) or not profile["issuer"].startswith("https://") or
            type(profile["minimumEpoch"]) is not int or profile["minimumEpoch"] <= 0 or
            type(profile.get("generation", 0)) is not int or not 1 <= profile.get("generation", 1) <= 2**63-1 or
            type(profile.get("endpointPolicy", 0)) is not int or profile.get("endpointPolicy", 1) != 1 or
            type(profile["admissionWaitMS"]) is not int or not 0 <= profile["admissionWaitMS"] <= 3000):
        raise ServiceError("invalid deployment scope or deadlines")
    for name in ("minimumKeyset", "publicSHA256"):
        digest = profile[name]
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest) or digest == "0" * 64:
            raise ServiceError("invalid deployment digest")
    if {"placementFile", "placementSHA256", "placementWitness"} & profile.keys():
        allocation = checked_path(profile.get("placementFile"))
        witness = checked_path(profile.get("placementWitness"))
        if allocation == witness:
            raise ServiceError("placement inputs must be separate")
        try:
            gid = grp.getgrnam("netbird-placement").gr_gid
        except KeyError as exc:
            raise ServiceError("provision the dedicated netbird-placement group first") from exc
        document = protected_read(allocation, private=False)
        if hashlib.sha256(document).hexdigest() != profile.get("placementSHA256"):
            raise ServiceError("placement allocation digest mismatch")
        for path in (allocation, witness):
            check_parents(path)
            # Cold preparation precedes the first short-lived observation.
            if path == witness and not path.exists() and not path.is_symlink():
                continue
            info = path.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != gid
                    or stat.S_IMODE(info.st_mode) not in {0o440, 0o640}):
                raise ServiceError("placement inputs require read-only netbird-placement group access")
    for key in ("resource", "credential"):
        if key + "File" in profile or key + "SHA256" in profile:
            shared_reference(profile, key)
    return profile


def configure_identity(root, controls, configs):
    # Validate role separation before creating any accounts or writing units.
    deployment = None
    if "deployment" in controls:
        if "netbird" not in configs:
            raise ServiceError("a deployment sidecar requires the NetBird service")
        raw = private_read(checked_path(controls["deployment"]))
        deployment = deployment_profile(raw)
        destination = str(root / "service-config" / "deployment.json")
        server = configs["netbird"]["netbird.conf"]
        # Require the explicit Combined YAML path instead of adding authority
        # settings implicitly to a previous-generation server configuration.
        locations = re.findall(rb"(?m)^[ \t]+deploymentFile:[ \t]*([^\n]+)$", server)
        if (len(locations) != 1 or locations[0].strip() != destination.encode() or
                not re.search(rb"(?m)^server:[ \t]*\n(?:  [^\n]*\n)*?  deploymentFile: ", server)):
            raise ServiceError("set server.deploymentFile to the exact installed deployment.json path")
        configs["netbird"]["deployment.json"] = raw

    for name in configs.keys() & READERS:
        reader = parse_json(configs[name][name + ".conf"], "issuer reader")
        scope = reader.get("scope")
        audience = scope.get("audience") if isinstance(scope, dict) else None
        expected = "netbird-" + name.removeprefix("issuer-")
        if name == "issuer-resource":
            if not isinstance(audience, str) or not re.fullmatch("netbird-proxy-[a-z0-9][a-z0-9-]{0,44}", audience):
                raise ServiceError("expected a dedicated private resource audience")
        elif audience != expected:
            raise ServiceError("issuer reader audience differs from the service role")
        if not isinstance(reader.get("transport"), dict):
            raise ServiceError("issuer reader requires dedicated private transport")
        if checked_path(reader.get("dsnFile")) == checked_path(reader.get("floorFile")):
            raise ServiceError("issuer connection and floor must use distinct files")
        if deployment is not None:
            for left, right in (("org_id", "organizationID"), ("deployment_id", "deploymentID"), ("issuer", "issuer")):
                if not scope.get(left) or scope[left] != deployment.get(right):
                    raise ServiceError("reader scope differs from deployment")
            if name != "issuer-resource":
                stream = "cliStream" if name == "issuer-cli" else "dashboardStream"
                if not scope.get("stream_id") or scope["stream_id"] != deployment.get(stream):
                    raise ServiceError("reader stream differs from deployment")

    for name in configs.keys() & GATEWAYS:
        raw = configs[name][name + ".conf"]
        profile = deployment_profile(raw)
        if deployment is not None and raw != configs["netbird"]["deployment.json"]:
            raise ServiceError("credential gateway requires the identical deployment bytes")
        enrollment = shared_reference(profile, "credential")
        duties = enrollment.get("duties")
        family = name.removeprefix("credential-")
        if not isinstance(duties, dict) or not isinstance(duties.get(family), dict):
            raise ServiceError("credential service lacks an enrolled duty")
        try:
            group = grp.getgrnam("nbha-credentials")
        except KeyError as exc:
            raise ServiceError("provision the dedicated nbha-credentials system group first") from exc
        for key in ("credentialFile", "resourceFile"):
            if key in profile:
                info = checked_path(profile[key]).lstat()
                if not info.st_mode & 0o040 or info.st_gid != group.gr_gid:
                    raise ServiceError("allow the credential group read-only access to deployment references")

    if "proxy" in configs:
        if configs.keys() & ({"netbird", "traefik"} | READERS | GATEWAYS) or "edge" in controls:
            raise ServiceError("keep the private resource proxy in an independent service profile")
        proxy = parse_json(configs["proxy"]["proxy.conf"], "private proxy profile")
        targets = proxy.get("targets")
        if (type(proxy.get("version")) is not int or proxy["version"] != 2
                or not isinstance(targets, list) or not 1 <= len(targets) <= 256
                or not isinstance(proxy.get("management"), str) or not proxy["management"].startswith("https://")):
            raise ServiceError("expected an enrolled private proxy with verified management TLS")
        devices = []
        for target in targets:
            policy = target.get("policy") if isinstance(target, dict) else None
            name = policy.get("listenerDevice") if isinstance(policy, dict) else None
            if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,15}", name):
                raise ServiceError("expected a protected kernel interface name")
            devices.append(name)
        if len(set(devices)) != 1:
            raise ServiceError("one private proxy can serve only one enrolled interface")
        configs["roster"] = {"roster.conf": devices[0].encode()}


def load_profile(path):
    profile = parse_json(private_read(checked_path(path)), "service profile")
    if not set(profile) <= {"schema", "install_root", "services", "postgresql", "edge", "deployment"} or type(profile.get("schema")) is not int or profile["schema"] != 1:
        raise ServiceError("service profile requires schema 1 and only recognized settings")

    root = checked_path(profile.get("install_root"))
    check_parents(root)
    verify_directory(root, 0o755, create=False)

    services = profile.get("services", {})
    if not isinstance(services, dict) or not set(services) <= UNITS.keys():
        raise ServiceError("services must be a map of supported service names to configuration files")
    if "roster" in services:
        raise ServiceError("roster helper requires an approved private proxy profile")
    if "traefik" in services:
        raise ServiceError("configure Traefik through the checked edge settings")
    configs = {name: {f"{name}.conf": private_read(checked_path(path))} for name, path in services.items()}
    configure_identity(root, profile, configs)
    if "edge" in profile:
        configs["traefik"] = managed_edge_files(root, profile["edge"])

    pg = checked_path(profile["postgresql"]) if "postgresql" in profile else None
    if configs.keys() & ({"netbird"} | READERS | GATEWAYS) and pg is None:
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
    if name == "roster":
        device = files["roster.conf"].decode("ascii")
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,15}", device):
            raise ServiceError("invalid roster device")
        arguments = f"--device {device}"
        capability = ("AmbientCapabilities=CAP_NET_ADMIN\nCapabilityBoundingSet=CAP_NET_ADMIN\n"
                      "RuntimeDirectory=netbird-ha-roster\nRuntimeDirectoryMode=0750\n"
                      "RestrictAddressFamilies=AF_UNIX AF_NETLINK\nLimitCORE=0\n"
                      "ProtectKernelTunables=yes\nProtectKernelModules=yes\nRestrictNamespaces=yes")
    if name == "proxy":
        capability += "\nSupplementaryGroups=nbha-roster\nLimitCORE=0"
    if name in GATEWAYS or ("deployment.json" in files and
                           "credentialFile" in parse_json(files["deployment.json"], "deployment")):
        capability += "\nSupplementaryGroups=nbha-credentials"
    role_profile = files.get("deployment.json" if name == "netbird" else filename)
    if role_profile and (name in GATEWAYS or name == "netbird"):
        if "placementFile" in parse_json(role_profile, "deployment"):
            capability += "\nSupplementaryGroups=netbird-placement"
    data = render("native.service.in", {
        "DESCRIPTION": description,
        "USER": account,
        "STATE": state,
        "EXEC": f"{root}/current/bin/{executable} {arguments}",
        "CAPABILITIES": capability,
    })
    if name == "proxy":
        data = data.replace(b"After=network.target\n",
                            b"After=network.target netbird-ha-roster.service\nRequires=netbird-ha-roster.service\n")
    return f"netbird-ha-{suffix}.service", account, state, config, data


def prepare_native(root, configs):
    for name, files in configs.items():
        unit, account, state, config, data = native_layout(root, name, files)
        user = get_user(account)
        verify_directory(state, 0o700, user.pw_uid, user.pw_gid)
        for filename, contents in files.items():
            if name in READERS:
                publish(config.parent / filename, contents, 0o600, uid=user.pw_uid, gid=user.pw_gid)
            else:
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
