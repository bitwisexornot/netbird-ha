# services.py|infrastructure_files/native/services.py|rev 4.2.0
"""Prepare the native NetBranch systemd services."""

import argparse
import grp
import hashlib
import ipaddress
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

from activation import (ISSUER_ROLE, InstallerError, PENDING, host_abi, locked_root,
                        read_current, trusted_dir, verify_generation)
from postgresql import verify_postgresql


SERVICE_USER = "nb-server"
UNIT_DIR = Path("/etc/systemd/system")
TEMPLATES = Path(__file__).resolve().parent / "systemd"
UNITS = {
    "netbranch": ("server", SERVICE_USER, "NetBranch Server", "netbranch-server", "--config", True),
    "redis": ("redis", "nb-redis", "NetBranch Redis", "redis-server", "", False),
    "coturn": ("coturn", "nb-coturn", "NetBranch TURN", "turnserver", "-c", True),
    "traefik": ("traefik", "nb-traefik", "NetBranch Traefik", "traefik", "--configFile=", True),
}
# Preparation writes disabled units only. No import, grant, bootstrap,
# migration, operator approval or initial synchronization command is a unit.
GATEWAYS = {"credential-setup", "credential-machine", "credential-pat"}
for role in GATEWAYS:
    family = role.removeprefix("credential-")
    UNITS[role] = (role, f"nb-{role}", f"NetBranch {role}", "credential-gateway",
                   f"--family {family} --config", False)
UNITS["roster"] = ("roster", "nb-roster", "NetBranch local roster", "netbranch-roster", "", False)
UNITS["proxy"] = ("proxy", "nb-proxy", "NetBranch private resource proxy", "netbranch-proxy",
                  "--private --health-addr 127.0.0.1:18446 "
                  "--cert-dir /etc/netbranch/proxy-tls --private-config", False)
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


def paired_issuer(value):
    """Validate the signed identifier exactly, including an optional explicit 443."""
    if not isinstance(value, str) or len(value) > 128:
        return False
    match = re.fullmatch(r"https://(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}"
                         r"(?::([1-9][0-9]{0,4}))?", value)
    return match is not None and (match[1] is None or int(match[1]) <= 65535)


def mcp_pin(profile):
    """Validate only local MCP commitments, including a prior installed profile."""
    if "mcpSHA256" not in profile and "mcpEpoch" not in profile:
        return None
    digest, epoch, minimum = (profile.get(key) for key in ("mcpSHA256", "mcpEpoch", "minimumEpoch"))
    if (not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest) or digest == "0" * 64 or
            type(epoch) is not int or type(minimum) is not int or not 1 <= minimum <= epoch <= 2**63 - 1):
        raise ServiceError("MCP requires a paired digest and positive epoch at or above the deployment minimum")
    return digest, epoch


def guard_mcp_pin(root, configs):
    """Reject local rollback before writing. PostgreSQL enforces the reviewed transition."""
    path = root / "service-config" / "deployment.json"
    if "netbranch" not in configs or not (path.exists() or path.is_symlink()):
        return
    old = mcp_pin(parse_json(protected_read(path, private=False), "installed deployment"))
    if old is None:
        return
    raw = configs["netbranch"].get("deployment.json")
    new = mcp_pin(parse_json(raw, "deployment")) if raw is not None else None
    if new is None or (old != new and (new[0] == old[0] or new[1] <= old[1])):
        raise ServiceError("preserve the existing MCP pair or install a new signed profile at a higher epoch")


def deployment_profile(data):
    profile = parse_json(data, "deployment profile")
    if type(profile.get("version")) is not int or profile["version"] != 2:
        raise ServiceError("expected a version 2 deployment profile")
    required = {"version", "organizationID", "deploymentID", "dashboardStream", "cliStream",
                "issuer", "tenant", "minimumKeyset", "minimumEpoch", "publicSHA256", "admissionWaitMS"}
    optional = {"endpointPolicy", "generation", "resourceFile", "resourceSHA256", "credentialFile", "credentialSHA256",
                "placementFile", "placementSHA256", "placementWitness", "mcpSHA256", "mcpEpoch"}
    if not required <= profile.keys() <= (required | optional):
        raise ServiceError("deployment fields incomplete or unknown")
    ids = [profile[name] for name in ("organizationID", "deploymentID", "dashboardStream", "cliStream")]
    try:
        if any(not isinstance(v, str) or not uuid.UUID(v).int or str(uuid.UUID(v)) != v for v in ids) or len(set(ids)) != 4:
            raise ValueError
    except ValueError as exc:
        raise ServiceError("deployment identifiers must be distinct canonical UUIDs") from exc
    if (not isinstance(profile["tenant"], str) or not profile["tenant"] or
            not paired_issuer(profile["issuer"]) or
            type(profile["minimumEpoch"]) is not int or profile["minimumEpoch"] <= 0 or
            type(profile.get("generation", 0)) is not int or not 1 <= profile.get("generation", 1) <= 2**63-1 or
            type(profile.get("endpointPolicy", 0)) is not int or profile.get("endpointPolicy", 1) != 1 or
            type(profile["admissionWaitMS"]) is not int or not 0 <= profile["admissionWaitMS"] <= 3000):
        raise ServiceError("invalid deployment scope or deadlines")
    mcp_pin(profile)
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
            gid = grp.getgrnam("netbranch-placement").gr_gid
        except KeyError as exc:
            raise ServiceError("provision the dedicated netbranch-placement group first") from exc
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
                raise ServiceError("placement inputs require read-only netbranch-placement group access")
    for key in ("resource", "credential"):
        if key + "File" in profile or key + "SHA256" in profile:
            shared_reference(profile, key)
    return profile


def check_backend_plan(policy):
    """Reject unreviewed address expansions before preparing either side."""
    entries = policy.get("backendPrefixes")
    if not isinstance(entries, list) or not 1 <= len(entries) <= 32 or any(type(v) is not str for v in entries):
        raise ServiceError("expected one to 32 private backend prefixes")
    try:
        digest = hashlib.sha256(("\n".join(entries) + "\n").encode("ascii")).hexdigest()
        address = ipaddress.IPv4Address(policy["backendIP"])
        networks = [ipaddress.IPv4Network(v, strict=True) for v in entries]
    except (KeyError, TypeError, ValueError) as exc:
        raise ServiceError("invalid private backend allocation") from exc
    allowed = [ipaddress.IPv4Network(v) for v in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","100.64.0.0/10")]
    reserved = ipaddress.IPv4Network("10.240.0.0/20")
    if (not isinstance(policy["backendIP"], str) or str(address) != policy["backendIP"] or
            not any(address in net for net in networks) or entries != sorted(map(str, networks)) or
            policy.get("backendPlanSHA256") != digest):
        raise ServiceError("backend address or approved plan differs")
    for index, net in enumerate(networks):
        if (not any(net.subnet_of(pool) for pool in allowed) or
                (net.overlaps(reserved) and not net.subnet_of(reserved)) or
                any(net.overlaps(earlier) for earlier in networks[:index])):
            raise ServiceError("overlapping or prohibited backend prefix")
    return digest


def resource_scopes(deployment):
    """Consolidate replicas of a signed resource without masking divergence."""
    enrollment = shared_reference(deployment, "resource")
    entries = enrollment.get("entries")
    if enrollment.get("version") != 2 or not isinstance(entries, list) or not 1 <= len(entries) <= 256:
        raise ServiceError("invalid resource inventory")
    by_id, audiences, streams, backends = {}, {}, {}, {}
    for entry in entries:
        policy = entry.get("policy") if isinstance(entry, dict) else None
        if not isinstance(policy, dict):
            raise ServiceError("invalid resource policy")
        if policy.get("mode") != "resource":
            continue
        fields = [policy.get(k) for k in ("resourceID", "audience", "streamID", "origin", "backendIP")]
        if any(not isinstance(v, str) or not v for v in fields):
            raise ServiceError("incomplete resource routing identity")
        resource, audience, stream, origin, backend = fields
        if not re.fullmatch(r"netbranch-proxy-[a-z][a-z0-9]{0,9}", audience):
            raise ServiceError("resource audience requires a valid reader name")
        epoch, port = policy.get("epoch"), policy.get("backendPort")
        if type(epoch) is not int or epoch < 1 or type(port) is not int or not 1 <= port <= 65535:
            raise ServiceError("invalid resource generation or destination")
        assignment = (audience, stream, epoch, origin, backend, port, check_backend_plan(policy))
        if (by_id.setdefault(resource, assignment) != assignment or
                audiences.setdefault(audience, resource) != resource or
                streams.setdefault(stream, resource) != resource or
                backends.setdefault((backend, port), resource) != resource):
            raise ServiceError("resource reader assignments diverge or overlap")
    return {entry[:3] for entry in by_id.values()}


def check_reader_endpoint(transport, addresses, hosts, signers):
    try:
        source = transport.get("address", "")
        host, separator, port = source.rpartition(":")
        address = ipaddress.ip_address(host.strip("[]"))
        canonical = f"[{address}]" if address.version == 6 else str(address)
        if (not separator or not 1 <= int(port) <= 65535 or f"{canonical}:{int(port)}" != source or
                address.is_unspecified or address.is_multicast or "%" in source or
                (address.version == 6 and address.ipv4_mapped is not None)):
            raise ValueError
    except (ValueError, AttributeError) as exc:
        raise ServiceError("expected a canonical reader destination") from exc
    identity, key = transport.get("host"), transport.get("signingKey")
    if (not isinstance(identity, str) or not identity.endswith(":" + port) or
            not isinstance(key, str) or not re.fullmatch("[a-f0-9]{64}", key) or
            hashlib.sha256(bytes.fromhex(key)).hexdigest() != transport.get("signingSHA256")):
        raise ServiceError("invalid private reader identity or signing key")
    if source in addresses or identity in hosts or key in signers:
        raise ServiceError("resource readers require separate endpoints and signing duties")
    addresses.add(source)
    hosts.add(identity)
    signers.add(key)



def combined_listener(value):
    try:
        host, separator, port = value.rpartition(":")
        address = ipaddress.ip_address(host.strip("[]"))
        canonical = f"[{address}]" if address.version == 6 else str(address)
        if (not separator or "%" in host or not 1 <= int(port) <= 65535
                or f"{canonical}:{int(port)}" != value or address.is_multicast
                or address.is_unspecified or address.is_link_local or canonical == "255.255.255.255"
                or getattr(address, "ipv4_mapped", None) is not None):
            raise ValueError
        return value
    except (ValueError, AttributeError, TypeError) as exc:
        raise ServiceError("expected a canonical unicast service listener") from exc


def public_profile_digest(profile):
    # Match encoding/json on the fixed public profile struct, independent of YAML order.
    fields = ("version", "issuer", "jwksURL", "caFile", "dashboardOrigin", "clientOrigin",
              "tenant", "refreshSeconds", "maxStaleSeconds", "peerLeaseSeconds")
    raw = json.dumps({k: profile[k] for k in fields}, separators=(",", ":"), ensure_ascii=False)
    for c in ("<", ">", "&", chr(0x2028), chr(0x2029)):
        raw = raw.replace(c, f"\\u{ord(c):04x}")
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def check_combined(raw, destination, deployment):
    try:
        import identity_profile as converter
        import yaml
    except ImportError:
        raise ServiceError("install python3-yaml and keep identity_profile.py beside services.py") from None
    try:
        document = yaml.load(raw.decode("utf-8"), Loader=converter.StrictLoader)
        if type(document) is not dict or set(document) != {"server"}:
            raise ServiceError("expected a single Combined server mapping")
        server = document["server"]
        if type(server) is not dict or not server.keys() <= converter.COMBINED - {"auth", "authStore"}:
            raise ServiceError("unsupported Combined server field")
        if server.get("deploymentFile") != destination:
            raise ServiceError("set server.deploymentFile to the exact installed deployment.json path")
        profile = server["identity"]
        if type(profile) is not dict or type(server.get("store")) is not dict or server["store"].get("engine") != "postgres":
            raise ServiceError("Combined requires a public identity and PostgreSQL store")
        if (server["store"].get("dsn") or server["store"].get("file") or
                any(key in server for key in ("activityStore", "accessLogStore", "cacheRedisURLFile"))):
            raise ServiceError("use the commissioned HA profile for all data stores")
        converter.check_profile(profile)
        if (profile["issuer"] != deployment["issuer"] or profile["tenant"] != deployment["tenant"]
                or public_profile_digest(profile) != deployment["publicSHA256"]):
            raise ServiceError("Combined public identity differs from the signed deployment")
        ha = checked_path(server["managementHAConfigFile"])
        if str(ha) in (destination, profile["caFile"]):
            raise ServiceError("Combined requires separate deployment, CA and HA files")
        port = server.get("metricsPort", 9090)
        if type(port) is not int or not 1 <= port <= 65535:
            raise ServiceError("invalid Combined metrics port")
        listeners = [combined_listener(server["listenAddress"]), f"127.0.0.1:{port}"]
        addresses = server.get("relays", {}).get("addresses", [])
        if type(addresses) is not list or any(type(v) is not str or not v for v in addresses):
            raise ServiceError("invalid Combined relay addresses")
        if not addresses or "healthcheckAddress" in server:
            listeners.append(combined_listener(server["healthcheckAddress"]))
        if len(set(listeners)) != len(listeners):
            raise ServiceError("Combined TCP listeners must be distinct")
        ports = server.get("stunPorts", [3478])
        if (type(ports) is not list or not ports or any(type(n) is not int or n < 1 or n > 65535 for n in ports)
                or len(set(ports)) != len(ports)):
            raise ServiceError("invalid Combined STUN ports")
    except (converter.Blocked, yaml.YAMLError, OSError, AttributeError, ValueError, TypeError,
            KeyError, RecursionError, OverflowError):
        raise ServiceError("invalid or incomplete Combined service profile") from None


def review_credential(root, family, path, raw):
    """Use the actual prepared gateway parser before writing a disabled unit."""
    releases = root / "releases"
    if not releases.exists():
        raise ServiceError("prepare the immutable credential gateway release first")
    trusted_dir(releases)
    names = [entry.name for entry in releases.iterdir()]
    if len(names) != 1 or read_current(root) not in (None, names[0]):
        raise ServiceError("credential review requires one unambiguous installed generation")
    generation = names[0]
    manifest = verify_generation(root, generation)
    target = "bin/credential-gateway"
    if manifest["files"].get(target, {}).get("mode") != 0o755:
        raise ServiceError("missing credential gateway in prepared release")
    binary = releases / generation / target
    with binary.open("rb") as executable:
        if executable.read(4) != b"\x7fELF":
            raise ServiceError("expected a compiled credential gateway")
    checked_command([binary, "--review", "--family", family, "--config", path],
                    "review of signed credential enrollment")
    if private_read(path) != raw:
        raise ServiceError("credential deployment changed during review")


def configure_identity(root, controls, configs):
    # Validate role separation before creating any accounts or writing units.
    deployment = None
    if "netbranch" in configs and "deployment" not in controls:
        raise ServiceError("NetBranch requires a generation-two deployment sidecar")
    if "deployment" in controls:
        if "netbranch" not in configs:
            raise ServiceError("a deployment sidecar requires the NetBranch service")
        raw = private_read(checked_path(controls["deployment"]))
        deployment = deployment_profile(raw)
        destination = str(root / "service-config" / "deployment.json")
        server = configs["netbranch"]["netbranch.conf"]
        check_combined(server, destination, deployment)
        configs["netbranch"]["deployment.json"] = raw

    # Resolve resource instances before any account or service writes. The
    # issuer and PostgreSQL ACLs enforce the actual login-to-stream binding.
    readers = {name for name in configs if ISSUER_ROLE.fullmatch(name)}
    audiences, streams, shared_paths, certificates = set(), set(), set(), set()
    addresses, hosts, signers, resources = set(), set(), set(), set()
    for name in sorted(readers):
        reader = parse_json(configs[name][name + ".conf"], "issuer reader")
        scope = reader.get("scope")
        if not isinstance(scope, dict) or not paired_issuer(scope.get("issuer")):
            raise ServiceError("issuer reader requires a canonical HTTPS issuer")
        audience = scope.get("audience")
        expected = ("netbranch-proxy-" + name.removeprefix("issuer-resource-")
                    if name.startswith("issuer-resource-") else "netbranch-" + name.removeprefix("issuer-"))
        if audience != expected:
            raise ServiceError("issuer reader audience differs from the service role")
        if not isinstance(reader.get("transport"), dict):
            raise ServiceError("issuer reader requires dedicated private transport")
        stream_id = scope.get("stream_id")
        transport = reader["transport"]
        thumbprint = transport.get("clientSHA256")
        try:
            if (not isinstance(stream_id, str) or not uuid.UUID(stream_id).int or
                    str(uuid.UUID(stream_id)) != stream_id):
                raise ValueError
        except ValueError as exc:
            raise ServiceError("issuer reader requires a canonical stream UUID") from exc
        if (not isinstance(thumbprint, str) or not re.fullmatch("[0-9a-f]{64}", thumbprint) or
                thumbprint == "0" * 64 or thumbprint in certificates):
            raise ServiceError("issuer reader requires a dedicated certificate pin")
        if audience in audiences or stream_id in streams:
            raise ServiceError("issuer reader audience and stream must be unique")
        if deployment and name.startswith("issuer-resource-") and stream_id in {
                deployment[k] for k in ("organizationID", "deploymentID", "cliStream", "dashboardStream")}:
            raise ServiceError("resource stream conflicts with deployment identity")
        if name.startswith("issuer-resource-"):
            check_reader_endpoint(transport, addresses, hosts, signers)
            epoch = scope.get("epoch")
            if type(epoch) is not int or epoch < 1:
                raise ServiceError("resource reader requires a positive epoch")
            resources.add((audience, stream_id, epoch))
        audiences.add(audience)
        streams.add(stream_id)
        certificates.add(thumbprint)
        for path in (reader.get("dsnFile"), reader.get("floorFile"), transport.get("certFile"),
                     transport.get("keyFile")):
            address = checked_path(path)
            if address in shared_paths:
                raise ServiceError("reader credentials and state require distinct files")
            shared_paths.add(address)
        if deployment is not None:
            for left, right in (("org_id", "organizationID"), ("deployment_id", "deploymentID"), ("issuer", "issuer")):
                if not scope.get(left) or scope[left] != deployment.get(right):
                    raise ServiceError("reader scope differs from deployment")
            if not name.startswith("issuer-resource-"):
                stream = "cliStream" if name == "issuer-cli" else "dashboardStream"
                if not scope.get("stream_id") or scope["stream_id"] != deployment.get(stream):
                    raise ServiceError("reader stream differs from deployment")

    if resources and deployment and resources != resource_scopes(deployment):
        raise ServiceError("resource readers must cover the complete pinned inventory")

    gateways = configs.keys() & GATEWAYS
    if len(gateways) > 1:
        raise ServiceError("prepare only one private credential service at a time")
    for name in gateways:
        raw = configs[name][name + ".conf"]
        profile = deployment_profile(raw)
        if deployment is not None and raw != configs["netbranch"]["deployment.json"]:
            raise ServiceError("credential gateway requires the identical deployment bytes")
        family = name.removeprefix("credential-")
        if "credentialFile" not in profile:
            raise ServiceError("credential service requires a signed site enrollment")
        review_credential(root, family, checked_path(controls["services"][name]), raw)
        try:
            group = grp.getgrnam("nb-credentials")
        except KeyError as exc:
            raise ServiceError("provision the dedicated nb-credentials system group first") from exc
        for key in ("credentialFile", "resourceFile"):
            if key in profile:
                info = checked_path(profile[key]).lstat()
                if not info.st_mode & 0o040 or info.st_gid != group.gr_gid:
                    raise ServiceError("allow the credential group read-only access to deployment references")

    if "proxy" in configs:
        if configs.keys() & ({"netbranch", "traefik"} | readers | GATEWAYS) or "edge" in controls:
            raise ServiceError("keep the private resource proxy in an independent service profile")
        proxy = parse_json(configs["proxy"]["proxy.conf"], "private proxy profile")
        targets = proxy.get("targets")
        if (type(proxy.get("version")) is not int or proxy["version"] != 3
                or not isinstance(targets, list) or not 1 <= len(targets) <= 256
                or not isinstance(proxy.get("management"), str) or not proxy["management"].startswith("https://")):
            raise ServiceError("expected an enrolled private proxy with verified management TLS")
        devices = []
        for target in targets:
            policy = target.get("policy") if isinstance(target, dict) else None
            name = policy.get("listenerDevice") if isinstance(policy, dict) else None
            if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,15}", name):
                raise ServiceError("expected a protected kernel interface name")
            if policy.get("mode") == "resource":
                check_backend_plan(policy)
                vendor = target.get("vendor")
                if (not isinstance(vendor, dict) or "epochFile" in vendor or
                        not isinstance(vendor.get("epochDatabase"), dict)):
                    raise ServiceError("expected a shared resource epoch database reader")
            elif "backendPrefixes" in policy or "backendPlanSHA256" in policy:
                check_backend_plan(policy)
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
    if (not isinstance(services, dict) or len(services) > 16 or
            any(name not in UNITS and not ISSUER_ROLE.fullmatch(name) for name in services)):
        raise ServiceError("services must be a map of supported service names to configuration files")
    if "roster" in services:
        raise ServiceError("roster helper requires an approved private proxy profile")
    if "traefik" in services:
        raise ServiceError("configure Traefik through the checked edge settings")
    configs = {name: {f"{name}.conf": private_read(checked_path(path))} for name, path in services.items()}
    configure_identity(root, profile, configs)
    guard_mcp_pin(root, configs)
    if "edge" in profile:
        configs["traefik"] = managed_edge_files(root, profile["edge"])

    pg = checked_path(profile["postgresql"]) if "postgresql" in profile else None
    if (configs.keys() & ({"netbranch"} | GATEWAYS) or any(map(ISSUER_ROLE.fullmatch, configs))) and pg is None:
        raise ServiceError("NetBranch requires a protected profile for the existing PostgreSQL server")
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
    if ISSUER_ROLE.fullmatch(name):
        suffix, account, description = name, f"nb-{name}", f"NetBranch {name}"
        executable, flag, bind = "issuer-sync", "--action run --config", False
    else:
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
    if ISSUER_ROLE.fullmatch(name):
        capability += "\nRestartPreventExitStatus=2"
    if bind:
        capability = "AmbientCapabilities=CAP_NET_BIND_SERVICE\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE"
    if name == "roster":
        device = files["roster.conf"].decode("ascii")
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,15}", device):
            raise ServiceError("invalid roster device")
        arguments = f"--device {device}"
        capability = ("AmbientCapabilities=CAP_NET_ADMIN\nCapabilityBoundingSet=CAP_NET_ADMIN\n"
                      "RuntimeDirectory=netbranch-roster\nRuntimeDirectoryMode=0750\n"
                      "RestrictAddressFamilies=AF_UNIX AF_NETLINK\nLimitCORE=0\n"
                      "ProtectKernelTunables=yes\nProtectKernelModules=yes\nRestrictNamespaces=yes")
    if name == "proxy":
        capability += "\nSupplementaryGroups=nb-roster\nLimitCORE=0"
    if name in GATEWAYS or ("deployment.json" in files and
                           "credentialFile" in parse_json(files["deployment.json"], "deployment")):
        capability += "\nSupplementaryGroups=nb-credentials"
    role_profile = files.get("deployment.json" if name == "netbranch" else filename)
    if role_profile and (name in GATEWAYS or name == "netbranch"):
        if "placementFile" in parse_json(role_profile, "deployment"):
            capability += "\nSupplementaryGroups=netbranch-placement"
    data = render("native.service.in", {
        "DESCRIPTION": description,
        "USER": account,
        "STATE": state,
        "EXEC": f"{root}/current/bin/{executable} {arguments}",
        "CAPABILITIES": capability,
    })
    if name == "proxy":
        data = data.replace(b"After=network.target\n",
                            b"After=network.target netbranch-roster.service\nRequires=netbranch-roster.service\n")
    return f"netbranch-{suffix}.service", account, state, config, data


def prepare_native(root, configs):
    for name, files in configs.items():
        unit, account, state, config, data = native_layout(root, name, files)
        user = get_user(account)
        verify_directory(state, 0o700, user.pw_uid, user.pw_gid)
        for filename, contents in files.items():
            if ISSUER_ROLE.fullmatch(name):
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
            guard_mcp_pin(root, configs)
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
