# stage06_edge.py|tests/integration/guest/stage06_edge.py|rev 0.1.0
# Copyright 2024-2027 Brian Verre, All Rights Reserved.

"""Qualify native TLS ingress and real cross-guest peer traffic."""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import contextlib
import errno
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
from threading import Barrier
import time
import traceback
from urllib import parse, request
from urllib.error import HTTPError, URLError

import stage06_peer as peer
from stage01 import GuestHTTP, LabError, authenticate, checked_command, create_setup_key, emit, require_guest
from stage04_signal import assert_role, put, stop_unit
import stage05_management as management


WORK = Path("/run/netbird-ha-stage06")
INSTALL = Path("/var/lib/netbird-ha-stage06")
HOSTNAME = "edge.stage06.test"
EDGESVC = "netbird-stage06-traefik"
DASHSVC = "netbird-stage06-dashboard"
RELAYSVC = "netbird-stage06-relay"
EDGEUSER = "nbedgefixture"
DASHUSER = "nbdashfixture"
ASSETS = ("combined", "client", "relay", "traefik", "redis", "postgres", "icu", "credentials", "native")
PORTS = ("management_port", "health_port", "metrics_port", "stun_port", "pg_port", "redis_port",
         "edge_port", "edge_readiness_port", "dashboard_port", "relay_port", "relay_health_port",
         "relay_metrics_port")
TRAEFIK_SHA256 = "aab2e9145e7693e6d097d2bd4ef4e3606292e7c569b2774e7a62f812ed53a5c8"
JWT_REASONS = {
    "token used before issued": "before_issued",
    "token is not valid yet": "before_valid",
    "token is expired": "expired",
    "unable to find appropriate key": "key_not_found",
    "signature is invalid": "invalid_signature",
    "invalid audience": "invalid_audience",
    "invalid issuer": "invalid_issuer",
}


class TLSHTTP(GuestHTTP):
    def local_url(self, value, source=None):
        target = parse.urljoin(source or self.base, value)
        parts = parse.urlsplit(target)
        if parts.scheme != "https" or parts.netloc != self.origin or parts.fragment:
            raise LabError("the fixture refused a cross-origin or insecure OAuth redirect")
        return target


def build_inputs(directory):
    management.build_inputs(directory)
    pki = directory / "pki"
    pki.mkdir(mode=0o700)
    with contextlib.ExitStack() as cleanup:
        ca_key, csr = pki / "ca.key", pki / "edge.csr"
        for private in (ca_key, csr, pki / "extensions", pki / "ca.srl"):
            cleanup.callback(private.unlink, missing_ok=True)
        checked_command([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256",
            "-days", "7", "-subj", "/CN=NetBird disposable stage06 lab CA",
            "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-addext", "subjectKeyIdentifier=hash",
            "-keyout", str(ca_key), "-out", str(pki / "ca.crt"),
        ], "generate disposable TLS CA", timeout=10)
        checked_command([
            "openssl", "req", "-newkey", "rsa:2048", "-nodes", "-sha256",
            "-subj", f"/CN={HOSTNAME}", "-keyout", str(pki / "edge.key"), "-out", str(csr),
        ], "generate disposable edge TLS request", timeout=10)
        extensions = put(pki / "extensions", "\n".join((
            f"subjectAltName=DNS:{HOSTNAME}", "extendedKeyUsage=serverAuth", "basicConstraints=critical,CA:FALSE",
            "keyUsage=critical,digitalSignature,keyEncipherment", "subjectKeyIdentifier=hash",
            "authorityKeyIdentifier=keyid,issuer", "",
        )))
        checked_command([
            "openssl", "x509", "-req", "-in", str(csr), "-CA", str(pki / "ca.crt"),
            "-CAkey", str(ca_key), "-CAcreateserial", "-extfile", str(extensions), "-days", "5",
            "-out", str(pki / "edge.crt"),
        ], "sign the disposable edge server certificate", timeout=10)
    checked_command(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(pki / "issuer.pem")],
                    "generate disposable Management peer issuer", timeout=10)
    put(pki / "signal-envelope", secrets.token_hex(32) + "\n")


def artifact(cfg, name, relative, directory=False):
    resolved = (cfg["root"] / relative).resolve()
    if not resolved.is_relative_to(cfg["root"]):
        raise LabError(f"native edge artifact escaped the staging directory ({name})")
    if not (resolved.is_dir() if directory else resolved.is_file()):
        raise LabError(f"stage the required edge fixture artifact ({name})")
    return resolved


def load(path):
    cfg = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(cfg, dict) or cfg.keys() != set(ASSETS + PORTS + ("left", "right", "dashboard")):
        raise LabError("invalid native edge fixture fields")
    addresses = [ipaddress.IPv4Address(cfg[role]) for role in ("left", "right")]
    if len(set(addresses)) != 2 or any(ip not in ipaddress.IPv4Network("172.16.0.0/12") for ip in addresses):
        raise LabError("native edge fixture requires two distinct private QEMU NICs")
    ports = [cfg[key] for key in PORTS]
    if any(type(port) is not int or not 1024 <= port < 65536 for port in ports) or len(set(ports)) != len(ports):
        raise LabError("invalid native edge fixture port allocation")
    cfg["source"], cfg["root"] = path.resolve(), path.resolve().parent
    for key in ASSETS:
        cfg[key] = artifact(cfg, key, cfg[key], key in ("credentials", "native"))
    keyfile = cfg["credentials"] / "shared.json"
    if keyfile.is_symlink() or keyfile.stat().st_mode & 0o077:
        raise LabError("stage the native fixture secrets with mode 0600")
    cfg["secrets"] = json.loads(keyfile.read_text(encoding="ascii"))
    if any(not re.fullmatch(r"[0-9a-f]{48}", cfg["secrets"][key])
           for key in (*management.DBS, "redis", "relay")):
        raise LabError("unexpected native edge credential format")
    cfg["origin"] = f"https://{HOSTNAME}:{cfg['edge_port']}"
    cfg["work"] = WORK
    WORK.mkdir(mode=0o711, exist_ok=True)
    WORK.chmod(0o711)
    management.WORK.mkdir(mode=0o711, exist_ok=True)
    return cfg


def configure_ca(cfg):
    pki = cfg["credentials"] / "pki"
    checked_command(["openssl", "verify", "-x509_strict", "-purpose", "sslserver", "-verify_hostname", HOSTNAME,
                     "-CAfile", str(pki / "ca.crt"), str(pki / "edge.crt")],
                    "verify the synthetic edge certificate using the strict guest verifier", timeout=10)
    trusted = Path("/usr/local/share/ca-certificates/netbird-stage06-fixture.crt")
    shutil.copyfile(pki / "ca.crt", trusted)
    trusted.chmod(0o644)
    checked_command(["update-ca-certificates"], "activate fixture CA on the disposable guest", timeout=24)
    with Path("/etc/hosts").open("a", encoding="ascii") as hosts:
        hosts.write(f"\n{cfg['left']} {HOSTNAME}\n")


def setup_proxy_identity():
    checked_command(["useradd", "--system", "--user-group", "--no-create-home", "--shell", "/usr/sbin/nologin", EDGEUSER],
                    "create an unprivileged native edge service identity", timeout=12)
    INSTALL.mkdir(mode=0o755)
    INSTALL.chmod(0o755)
    return pwd.getpwnam(EDGEUSER)


def edge_profile(cfg):
    result = {
        "hostname": HOSTNAME,
        "listen": {"address": cfg["left"], "port": cfg["edge_port"]},
        "readiness_port": cfg["edge_readiness_port"],
        "tls": {"certificate": str(cfg["credentials"] / "pki/edge.crt"),
                "key": str(cfg["credentials"] / "pki/edge.key")},
        "combined": [f"{cfg[role]}:{cfg['management_port']}" for role in ("left", "right")],
        "relay": f"{cfg['left']}:{cfg['relay_port']}",
        "relay_readiness_port": cfg["relay_health_port"],
        "signal_ha": True,
        "access_log": True,
    }
    if cfg["dashboard"] is not None:
        result["dashboard"] = f"127.0.0.1:{cfg['dashboard_port']}"
    return result


def start_edge(cfg, identity, profile=None):
    sys.path.insert(0, str(cfg["native"]))
    import edge
    management.digest(cfg["traefik"], TRAEFIK_SHA256)
    paths = WORK / "traefik"
    paths.mkdir(mode=0o750)
    paths.chmod(0o750)
    os.chown(paths, 0, identity.pw_gid)
    cert = (cfg["credentials"] / "pki/edge.crt").read_bytes()
    key = (cfg["credentials"] / "pki/edge.key").read_bytes()
    payload = edge.render_config(edge_profile(cfg) if profile is None else profile, paths)
    payload[edge.TLS_FILE] = cert.rstrip() + b"\n" + key.rstrip() + b"\n"
    for relative, data in payload.items():
        if Path(relative).name != relative:
            raise LabError("invalid native Traefik configuration artifact path")
        target = paths / relative
        target.write_bytes(data)
        os.chown(target, 0, identity.pw_gid)
        target.chmod(0o640)
    binary = INSTALL / "traefik"
    os.link(cfg["traefik"], binary)
    binary.chmod(0o755)
    management.unit(EDGESVC, [binary, f"--configFile={paths / edge.STATIC_FILE}"], user=EDGEUSER)
    local = GuestHTTP(f"http://127.0.0.1:{cfg['edge_readiness_port']}")
    management.retry(lambda: local.call("/ping")[0] == 200, "native Traefik readiness expired", seconds=20)


def start_dashboard(cfg):
    if cfg["dashboard"] is None:
        return
    profile = cfg["dashboard"]
    if not isinstance(profile, dict) or profile.keys() not in ({"runtime", "site"}, {"runtime", "site", "browser", "tools"}):
        raise LabError("invalid Dashboard fixture artifact paths")
    runtime = artifact(cfg, "dashboard runtime", profile["runtime"])
    site = artifact(cfg, "dashboard out", profile["site"], directory=True)
    checked_command(["useradd", "--system", "--user-group", "--no-create-home", "--shell", "/usr/sbin/nologin", DASHUSER],
                    "create a distinct native Dashboard service identity", timeout=12)
    identity = pwd.getpwnam(DASHUSER)
    installed = INSTALL / "dashboard"
    installed.mkdir(mode=0o755)
    installed.chmod(0o755)
    work_site = installed / "site"
    shutil.copytree(site, work_site)
    for item in work_site.rglob("*"):
        item.chmod(0o755 if item.is_dir() else 0o644)
    work_site.chmod(0o755)
    server = installed / "serve.py"
    shutil.copyfile(runtime, server)
    server.chmod(0o644)
    public = put(installed / "public.json", json.dumps({
        "publicOrigin": cfg["origin"], "oidcAuthority": cfg["origin"] + "/oauth2",
    }))
    os.chown(public, 0, identity.pw_gid)
    public.chmod(0o640)
    management.unit(DASHSVC, ["/usr/bin/python3", server, "--site", work_site, "--config", public,
                             "--port", cfg["dashboard_port"]], user=DASHUSER)
    direct = GuestHTTP(f"http://127.0.0.1:{cfg['dashboard_port']}")
    management.retry(lambda: direct.call("/")[0] == 200, "native Dashboard runtime readiness expired", seconds=15)


def paired_config(cfg, role):
    command = management.management_cmd(cfg, role, "normal")
    file = Path(command[-1])
    value = json.loads(file.read_text(encoding="utf-8"))
    pki = cfg["credentials"] / "pki"
    envelope = put(WORK / "signal-envelope", (pki / "signal-envelope").read_text(encoding="ascii"))
    issuer_key = put(WORK / "issuer.pem", (pki / "issuer.pem").read_text(encoding="ascii"))
    signal = put(WORK / "signal-ha.yml", json.dumps({
        "redisAddress": f"{cfg['left']}:{cfg['redis_port']}", "redisUsername": "stage05",
        "redisPasswordFile": str(put(WORK / "redis-credential", cfg["secrets"]["redis"] + "\n")),
        "namespace": "stage06-signal", "instanceID": role, "leaseTTL": "15s", "timeout": "1s",
        "signingKeyFile": str(envelope),
    }))
    settings = value["server"]
    settings["exposedAddress"] = cfg["origin"]
    settings.pop("signalUri", None)
    settings.pop("authSecret", None)
    settings["auth"].update({
        "issuer": cfg["origin"] + "/oauth2",
        "dashboardRedirectURIs": [cfg["origin"] + path for path in ("/nb-auth", "/nb-silent-auth")],
    })
    settings["signalHAConfigFile"] = str(signal)
    settings["peerAuth"] = {"required": True, "checkTime": True, "signingKeyFile": str(issuer_key), "hostnames": [HOSTNAME]}
    settings["reverseProxy"] = {"trustedPeers": [cfg["left"] + "/32"],
                                "trustedHTTPProxies": [cfg["left"] + "/32"]}
    settings["relays"] = {"addresses": [cfg["origin"].replace("https:", "rels:", 1)]}
    settings["stuns"] = [{"uri": f"stun:{HOSTNAME}:{cfg['stun_port']}"}]
    put(file, json.dumps(value))
    return command


def start_backend(cfg, role):
    management.unit(management.MANAGEMENT, paired_config(cfg, role))
    origin = GuestHTTP(management.base(cfg, role))
    management.retry(lambda: isinstance(origin.json("/api/instance", "raw local Management readiness").get("setup_required"), bool),
                     f"{role} Combined back end readiness expired", seconds=65)
    management.retry(lambda: origin.call("/health/signal-ha")[0] == 204,
                     f"{role} Signal HA readiness expired", seconds=18)
    with socket.socket() as probe:
        probe.settimeout(3)
        if probe.connect_ex((cfg[role], cfg["health_port"])) != errno.ECONNREFUSED:
            raise LabError("Combined with external Relay left a local Relay health listener")


def safe_remote(cfg, action, payload=None):
    result = subprocess.run([
        "ssh", "-T", "-F", "/dev/null", "-i", "/home/netbirdlab/.ssh/fixture-peer-key",
        "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", "IdentityAgent=none",
        "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=/home/netbirdlab/.ssh/fixture-peer-known-hosts",
        "-o", "GlobalKnownHostsFile=/dev/null", "-o", "ConnectTimeout=4",
        f"netbirdlab@{cfg['right']}", action,
    ], input=json.dumps(payload) + "\n" if payload is not None else "",
        capture_output=True, text=True, timeout=100, check=False)
    if result.returncode:
        frames = re.findall(r"stage06_(?:edge|peer)\.py:\d+", result.stdout)
        locations = f" at {', '.join(frames[-3:])}" if frames else ""
        raise LabError(f"native edge second guest {action} failed (exit {result.returncode}){locations}")
    for line in reversed(result.stdout.splitlines()):
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if isinstance(record, dict) and record.get("fixture_action") == action:
            return record.get("data")
    raise LabError(f"native edge second guest omitted {action} evidence")


def stun_binding(cfg):
    transaction = secrets.token_bytes(12)
    cookie = 0x2112A442
    body = struct.pack("!HHI12s", 1, 0, cookie, transaction)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.settimeout(3)
        probe.bind((cfg["right"], 0))
        probe.connect((cfg["left"], cfg["stun_port"]))
        probe.send(body)
        response = probe.recv(1024)
    if len(response) < 20:
        raise LabError("native STUN response was incomplete")
    opcode, length, magic, returned = struct.unpack("!HHI12s", response[:20])
    if opcode != 0x0101 or len(response) != 20 + length or magic != cookie or returned != transaction:
        raise LabError("native STUN did not acknowledge the fixture binding")
    offset = 20
    while offset + 4 <= len(response):
        attribute, count = struct.unpack("!HH", response[offset:offset + 4])
        data = response[offset + 4:offset + 4 + count]
        if attribute == 0x0020 and len(data) == 8 and data[1] == 1:
            value = struct.unpack("!I", data[4:])[0] ^ cookie
            return str(ipaddress.IPv4Address(value)) == cfg["right"]
        offset += 4 + (count + 3) // 4 * 4
    return False


def read_command():
    raw = sys.stdin.buffer.read(1025)
    if not raw or len(raw) > 1024:
        raise LabError("invalid private second-guest fixture input")
    fields = json.loads(raw)
    if not isinstance(fields, dict):
        raise LabError("invalid private second-guest fixture input")
    return fields


def remote_control(cfg, action):
    assert_role(cfg, "right")
    result = None
    if action == "prepare":
        configure_ca(cfg)
        peer.prepare(cfg, "right")
    elif action == "management-start":
        start_backend(cfg, "right")
    elif action == "management-stop":
        stop_unit(management.MANAGEMENT)
    elif action == "auth-evidence":
        result = auth_evidence()
    elif action == "peer-enroll":
        fields = read_command()
        if fields.keys() != {"key"}:
            raise LabError("invalid peer enrollment fields")
        peer.bring_up(cfg, "right", fields["key"])
        result = peer.ready_state(cfg)
    elif action == "peer-stop":
        stop_unit(peer.SERVICE)
    elif action == "peer-state":
        result = peer.ready_state(cfg)
    elif action == "peer-transport-key":
        result = transport_key(cfg, cfg["origin"], peer.NAMESPACE)
    elif action == "peer-relay":
        result = peer.relay_only(cfg, "right")
    elif action == "peer-reconnect":
        fields = read_command()
        if fields.keys() != {"force_relay"} or type(fields["force_relay"]) is not bool:
            raise LabError("invalid peer reconnect fields")
        result = peer.reconnect(cfg, "right", fields["force_relay"])
    elif action == "peer-path":
        fields = read_command()
        if fields.keys() != {"target", "transport"}:
            raise LabError("invalid peer traffic assertion fields")
        result = peer.test_path(cfg, fields["target"], fields["transport"])
    elif action == "stun":
        result = management.retry(lambda: stun_binding(cfg), "native STUN binding from the second guest expired",
                                  seconds=12)
    elif action == "cleanup":
        try:
            peer.cleanup(cfg, "right")
        finally:
            stop_unit(management.MANAGEMENT)
    else:
        raise LabError("unknown restricted edge fixture action")
    print(json.dumps({"fixture_action": action, "data": result}), flush=True)


def start_relay(cfg):
    key = checked_command(["openssl", "pkey", "-in", str(cfg["credentials"] / "pki/issuer.pem"),
                           "-pubout", "-outform", "DER"], "read fixture peer issuer public key", timeout=8)
    if len(key) != 44 or not key.startswith(bytes.fromhex("302a300506032b6570032100")):
        raise LabError("fixture peer issuer is not an Ed25519 key")
    public = base64.b64encode(key[12:]).decode("ascii")
    binary = INSTALL / "netbird-relay"
    os.link(cfg["relay"], binary)
    binary.chmod(0o755)
    management.unit(RELAYSVC, [
        binary, "--listen-address", f"{cfg['left']}:{cfg['relay_port']}",
        "--exposed-address", cfg["origin"].replace("https:", "rels:", 1),
        "--health-listen-address", f"{cfg['left']}:{cfg['relay_health_port']}",
        "--metrics-port", cfg["relay_metrics_port"], "--trusted-proxies", cfg["left"] + "/32",
        "--peer-auth-required", "--peer-auth-check-time", "--peer-auth-public-keys", public,
        "--peer-auth-hostnames", HOSTNAME, "--enable-stun", "--stun-ports", cfg["stun_port"],
        "--log-file", "console", "--log-level", "warn",
    ], user=EDGEUSER)
    health = GuestHTTP(f"http://{cfg['left']}:{cfg['relay_health_port']}")
    management.retry(lambda: health.call("/ready")[0] == 200, "dedicated Relay readiness expired", seconds=15)


def tls_alpn(cfg):
    secure = ssl.create_default_context()
    secure.set_alpn_protocols(["h2"])
    with socket.create_connection((cfg["left"], cfg["edge_port"]), timeout=5) as raw:
        with secure.wrap_socket(raw, server_hostname=HOSTNAME) as connection:
            return connection.selected_alpn_protocol() == "h2"


def transport_key(cfg, origin, namespace=None):
    with tempfile.TemporaryDirectory(prefix="transport-", dir=cfg["work"]) as directory:
        output = Path(directory) / "reply"
        headers = Path(directory) / "headers"
        prefix = ["ip", "netns", "exec", namespace] if namespace else []
        mode = "--http2" if origin.startswith("https://") else "--http2-prior-knowledge"
        response = subprocess.run([
            *prefix, "curl", mode, "--noproxy", "*", "--silent", "--show-error", "--max-time", "10",
            "--header", "Content-Type: application/grpc", "--header", "TE: trailers",
            "--data-binary", "@-", "--output", str(output), "--dump-header", str(headers),
            "--write-out", "%{http_version}:%{http_code}",
            origin + "/management.ManagementService/GetServerKey",
        ], input=b"\0" * 5, capture_output=True, timeout=15, check=False)
        code = response.stdout.decode(errors="replace").strip()
        if response.returncode or code != "2:200":
            http = code if re.fullmatch(r"[0-3](?:\.1)?:[0-9]{3}", code) else "unavailable"
            raise LabError(f"native Management GetServerKey transport failed (curl={response.returncode}, HTTP={http})")
        fields = headers.read_bytes().lower().splitlines()
        if any(line.startswith(b"grpc-status:") and line.partition(b":")[2].strip() != b"0" for line in fields):
            raise LabError("native Management GetServerKey returned a failed gRPC status")
        frame = output.read_bytes()
    if len(frame) < 51 or frame[0] != 0 or struct.unpack("!I", frame[1:5])[0] != len(frame) - 5:
        raise LabError("native Management GetServerKey returned an invalid gRPC envelope")
    if frame[5:7] != b"\x0a\x2c" or len(base64.b64decode(frame[7:51], validate=True)) != 32:
        raise LabError("native Management GetServerKey omitted its expected public key")
    return frame[7:51].decode("ascii")


def verify_transport_keys(cfg):
    keys = [transport_key(cfg, management.base(cfg, role)) for role in ("left", "right")]
    keys.append(transport_key(cfg, cfg["origin"], peer.NAMESPACE))
    keys.append(safe_remote(cfg, "peer-transport-key"))
    if len(set(keys)) != 1:
        raise LabError("the real Management replicas advertised different WireGuard transport keys through the TLS edge")
    emit("edge_shared_management_transport_key_in_both_peer_networks", "PASS", http2=True)


def edge_records():
    output = checked_command(["journalctl", "-u", EDGESVC, "--no-pager", "-o", "cat", "-n", "1000"],
                             "read bounded native edge access diagnostics", timeout=15).decode()
    records = []
    for line in output.splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if isinstance(row, dict) and "RouterName" in row:
            records.append(row)
    return output, records


def backing_nodes(cfg):
    allowed = {f"{cfg[role]}:{cfg['management_port']}" for role in ("left", "right")}
    seen = {row.get("ServiceAddr") for row in edge_records()[1] if
            row.get("RouterName", "").startswith("management-api@") and row.get("DownstreamStatus") == 200}
    return allowed.issubset(seen)


def relay_websocket_pair(cfg):
    endpoint = GuestHTTP(f"http://{cfg['left']}:{cfg['relay_metrics_port']}")
    status, _, raw = endpoint.call("/metrics")
    if status != 200:
        return 0
    samples = re.findall(rb"^[a-z0-9_]*relay_peers\{([^\r\n}]*)\}\s+([0-9.eE+\-]+)", raw, re.MULTILINE)
    # The dedicated Relay counts peers only after required PeerAuth has succeeded.
    connected = sum(int(float(value)) for labels, value in samples if b'transport="ws"' in labels.split(b","))
    return connected if connected >= 2 else 0


def management_http2_records():
    return sum(row.get("RouterName", "").startswith("management-grpc@") and
               row.get("RequestProtocol") == "HTTP/2.0" for row in edge_records()[1])


def active_streams(cfg, role):
    direct = GuestHTTP(f"http://{cfg[role]}:{cfg['metrics_port']}")
    status, _, raw = direct.call("/metrics")
    if status != 200:
        return 0
    gauge = re.findall(rb"^[a-z0-9_]*management_grpc_connected_streams(?:_ratio)?(?:\{[^\r\n]*\})?\s+([0-9.eE+\-]+)",
                       raw, re.MULTILINE)
    return sum(int(float(value)) for value in gauge)


def assert_header_boundary(http):
    forged = "stage06-forwarded-test-canary"
    req = request.Request(http.local_url("/api/users/current"), headers={
        "X-Forwarded-User": forged, "X-Forwarded-For": "198.51.100.8",
        "Forwarded": "for=198.51.100.8;proto=http", "X-Real-IP": "198.51.100.8",
    })
    try:
        with http.opener.open(req, timeout=8) as response:
            status = response.status
    except HTTPError as err:
        status = err.code
        err.close()
    if status not in (401, 403):
        raise LabError("an identity header supplied by an unauthenticated caller was accepted")
    return forged


def auth_evidence():
    now = time.time()
    records = checked_command([
        "journalctl", "-u", management.MANAGEMENT, "--no-pager", "-o", "cat", "--since=-12s", "-n", "150",
    ], "read bounded Management JWT verification diagnostics", timeout=6).decode(errors="replace")
    failures = [line.casefold() for line in records.splitlines() if "Error when validating JWT" in line]
    reasons = {reason for line in failures for marker, reason in JWT_REASONS.items() if marker in line}
    if failures and not reasons:
        reasons.add("other_validation_failure")
    return {"clock": now, "reasons": sorted(reasons)}


def token_issued_at(token):
    # Inspect issuance timing in memory for the strict verifier's clock requirement.
    try:
        header, payload, signature = token.split(".")
        if not header or not payload or not signature:
            raise ValueError
        issued_at = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))["iat"]
        if type(issued_at) is not int:
            raise ValueError
        return issued_at
    except (ValueError, TypeError, KeyError) as exc:
        raise LabError("the fixture ID token omitted a usable issuance time") from exc


def account_validation(http, owner, token):
    code, _, payload = http.call("/api/users/current", token=token)
    if code == 200 and json.loads(payload).get("id") != owner:
        raise LabError("fresh HTTPS OIDC login returned a different owner")
    return code


def validate_fresh_account(cfg, http, owner, token, stage):
    endpoints = {"edge": http, **{role: GuestHTTP(management.base(cfg, role)) for role in ("left", "right")}}
    statuses = {role: account_validation(endpoint, owner, token) for role, endpoint in endpoints.items()}
    retry_for_issuance = False
    if set(statuses.values()) != {200}:
        pair = {"left": auth_evidence(), "right": safe_remote(cfg, "auth-evidence")}
        issued_at = token_issued_at(token)
        reasons = {reason for replica in pair.values() for reason in replica["reasons"]}
        ahead = {role: issued_at > replica["clock"] for role, replica in pair.items()}
        earliest_clock = min(replica["clock"] for replica in pair.values())
        remaining = max(0, issued_at - earliest_clock)
        # The installed verifier checks iat without leeway. Only allow the same signed
        # token to reach issuance on both clocks when the refusal has that exact cause.
        if set(statuses.values()).issubset({200, 401}) and remaining <= 4 and reasons == {"before_issued"}:
            time.sleep(remaining)
            retry_for_issuance = True
        emit("edge_oidc_issuance_diagnostics", "PASS" if retry_for_issuance else "FAIL", stage=stage,
             account_http_status=statuses, issuance_ahead=ahead,
             verifier_reasons={role: replica["reasons"] for role, replica in pair.items()},
             retry_same_token=retry_for_issuance)
        if retry_for_issuance:
            statuses = {role: account_validation(endpoint, owner, token) for role, endpoint in endpoints.items()}
    if set(statuses.values()) != {200}:
        emit("edge_oidc_account_validation", "FAIL", stage=stage, account_http_status=statuses)
        raise LabError("fresh HTTPS OIDC token did not authorize the same owner at both Management replicas")
    emit("edge_oidc_account_validation", "PASS", stage=stage, account_http_status=statuses,
         renewed_after_issuance=retry_for_issuance)


def public_ready(cfg, http):
    deadline = time.monotonic() + 40
    failure = "no_tls_response"
    while time.monotonic() < deadline:
        try:
            if not tls_alpn(cfg):
                failure = "tls_alpn_without_h2"
            else:
                code, _, payload = http.call("/api/instance")
                failure = f"http_{code}"
                if code == 200 and isinstance(json.loads(payload).get("setup_required"), bool):
                    return
        except (URLError, OSError, ValueError) as exc:
            reason = exc.reason if isinstance(exc, URLError) else exc
            if isinstance(reason, ssl.SSLCertVerificationError):
                failure = "tls_certificate_verification"
            elif isinstance(reason, ssl.SSLError):
                failure = "tls_handshake_or_sni"
            else:
                failure = "public_listener_or_response"
        time.sleep(0.3)
    journal, rows = edge_records()
    markers = (
        ("field not found", "provider_unknown_field"),
        ("unable to append certificate", "provider_certificate_load"),
        ("permission denied", "provider_path_permissions"),
        ("error while parsing", "provider_config_parse"),
        ("no available server", "backends_unavailable"),
        ("health check", "backend_health_check"),
    )
    hints = [label for pattern, label in markers if pattern in journal.casefold()]
    diagnosis = ", ".join([failure, *hints, f"access_records={len(rows)}"])
    raise LabError(f"TLS edge did not route the Management API ({diagnosis})")


def bootstrap_pair(cfg, http, discovery, callback):
    barrier = Barrier(2, timeout=10)
    backends = {role: GuestHTTP(management.base(cfg, role)) for role in ("left", "right")}
    for role, backend in backends.items():
        if backend.json("/api/instance", "replica initial setup status").get("setup_required") is not True:
            raise LabError(f"{role} replica did not start in the setup-required state")

    def attempt(role):
        owner = {"email": f"stage06-{role}-owner@example.test", "name": "Lab owner",
                 "password": "Aa!7-" + secrets.token_urlsafe(24)}
        barrier.wait()
        code, _, body = backends[role].call("/api/setup", owner)
        return code, owner, body

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(attempt, ("left", "right")))
    if sorted(result[0] for result in results) != [200, 412]:
        raise LabError("concurrent owner setup on both real replicas did not admit exactly one owner")
    _, winner, payload = next(item for item in results if item[0] == 200)
    created = json.loads(payload)
    owner = created.get("user_id")
    if not owner or created.get("email") != winner["email"]:
        raise LabError("the actual owner setup response did not identify the winning credentials")
    for role in ("left", "right"):
        status = GuestHTTP(management.base(cfg, role)).json("/api/instance", "replica owner setup status")
        if status.get("setup_required") is not False:
            raise LabError(f"{role} replica did not recognize the new shared owner")
    token = authenticate(http, discovery, callback, winner["email"], winner["password"])
    validate_fresh_account(cfg, http, owner, token, "owner_setup")
    rejected = next(item[1]["password"] for item in results if item[0] == 412)
    emit("edge_one_owner_across_two_live_management_replicas", "PASS", public_oidc=True)
    return winner["email"], winner["password"], owner, token, rejected


def front_door(cfg):
    http = TLSHTTP(cfg["origin"])
    public_ready(cfg, http)
    callback = cfg["origin"] + "/nb-auth"
    discovered = http.json("/oauth2/.well-known/openid-configuration", "TLS OIDC discovery")
    if discovered.get("issuer") != cfg["origin"] + "/oauth2":
        raise LabError("edge advertised a different or insecure OIDC issuer")
    email, password, owner, token, rejected = bootstrap_pair(cfg, http, discovered, callback)
    canary = assert_header_boundary(http)
    for _ in range(8):
        if http.json("/api/users/current", "TLS owner's account", token=token).get("id") != owner:
            raise LabError("native TLS edge routed an unexpected Management owner")
    management.retry(lambda: backing_nodes(cfg), "TLS Management REST did not reach both configured back ends", seconds=18)
    emit("edge_tls_h2_oidc_and_balanced_rest", "PASS", both_management_backends=True, forwarded_identity_denied=True)
    return http, discovered, callback, email, password, owner, token, canary, rejected


def exercise_paths(cfg, left, right, transport):
    management.retry(lambda: peer.test_path(cfg, right, transport),
                     f"left-to-right real peer {transport} traffic did not arrive", seconds=55)
    management.retry(lambda: safe_remote(cfg, "peer-path", {"target": left, "transport": transport}),
                     f"right-to-left real peer {transport} traffic did not arrive", seconds=55)


def active_on_each(cfg):
    return active_streams(cfg, "left") >= 1 and active_streams(cfg, "right") >= 1


def distribute_streams(cfg, left, right):
    expected = {"left": left, "right": right}
    for role in ("right", "left", "right"):
        try:
            management.retry(lambda: active_on_each(cfg), "balanced gRPC streams not observed", seconds=5)
            return
        except LabError:
            pass
        # A legitimate unary RPC moves the same round-robin service ahead of the next Sync.
        transport_key(cfg, cfg["origin"], peer.NAMESPACE)
        state = (safe_remote(cfg, "peer-reconnect", {"force_relay": False}) if role == "right"
                 else peer.reconnect(cfg, role, force_relay=False))
        if state["address"] != expected[role]:
            raise LabError(f"balancer retry changed the {role} peer identity")
    try:
        management.retry(lambda: active_on_each(cfg), "the two back ends did not host separate live HTTP/2 streams",
                         seconds=15)
    except LabError as err:
        counts = [active_streams(cfg, role) for role in ("left", "right")]
        raise LabError(f"{err} (left_streams={counts[0]}, right_streams={counts[1]})") from err


def peer_matrix(cfg, http, token):
    left_key = create_setup_key(http, token, "stage06-left")
    right_key = create_setup_key(http, token, "stage06-right")
    peer.bring_up(cfg, "left", left_key)
    left = peer.ready_state(cfg)["address"]
    emit("edge_real_peer_enrolled", "PASS", guest="left", management=True, signal=True)
    right = safe_remote(cfg, "peer-enroll", {"key": right_key})["address"]
    emit("edge_real_peer_enrolled", "PASS", guest="right", management=True, signal=True)
    if left == right:
        raise LabError("the two real clients did not receive independent overlay addresses")
    distribute_streams(cfg, left, right)
    exercise_paths(cfg, left, right, "P2P")
    emit("edge_http2_streams_and_distinct_qemu_p2p", "PASS", separate_peer_subnets=True, both_backends=True)

    peer.relay_only(cfg, "left")
    if safe_remote(cfg, "peer-relay")["address"] != right or peer.ready_state(cfg)["address"] != left:
        raise LabError("controlled Relay transition changed a peer overlay identity")
    exercise_paths(cfg, left, right, "Relayed")
    websocket_peers = management.retry(lambda: relay_websocket_pair(cfg),
                                      "dedicated Relay did not accept two authenticated WebSocket peers", seconds=15)
    emit("edge_forced_relay_bidirectional", "PASS", direct_peer_subnet_routes_blocked=True,
         authenticated_websocket_peers=websocket_peers)
    counts = {role: active_streams(cfg, role) for role in ("left", "right")}
    failed, survivor = ("right", "left") if counts["right"] else ("left", "right")
    if not counts[failed]:
        raise LabError("the selected fault target has no live Management stream")
    fault_begin = time.monotonic()
    if failed == "right":
        safe_remote(cfg, "management-stop")
    else:
        stop_unit(management.MANAGEMENT)
    management.retry(lambda: active_streams(cfg, survivor) >= 2,
                     "both Management streams did not re-establish on the remaining replica", seconds=60)
    if peer.ready_state(cfg)["address"] != left or safe_remote(cfg, "peer-state")["address"] != right:
        raise LabError("Management/Signal back end loss changed a connected peer identity")
    exercise_paths(cfg, left, right, "Relayed")
    websocket_peers = management.retry(lambda: relay_websocket_pair(cfg),
                                      "dedicated Relay lost authenticated WebSocket peers after failover", seconds=15)
    emit("edge_live_backend_failover_retains_relay_traffic", "PASS",
         reconnect_seconds=round(time.monotonic() - fault_begin, 2),
         failed_backend=failed, affected_streams=counts[failed], remaining_streams=active_streams(cfg, survivor),
         authenticated_websocket_peers=websocket_peers)
    if failed == "right":
        safe_remote(cfg, "management-start")
    else:
        start_backend(cfg, "left")
    return left_key, right_key


def browser(cfg, email, password, owner):
    profile = cfg["dashboard"]
    if profile is None or "browser" not in profile:
        emit("stage06_dashboard_browser", "SKIP", detail="browser assets were not staged")
        return
    job = artifact(cfg, "dashboard browser fixture", profile["browser"])
    tools = artifact(cfg, "dashboard browser tools", profile["tools"], directory=True)
    config = put(WORK / "browser.json", json.dumps({
        "origin": cfg["origin"], "email": email, "password": password, "ownerID": owner,
        "caFile": str(cfg["credentials"] / "pki/ca.crt"),
    }))
    try:
        result = subprocess.run([sys.executable, str(job), "--tools", str(tools), "--config", str(config)],
                                timeout=240, check=False)
        if result.returncode:
            raise LabError(f"native HTTPS browser acceptance returned {result.returncode}")
    finally:
        config.unlink()


def cleanup(cfg):
    try:
        safe_remote(cfg, "cleanup")
    finally:
        callbacks = (lambda: stop_unit(management.PG_SERVICE), lambda: stop_unit(management.REDIS_SERVICE),
                     lambda: stop_unit(management.MANAGEMENT), lambda: stop_unit(DASHSVC),
                     lambda: stop_unit(RELAYSVC), lambda: stop_unit(EDGESVC),
                     lambda: peer.cleanup(cfg, "left"))
        with contextlib.ExitStack() as stack:
            for callback in callbacks:
                stack.callback(callback)


def qualify(cfg, mode):
    assert_role(cfg, "left")
    try:
        configure_ca(cfg)
        peer.prepare(cfg, "left")
        safe_remote(cfg, "prepare")
        management.prepare_pg(cfg)
        management.start_redis(cfg)
        identity = setup_proxy_identity()
        start_relay(cfg)
        start_backend(cfg, "left")
        safe_remote(cfg, "management-start")
        start_dashboard(cfg)
        start_edge(cfg, identity)
        emit("edge_native_services_ready", "PASS", both_management_and_signal=True, traefik_local_ping=True,
             dedicated_relay_ready=True, combined_local_relay_health_absent=True)
        http, discovery, callback, email, password, owner, token, canary, rejected = front_door(cfg)
        if not safe_remote(cfg, "stun"):
            raise LabError("dedicated native STUN did not return the fixture's private mapped address")
        emit("edge_native_stun_private_binding", "PASS")
        redaction = [password, rejected, token, canary, *cfg["secrets"].values()]
        if mode == "qualify":
            verify_transport_keys(cfg)
            left_key, right_key = peer_matrix(cfg, http, token)
            redaction.extend((left_key, right_key))
            grpc_before_stop = management_http2_records()
            stop_unit(peer.SERVICE)
            safe_remote(cfg, "peer-stop")
            management.retry(lambda: management_http2_records() >= grpc_before_stop + 2,
                             "closing real peer sessions did not record both Management HTTP/2 streams", seconds=20)
            _, records = edge_records()
            grpc_routes = {row.get("RouterName", "").partition("@")[0] for row in records if
                           row.get("RequestProtocol") == "HTTP/2.0"}
            emit("edge_actual_peer_http2_access_evidence", "PASS", management=True,
                 closed_management_streams=management_http2_records() - grpc_before_stop,
                 signal="signal-grpc" in grpc_routes)
        elif mode == "auth-restart":
            redaction.append(create_setup_key(http, token, "stage06-log-canary"))
            safe_remote(cfg, "management-stop")
            safe_remote(cfg, "management-start")
            emit("edge_oidc_backend_restart", "PASS", stopped_and_restarted="right")
        recovered = authenticate(http, discovery, callback, email, password)
        validate_fresh_account(cfg, http, owner, recovered, "after_restart" if mode != "browser" else "before_browser")
        redaction.append(recovered)
        if mode != "auth-restart":
            browser(cfg, email, password, owner)
        journal, records = edge_records()
        fields = {"RouterName", "ServiceName", "ServiceAddr", "RequestProtocol", "DownstreamStatus", "level", "time", "msg"}
        if not records or any(set(row) - fields or row.get("msg", "") for row in records) or any(
            secret in journal for secret in redaction
        ):
            raise LabError("edge access diagnostics escaped the safe field allowlist or contained a sensitive value")
        emit("edge_access_logs_allowlisted_and_credential_free", "PASS")
    finally:
        cleanup(cfg)
    emit("edge_pair_cleanup", "PASS")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path)
    parser.add_argument("action", choices=("build-inputs", "qualify", "auth-restart", "browser", "remote-control"))
    parser.add_argument("argument", nargs="?")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        if args.action == "build-inputs":
            if not args.argument:
                raise LabError("provide a new disposable fixture credential directory")
            build_inputs(Path(args.argument))
            return 0
        require_guest()
        if args.config is None:
            raise LabError("provide the staged edge fixture configuration")
        cfg = load(args.config)
        if args.action == "remote-control":
            remote_control(cfg, args.argument)
        else:
            qualify(cfg, args.action)
    except LabError as err:
        emit("stage06_edge_fixture", "FAIL", reason=str(err))
        return 1
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as err:
        owner = {"stage06_edge.py", "stage06_peer.py"}
        locations = [f"{Path(frame.filename).name}:{frame.lineno}" for frame in traceback.extract_tb(err.__traceback__)
                     if Path(frame.filename).name in owner]
        emit("stage06_edge_fixture", "FAIL", reason=f"fixture error ({type(err).__name__})", locations=locations[-3:])
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
