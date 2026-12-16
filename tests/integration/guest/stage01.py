# tests/integration/guest/stage01.py | rev 1.0.0

import argparse
import base64
import contextlib
import hashlib
import http.cookiejar
import ipaddress
import json
import os
import secrets
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib import error, parse, request


MARKER = Path("/run/netbranch-qemu-stage01")
CLIENT_STATE = Path("/var/lib/netbranch")
MAX_RESPONSE = 1024 * 1024
IO_TIMEOUT = 3
GEO_FIXTURES = {
    "GeoLite2-City_20240305.mmdb": "9ffb54f287fc00a942aeb8b7b4690aff4ac8c89c95c6cc687704ca0641c0238e",
    "geonames_20240305.db": "71b76a773b2d7485a8a5cc3b6597fb1eb0a56a985b6bcf228d5f89bb6f32bf82",
}


class LabError(Exception):
    pass


class NotReady(LabError):
    pass


def emit(case, result, **evidence):
    # Build evidence from an allowlist of fields at the call site. Never forward
    # product stdout, stderr, config, credentials, or HTTP response bodies.
    print(json.dumps({"case": case, "result": result, **evidence}, sort_keys=True), flush=True)


def require_guest():
    if os.geteuid() != 0:
        raise LabError("the fixture requires root inside its disposable QEMU guest")
    try:
        attributes = MARKER.lstat()
        virtualization = subprocess.run(
            ["systemd-detect-virt", "--vm"], capture_output=True, text=True,
            timeout=IO_TIMEOUT, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise LabError("the QEMU guest marker or virtualization probe is unavailable") from exc
    if (not stat.S_ISREG(attributes.st_mode) or attributes.st_uid != 0
            or attributes.st_mode & 0o022 or virtualization.returncode != 0
            or virtualization.stdout.strip() not in {"qemu", "kvm"}):
        raise LabError("the fixture requires a root-owned marker in a QEMU/KVM guest")
    emit("guest_guard", "PASS", virtualization=virtualization.stdout.strip(), kernel=os.uname().release)


def store_private(path, contents):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as stream:
        stream.write(contents)


def checked_command(arguments, label, timeout=IO_TIMEOUT):
    try:
        result = subprocess.run(arguments, capture_output=True, check=False, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        raise LabError(f"{label} timed out") from exc
    if result.returncode != 0:
        raise LabError(f"{label} failed with exit {result.returncode}")
    return result.stdout


@contextlib.contextmanager
def running(arguments, log):
    with log.open("xb") as stream:
        process = subprocess.Popen(
            arguments, stdin=subprocess.DEVNULL, stdout=stream, stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        try:
            yield process
        finally:
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    process.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    process.wait(timeout=5)


def product_diagnostic(log):
    if log is None:
        return "process_exit"
    with log.open("rb") as stream:
        stream.seek(max(0, log.stat().st_size - 32768))
        output = stream.read(32768).lower()
    # Return fixed labels only. Even warning-level product logs may contain secrets.
    categories = (
        (b"address already in use", "listener_port_in_use"),
        (b"error while loading shared libraries", "shared_library_loading"),
        (b"glibc_", "glibc_abi_mismatch"),
        (b"cgo_enabled=0", "sqlite_requires_cgo"),
        (b"requires cgo", "sqlite_requires_cgo"),
        (b"unknown flag", "unknown_product_flag"),
        (b"failed to load config", "config_read_or_decode"),
        (b"invalid config", "config_validation"),
        (b"permission denied", "permission_denied"),
        (b"could not initialize geolocation", "geolocation_startup"),
        (b"failed to create store", "management_store"),
        (b"failed to initialize event store", "management_event_store"),
        (b"failed to create api handler", "management_api_startup"),
        (b"failed to create signal server", "signal_startup"),
        (b"failed to create healthcheck", "healthcheck_startup"),
        (b"failed to create metrics", "metrics_startup"),
        (b"failed to create stun listener", "stun_startup"),
        (b"failed to start management server", "management_startup"),
    )
    return next((category for marker, category in categories if marker in output), "unclassified_product_exit")


def ready(label, timeout, probe, process, log=None):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise LabError(f"{label} process exited with status {process.returncode} ({product_diagnostic(log)})")
        try:
            value = probe()
        except (LabError, OSError, ValueError):
            value = None
        if value:
            return value
        time.sleep(0.15)
    raise NotReady(f"{label} readiness deadline expired")


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class GuestHTTP:
    def __init__(self, base):
        self.base = base
        self.origin = parse.urlsplit(base).netloc
        self.opener = request.build_opener(
            request.ProxyHandler({}), NoRedirect(),
            request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
        )

    def local_url(self, value, source=None):
        url = parse.urljoin(source or self.base, value)
        parts = parse.urlsplit(url)
        if parts.scheme != "http" or parts.netloc != self.origin or parts.fragment:
            raise LabError("the fixture refused an unexpected HTTP origin")
        return url

    def call(self, target, body=None, token=None, form=False):
        target = self.local_url(target)
        headers = {}
        if body is not None:
            if form:
                body = parse.urlencode(body).encode()
                headers["Content-Type"] = "application/x-www-form-urlencoded"
            else:
                body = json.dumps(body).encode()
                headers["Content-Type"] = "application/json"
        if token:
            headers["Authorization"] = f"Bearer {token}"
        try:
            response = self.opener.open(request.Request(target, body, headers), timeout=IO_TIMEOUT)
        except error.HTTPError as exc:
            response = exc
        with response:
            payload = response.read(MAX_RESPONSE + 1)
            if len(payload) > MAX_RESPONSE:
                raise LabError("the local HTTP response exceeded the fixture limit")
            return response.status, response.headers.get("Location"), payload

    def json(self, route, label, body=None, token=None, form=False):
        status, _, payload = self.call(route, body, token, form)
        if not 200 <= status < 300:
            raise LabError(f"{label} returned HTTP {status}")
        try:
            return json.loads(payload)
        except (ValueError, UnicodeError) as exc:
            raise LabError(f"{label} returned invalid JSON") from exc


def authenticate(http, discovery, callback, email, password):
    raise LabError("pre-cutover identity scenario retired; use the revision acceptance fixtures")


def load_smoke_config(path, extra_binaries=()):
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError) as exc:
        raise LabError("the smoke configuration could not be read as JSON") from exc
    binaries = ("client", "server", *extra_binaries)
    keys = set(binaries) | {"management_port", "health_port", "metrics_port", "stun_port"}
    if not isinstance(data, dict) or data.keys() != keys:
        raise LabError("the smoke configuration must provide the requested binaries and four port fields")
    ports = [data[key] for key in keys if key.endswith("_port")]
    if any(type(port) is not int or not 1024 <= port <= 65535 for port in ports) or len(set(ports)) != len(ports):
        raise LabError("the smoke configuration must use distinct unprivileged ports")
    for product in binaries:
        if not isinstance(data[product], str) or not data[product]:
            raise LabError(f"the smoke configuration requires a staged {product} artifact path")
        binary = (path.parent / data[product]).resolve()
        if not binary.is_file() or not os.access(binary, os.X_OK):
            raise LabError(f"the staged {product} binary is missing or is not executable")
        data[product] = str(binary)
    return data


def self_check(work):
    canary = "NB_TEST_SECRET_" + secrets.token_urlsafe(32)
    canary_file = work / "canary"
    store_private(canary_file, canary)
    port_file = work / "port"
    script = work / "fixture.py"
    script.write_text(
        "from http.server import BaseHTTPRequestHandler, HTTPServer\n"
        "from pathlib import Path\n"
        "import sys\n"
        "class Handler(BaseHTTPRequestHandler):\n"
        "    def do_GET(self):\n"
        "        self.send_response(200 if self.path == '/ready' else 503)\n"
        "        self.end_headers()\n"
        "        self.wfile.write(b'{\"ready\": true}')\n"
        "server = HTTPServer(('127.0.0.1', 0), Handler)\n"
        "print(Path(sys.argv[1]).read_text(), file=sys.stderr, flush=True)\n"
        "Path(sys.argv[2]).write_text(str(server.server_port))\n"
        "server.serve_forever()\n"
    )
    log = work / "fixture.log"
    with running([sys.executable, str(script), str(canary_file), str(port_file)], log) as fixture:
        port = ready("self-check fixture bind", 4, lambda: port_file.read_text(), fixture)
        client = GuestHTTP(f"http://127.0.0.1:{int(port)}")
        ready("self-check HTTP 200", 4, lambda: client.json("/ready", "fixture").get("ready"), fixture)
        emit("readiness_positive", "PASS", http_status=200)
        try:
            ready("self-check HTTP 503", 0.3, lambda: client.json("/unready", "fixture").get("ready"), fixture)
        except NotReady:
            emit("readiness_failure_propagates", "PASS", http_status=503)
        else:
            raise LabError("the readiness probe incorrectly accepted HTTP 503")
    if fixture.returncode is None:
        raise LabError("the self-check fixture did not exit after cleanup")
    try:
        with socket.create_connection(("127.0.0.1", int(port)), timeout=IO_TIMEOUT):
            raise LabError("the self-check fixture is still listening after cleanup")
    except ConnectionRefusedError:
        emit("fixture_process_cleanup", "PASS")
    if canary not in log.read_text():
        raise LabError("the redaction canary never reached the private fixture log")
    if canary_file.stat().st_mode & 0o077 or work.stat().st_mode & 0o077:
        raise LabError("private fixture files are accessible by another account")
    emit("evidence_canary_contained", "PASS")


def require_tun():
    device = Path("/dev/net/tun")
    if device.exists():
        return
    checked_command(["modprobe", "tun"], "load the guest TUN module", timeout=5)
    if not device.exists():
        raise LabError("the QEMU guest must provide /dev/net/tun for the baseline client")


@contextlib.contextmanager
def combined_server(work, config_path, settings, host="127.0.0.1", reuse_state=False):
    raise LabError("pre-cutover identity scenario retired; use the revision acceptance fixtures")


def bootstrap_owner(http, discovery, callback, stage):
    raise LabError("pre-cutover identity scenario retired; use the revision acceptance fixtures")


def create_setup_key(http, token, name):
    raise LabError("pre-cutover identity scenario retired; use the revision acceptance fixtures")


def smoke(work, config_path):
    raise LabError("pre-cutover identity scenario retired; use the revision acceptance fixtures")


@contextlib.contextmanager
def client_state_directory(work):
    # The legacy agent uses a fixed Linux profile directory for part of its
    # state. Bind it to the private run directory in this mount namespace.
    os.unshare(os.CLONE_NEWNS)
    checked_command(["mount", "--make-rprivate", "/"], "isolate client mount namespace")
    state = work / "client-state"
    state.mkdir(mode=0o700, exist_ok=True)
    created = not CLIENT_STATE.exists()
    if CLIENT_STATE.is_symlink():
        raise LabError("the fixture rejected a symbolic link at the legacy client state path")
    if created:
        CLIENT_STATE.mkdir(mode=0o700)
    try:
        checked_command(["mount", "--bind", str(state), str(CLIENT_STATE)], "bind private client state")
        try:
            yield
        finally:
            checked_command(["umount", str(CLIENT_STATE)], "unmount private client state")
    finally:
        if created:
            CLIENT_STATE.rmdir()


def enroll_client(work, binary, base, setup_key, token, http, scenario="peer_enrollment_and_sync",
                  hostname="stage01-peer"):
    secret = work / "setup-key"
    if setup_key is not None:
        store_private(secret, setup_key)
    address = "unix://" + str(work / "agent.sock")
    options = [binary, "--daemon-addr", address, "--log-file", "console"]
    daemon = [*options, "service", "run", "--config", str(work / "client.json")]
    client_log = work / f"{scenario}.log"
    with client_state_directory(work), running(daemon, client_log) as agent:
        ready("NetBranch client daemon", 20, lambda: local_status(options).get("daemonStatus"), agent, client_log)
        connect = [*options, "up", "--management-url", base, "--hostname", hostname,
                   "--disable-dns", "--disable-client-routes", "--disable-server-routes", "--disable-firewall"]
        if setup_key is not None:
            connect += ["--setup-key-file", str(secret)]
        try:
            checked_command(connect, "client enrollment or reconnect", timeout=40)
        finally:
            if setup_key is not None:
                secret.unlink()
        status = ready("NetBranch management and signal sync", 30, lambda: synced(options), agent, client_log)
        address = str(ipaddress.ip_interface(status["netbranchIp"]).ip)

        def registered_peer():
            peers = http.json("/api/peers", "peer-list API", token=token)
            return any(peer.get("connected") and peer.get("ip") == address for peer in peers)

        ready("enrolled peer visible to Management", 15, registered_peer, agent, client_log)
        emit(scenario, "PASS", management_connected=True, signal_connected=True)
        checked_command([*options, "down"], "client teardown", timeout=12)
        return address, status.get("publicKey")


def local_status(options):
    return json.loads(checked_command([*options, "status", "--json"], "client status"))


def synced(options):
    status = local_status(options)
    if (status.get("management", {}).get("connected") and status.get("signal", {}).get("connected")
            and status.get("netbranchIp")):
        return status
    return None


def main():
    parser = argparse.ArgumentParser(description="Run native Stage 01 fixtures in a disposable QEMU guest")
    parser.add_argument("case", choices=("self-check", "smoke"))
    parser.add_argument("--config", type=Path)
    arguments = parser.parse_args()
    if (arguments.case == "smoke") != (arguments.config is not None):
        parser.error("--config is required for smoke and has no meaning for self-check")
    try:
        require_guest()
        previous = os.umask(0o077)
        try:
            with tempfile.TemporaryDirectory(prefix="nb-lab-", dir="/run") as work:
                if arguments.case == "self-check":
                    self_check(Path(work))
                else:
                    smoke(Path(work), arguments.config)
        finally:
            os.umask(previous)
        emit("temporary_state_cleanup", "PASS")
    except LabError as exc:
        emit(arguments.case, "FAIL", reason=str(exc))
        return 1
    except (OSError, ValueError, KeyError, IndexError, AttributeError, TypeError, subprocess.SubprocessError) as exc:
        emit(arguments.case, "FAIL", reason=f"fixture error ({type(exc).__name__})")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
