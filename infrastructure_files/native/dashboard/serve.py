# serve.py|infrastructure_files/native/dashboard/serve.py|rev 4.2.0

"""Serve the pinned NetBranch Dashboard export behind the native TLS edge."""

import argparse
import base64
import gzip
import hashlib
import json
import mimetypes
import os
import re
import shutil
import socket
import stat
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path, PurePosixPath
from urllib.parse import unquote, urlsplit

PUBLIC_CONFIG_PATH = "/netbranch-runtime-config.js"
HOST = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?")
RETIRED = frozenset(("api", "session", "oauth2", "nb-auth", "nb-silent-auth", "setup", "invite",
                     "install", "reverse-proxy", "mcp", "auth", "callback", "worker.js",
                     "serviceworker.js", "service-worker.js", "sw.js"))
RUNTIME_TAG = b'<script src="/netbranch-runtime-config.js"></script>'
WASM = "netbranch.wasm"
MAX_WASM_BYTES = 128 << 20
CONTENT_TYPES = {
    ".wasm": "application/wasm",
    ".js": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".html": "text/html; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".woff2": "font/woff2",
}


class DashboardConfigError(ValueError):
    """An allowlisted error without operator-supplied input values."""


def unique_keys(items):
    values = {}
    for key, value in items:
        if key in values:
            raise DashboardConfigError("duplicate field in public dashboard configuration")
        values[key] = value
    return values


def read_browser_settings(path):
    meta = path.lstat()
    if not stat.S_ISREG(meta.st_mode) or meta.st_mode & 0o022 or meta.st_uid not in (0, os.geteuid()):
        raise DashboardConfigError("dashboard configuration must be a protected regular file")
    with path.open("rb") as stream:
        raw = stream.read(8193)
    if len(raw) > 8192:
        raise DashboardConfigError("public dashboard configuration exceeds size limit")
    value = json.loads(raw, object_pairs_hook=unique_keys)
    if not isinstance(value, dict) or set(value) != {"publicOrigin"}:
        raise DashboardConfigError("expected only publicOrigin in public dashboard configuration")
    origin = value["publicOrigin"]
    try:
        if not isinstance(origin, str) or len(origin) > 512:
            raise ValueError()
        parsed = urlsplit(origin)
        if not HOST.fullmatch(parsed.hostname or "") or parsed.port == 0:
            raise ValueError()
        suffix = f":{parsed.port}" if parsed.port not in (None, 443) else ""
        if origin != f"https://{parsed.hostname}{suffix}":
            raise ValueError()
    except ValueError:
        raise DashboardConfigError("expected a canonical HTTPS Dashboard origin") from None
    config = json.dumps({"apiOrigin": origin}, separators=(",", ":"))
    script = f"window.netbranchPublicConfig=Object.freeze({config});\n"
    csp = (
        "default-src 'none'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; "
        "script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
        "font-src 'self'; worker-src 'none'; connect-src 'self'; frame-src 'none'; form-action 'none'"
    )
    return (script.encode("utf-8"), csp, host_csp(csp, origin),
            {"publicOrigin": origin, "publicConfigSHA256": hashlib.sha256(raw).hexdigest()})


def host_csp(csp, origin):
    # Restrict the WebAssembly exception to the two host pages. Only the
    # commissioned same-origin relays and RPC proxies may carry the tunnel.
    return csp.replace("script-src 'self'", "script-src 'self' 'wasm-unsafe-eval'").replace(
        "connect-src 'self'", "connect-src 'self' wss://" + origin.removeprefix("https://"))


def verify_site(site, config):
    metadata = safe_file(site, "licenses/versions.json")
    if not metadata:
        raise DashboardConfigError("Dashboard manifest missing")
    manifest = json.loads(metadata.read_bytes(), object_pairs_hook=unique_keys)
    script, csp, host_policy, binding = read_browser_settings(config)
    if not isinstance(manifest, dict) or manifest.get("browserConfig") != binding:
        raise DashboardConfigError("public origin or configuration differs from the signed site")
    files = manifest.get("browserPeerSHA256")
    if not isinstance(files, dict) or set(files) != {WASM, "wasm_exec.js"}:
        raise DashboardConfigError("unexpected browser asset list")
    wasm = b""
    for name, expected in files.items():
        asset = safe_file(site, name)
        if not asset or asset != site / name or not isinstance(expected, str):
            raise DashboardConfigError("invalid browser asset")
        with asset.open("rb") as stream:
            if name == WASM:
                wasm = stream.read(MAX_WASM_BYTES + 1)
                if not wasm or len(wasm) > MAX_WASM_BYTES:
                    raise DashboardConfigError("unexpected browser module length")
                digest = hashlib.sha256(wasm)
            else:
                digest = hashlib.file_digest(stream, "sha256")
            if digest.hexdigest() != expected:
                raise DashboardConfigError("browser asset mismatch")
    if any(asset != site / "netbranch.wasm" for asset in site.rglob("*.wasm")):
        raise DashboardConfigError("unapproved WebAssembly")
    for route in ("/peer/ssh", "/peer/vnc"):
        if not static_file(site, route):
            raise DashboardConfigError("host page unavailable")
    if RUNTIME_TAG not in (site / "index.html").read_bytes():
        raise DashboardConfigError("unexpected dashboard export")
    return script, csp, host_policy, wasm


def wasm_encoding(fields):
    """Select an acceptable representation, preferring gzip on a tie."""
    quality = {}
    for entry in ",".join(fields).lower().split(","):
        encoding, _, params = entry.strip().partition(";")
        encoding = encoding.strip()
        if encoding not in ("identity", "gzip", "*"):
            continue
        if not params:
            value = 1.0
        elif match := re.fullmatch(r"q\s*=\s*(0(?:\.\d{0,3})?|1(?:\.0{0,3})?)", params.strip()):
            value = float(match[1])
        else:
            value = 0.0
        quality[encoding] = min(value, quality.get(encoding, 1.0))
    compressed = quality.get("gzip", quality.get("*", 0.0))
    if compressed > 0 and compressed >= quality.get("identity", 0.0):
        return "gzip"
    if quality.get("identity", quality.get("*", 1.0)) > 0:
        return "identity"
    return None


def safe_file(root, path):
    candidate = root.joinpath(path).resolve()
    if candidate.is_relative_to(root) and candidate.is_file():
        return candidate
    return None


def static_file(root, url):
    try:
        parsed = urlsplit(url)
        decoded = unquote(parsed.path, errors="strict")
    except ValueError:
        return None
    if (parsed.scheme or parsed.netloc or not decoded.startswith("/") or "\\" in decoded or
            any(ord(char) < 32 for char in decoded) or any(part.startswith(".") for part in decoded.split("/"))):
        return None
    first = decoded.lstrip("/").split("/", 1)[0].lower().removesuffix(".html")
    if (first in RETIRED or first.startswith("oidc") or ((decoded.lower().endswith((".wasm", "wasm_exec.js"))
            or decoded.lower().startswith("/peer/")) and decoded not in
            ("/netbranch.wasm", "/wasm_exec.js", "/peer/ssh", "/peer/vnc"))
            or "//" in decoded or parsed.fragment):
        return None
    if decoded == "/":
        return safe_file(root, "index.html")
    path = PurePosixPath(decoded.lstrip("/"))
    if path.suffix:
        return safe_file(root, path)
    return safe_file(root, path.with_suffix(".html")) or safe_file(root, path / "index.html")


class DashboardHandler(BaseHTTPRequestHandler):
    # Never log request targets, cookies, credentials or upstream data.
    def log_message(self, *_):
        pass

    def do_GET(self):
        self.serve(send_body=True)

    def do_HEAD(self):
        self.serve(send_body=False)

    def serve(self, send_body):
        if self.headers.get_all("Authorization") or self.headers.get_all("Cookie"):
            self.headers_for(400, "text/plain", 0, False)
            return
        if self.path == PUBLIC_CONFIG_PATH:
            content = self.server.runtime_config
            self.headers_for(200, CONTENT_TYPES[".js"], len(content), False)
            if send_body:
                self.wfile.write(content)
            return
        path = static_file(self.server.site, self.path)
        if path == self.server.site / WASM:
            encoding = wasm_encoding(self.headers.get_all("Accept-Encoding", []))
            if not encoding:
                self.headers_for(406, "text/plain", 0, False, vary=True)
                return
            data = self.server.wasm[encoding]
            self.headers_for(200, CONTENT_TYPES[".wasm"], len(data), False,
                             vary=True, compressed=encoding == "gzip")
            if send_body:
                self.wfile.write(data)
            return
        status = 200
        if path is None:
            status = 404
            path = self.server.site / "404.html"
        with path.open("rb") as stream:
            content_type = CONTENT_TYPES.get(path.suffix) or mimetypes.guess_type(path.name)[0]
            if path.suffix == ".html":
                html = stream.read().replace(RUNTIME_TAG, self.server.config_tag)
                self.headers_for(status, content_type, len(html), False)
                if send_body:
                    self.wfile.write(html)
                return
            immutable = status == 200 and path.is_relative_to(self.server.site / "_next" / "static")
            self.headers_for(status, content_type or "application/octet-stream", stream.seek(0, 2), immutable)
            if send_body:
                stream.seek(0)
                shutil.copyfileobj(stream, self.wfile)

    def headers_for(self, status, content_type, length, immutable, *, vary=False, compressed=False):
        self.send_response_only(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        if vary:
            self.send_header("Vary", "Accept-Encoding")
        if compressed:
            self.send_header("Content-Encoding", "gzip")
        host_page = self.path.partition("?")[0] in ("/peer/ssh", "/peer/vnc")
        self.send_header("Content-Security-Policy", self.server.host_csp if host_page else self.server.csp)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "public, max-age=31536000, immutable" if immutable else "no-store")
        self.end_headers()


def notify_ready():
    # systemd supplies this IPC endpoint to the main process. All Dashboard
    # settings still come from the protected file and explicit arguments.
    address = os.environ.pop("NOTIFY_SOCKET", "")
    if len(address) < 2 or address[0] not in "/@":
        raise DashboardConfigError("missing or invalid systemd readiness endpoint")
    if address.startswith("@"):
        address = "\0" + address[1:]
    message = b"READY=1"
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notifier:
            notifier.settimeout(1)
            sent = notifier.sendto(message, address)
    except OSError:
        raise DashboardConfigError("systemd readiness notification failed") from None
    if sent != len(message):
        raise DashboardConfigError("incomplete systemd readiness notification")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--notify-ready", action="store_true", help="require systemd readiness notification")
    parser.add_argument("--site", type=Path, required=True)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--port", type=int, default=19647)
    args = parser.parse_args()
    if not 1024 <= args.port <= 65535:
        parser.error("dashboard port must be unprivileged")
    try:
        site = args.site.resolve(strict=True)
        if not all(safe_file(site, name) for name in ("index.html", "404.html", "licenses/versions.json")):
            raise DashboardConfigError("incomplete dashboard static export")
        script, csp, host_policy, wasm = verify_site(site, args.config)
        # Compress only the public, integrity-checked browser module. Both
        # representations use those exact bytes. Never serve a sidecar file.
        representations = {"identity": wasm, "gzip": gzip.compress(wasm, compresslevel=1, mtime=0)}
        with ThreadingHTTPServer(("127.0.0.1", args.port), DashboardHandler) as srv:
            srv.site = site
            srv.wasm = representations
            srv.runtime_config = script
            digest = base64.b64encode(hashlib.sha384(script).digest())
            srv.config_tag = RUNTIME_TAG.replace(b"<script ", b'<script integrity="sha384-' + digest + b'" ')
            srv.csp = csp
            srv.host_csp = host_policy
            if args.notify_ready:
                notify_ready()
            print("Dashboard static export ready", flush=True)
            srv.serve_forever()
    except (OSError, UnicodeError, json.JSONDecodeError):
        parser.exit(1, "Dashboard could not load its static export or public configuration\n")
    except DashboardConfigError as exc:
        parser.exit(1, f"{exc}\n")


if __name__ == "__main__":
    main()
