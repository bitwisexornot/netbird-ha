# serve.py|infrastructure_files/native/dashboard/serve.py|rev 2.0.0

"""Serve the pinned NetBird Dashboard export behind the native TLS edge."""

import argparse
import base64
import hashlib
import json
import mimetypes
import re
import shutil
import stat
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path, PurePosixPath
from urllib.parse import unquote, urlsplit

PUBLIC_CONFIG_PATH = "/netbird-runtime-config.js"
HOST = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?")
RETIRED = frozenset(("api", "session", "oauth2", "nb-auth", "nb-silent-auth", "setup", "invite",
                     "install", "reverse-proxy", "mcp", "auth", "callback", "worker.js",
                     "serviceworker.js", "service-worker.js", "sw.js", "wasm_exec.js"))
RUNTIME_TAG = b'<script src="/netbird-runtime-config.js"></script>'
CONTENT_TYPES = {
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
    script = f"window.netbirdPublicConfig=Object.freeze({config});\n"
    csp = (
        "default-src 'none'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; "
        "script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
        "font-src 'self'; worker-src 'none'; connect-src 'self'; frame-src 'none'; form-action 'none'"
    )
    return script.encode("utf-8"), csp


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
    if (first in RETIRED or first.startswith("oidc") or decoded.lower().endswith(".wasm")
            or decoded.lower().startswith(("/peer/ssh", "/peer/vnc", "/peer/rdp"))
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
        status = 200
        path = static_file(self.server.site, self.path)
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

    def headers_for(self, status, content_type, length, immutable):
        self.send_response_only(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        self.send_header("Content-Security-Policy", self.server.csp)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "public, max-age=31536000, immutable" if immutable else "no-store")
        self.end_headers()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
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
        if (any(site.rglob("*.wasm")) or (site / "wasm_exec.js").exists()
                or RUNTIME_TAG not in (site / "index.html").read_bytes()):
            raise DashboardConfigError("unexpected dashboard export")
        if not stat.S_ISREG(args.config.stat().st_mode) or args.config.stat().st_mode & 0o022:
            raise DashboardConfigError("dashboard configuration must be a regular file")
        script, csp = read_browser_settings(args.config)
        with ThreadingHTTPServer(("127.0.0.1", args.port), DashboardHandler) as srv:
            srv.site = site
            srv.runtime_config = script
            digest = base64.b64encode(hashlib.sha384(script).digest())
            srv.config_tag = RUNTIME_TAG.replace(b"<script ", b'<script integrity="sha384-' + digest + b'" ')
            srv.csp = csp
            print("Dashboard static export ready", flush=True)
            srv.serve_forever()
    except (OSError, UnicodeError, json.JSONDecodeError):
        parser.exit(1, "Dashboard could not load its static export or public configuration\n")
    except DashboardConfigError as exc:
        parser.exit(1, f"{exc}\n")


if __name__ == "__main__":
    main()
