# infrastructure_files/native/dashboard/serve.py | rev 1.0.0
# Copyright 2024-2027 Brian Verre, All Rights Reserved.

"""Serve the pinned NetBird Dashboard export behind the native TLS edge."""

import argparse
import json
import mimetypes
import re
import shutil
import stat
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path, PurePosixPath
from urllib.parse import unquote, urlsplit

PUBLIC_CONFIG_PATH = "/netbird-runtime-config.js"
CALLBACKS = {"/nb-auth", "/nb-silent-auth"}
CONFIG_KEYS = {"publicOrigin", "oidcAuthority", "oidcClientId", "oidcAudience", "oidcScopes"}
IDENTIFIER = re.compile(r"[A-Za-z0-9._:@/+-]{1,128}")
HOST = re.compile(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?")
ISSUER_PATH = re.compile(r"(?:/[A-Za-z0-9._~+-]+)*")
CONTENT_TYPES = {
    ".js": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".html": "text/html; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".wasm": "application/wasm",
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


def https_endpoint(value, field, allow_path=False):
    if not isinstance(value, str) or not value.isascii() or len(value) > 512:
        raise DashboardConfigError(f"invalid dashboard {field}")
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError:
        raise DashboardConfigError(f"invalid dashboard {field}") from None
    if (parsed.scheme != "https" or not HOST.fullmatch(parsed.hostname or "") or
            parsed.username is not None or parsed.password is not None or ".." in parsed.hostname or
            any(c.isspace() or c == "\\" for c in value) or "?" in value or "#" in value or port == 0):
        raise DashboardConfigError(f"invalid dashboard {field}")
    origin = "https://" + parsed.hostname
    if port and port != 443:
        origin += f":{port}"
    suffix = parsed.path.removesuffix("/")
    if (not allow_path and suffix) or not ISSUER_PATH.fullmatch(suffix) or any(
            segment in {".", ".."} for segment in suffix.split("/")
    ):
        raise DashboardConfigError(f"invalid dashboard {field} path")
    return origin, origin + suffix


def read_browser_settings(path):
    with path.open("rb") as stream:
        raw = stream.read(8193)
    if len(raw) > 8192:
        raise DashboardConfigError("public dashboard configuration exceeds size limit")
    value = json.loads(raw, object_pairs_hook=unique_keys)
    if not isinstance(value, dict) or set(value) - CONFIG_KEYS:
        raise DashboardConfigError("unexpected field in public dashboard configuration")
    origin, _ = https_endpoint(value.get("publicOrigin"), "publicOrigin")
    oidc_origin, issuer = https_endpoint(value.get("oidcAuthority"), "oidcAuthority", allow_path=True)
    client = value.get("oidcClientId", "netbird-dashboard")
    audience = value.get("oidcAudience", client)
    scopes = value.get("oidcScopes", ["openid", "profile", "email", "offline_access"])
    if not all(isinstance(item, str) and IDENTIFIER.fullmatch(item) for item in (client, audience)):
        raise DashboardConfigError("invalid public OIDC client or audience")
    if (not isinstance(scopes, list) or not 1 <= len(scopes) <= 16 or
            not all(isinstance(item, str) and IDENTIFIER.fullmatch(item) for item in scopes) or
            "openid" not in scopes or len(set(scopes)) != len(scopes)):
        raise DashboardConfigError("invalid public OIDC scopes")
    config = {
        "authAuthority": issuer,
        "authClientId": client,
        "authAudience": audience,
        "authScopesSupported": " ".join(scopes),
        "apiOrigin": origin,
        "grpcApiOrigin": origin,
        "redirectURI": "/nb-auth",
        "silentRedirectURI": "/nb-silent-auth",
        "tokenSource": "accessToken",
        "wasmPath": "/netbird.wasm",
    }
    script = f"window.netbirdPublicConfig=Object.freeze({json.dumps(config, separators=(',', ':'))});\n"
    connect = " ".join(sorted({oidc_origin, origin.replace("https://", "wss://", 1)}))
    csp = (
        "default-src 'none'; base-uri 'none'; object-src 'none'; frame-ancestors 'self'; "
        "script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: blob:; font-src 'self'; worker-src 'none'; "
        f"connect-src 'self' {connect}; frame-src 'self' {oidc_origin}; form-action 'self' {oidc_origin}"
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
    if decoded == "/" or decoded in CALLBACKS:
        return safe_file(root, "index.html")
    path = PurePosixPath(decoded.lstrip("/"))
    if path.suffix:
        return safe_file(root, path)
    return safe_file(root, path.with_suffix(".html")) or safe_file(root, path / "index.html")


class DashboardHandler(BaseHTTPRequestHandler):
    # OIDC callbacks contain codes in the query string. The static server emits
    # only fixed lifecycle messages and leaves HTTP readiness to the edge.
    def log_message(self, *_):
        pass

    def do_GET(self):
        self.serve(send_body=True)

    def do_HEAD(self):
        self.serve(send_body=False)

    def serve(self, send_body):
        if self.path.split("?", 1)[0] == PUBLIC_CONFIG_PATH:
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
        if not all(safe_file(site, name) for name in ("index.html", "404.html", "wasm_exec.js", "netbird.wasm")):
            raise DashboardConfigError("incomplete dashboard static export")
        if not stat.S_ISREG(args.config.stat().st_mode):
            raise DashboardConfigError("dashboard configuration must be a regular file")
        script, csp = read_browser_settings(args.config)
        with ThreadingHTTPServer(("127.0.0.1", args.port), DashboardHandler) as srv:
            srv.site = site
            srv.runtime_config = script
            srv.csp = csp
            print("Dashboard static export ready", flush=True)
            srv.serve_forever()
    except (OSError, UnicodeError, json.JSONDecodeError):
        parser.exit(1, "Dashboard could not load its static export or public configuration\n")
    except DashboardConfigError as exc:
        parser.exit(1, f"{exc}\n")


if __name__ == "__main__":
    main()
