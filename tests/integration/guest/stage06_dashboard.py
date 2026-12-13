# tests/integration/guest/stage06_dashboard.py | rev 1.0.0
# Copyright 2024-2027 Brian Verre, All Rights Reserved.

"""Run the real Dashboard, Traefik, Combined Management and Dex in one QEMU guest."""

import base64
import json
import secrets
import shutil
import ssl
from pathlib import Path
from urllib.error import URLError

from stage01 import GEO_FIXTURES, LabError, bootstrap_owner, emit, require_guest
from stage04_signal import put, stop_unit
import stage05_management as management
import stage06_edge as edge


HOST = "127.0.0.1"
PORTS = {"management_port": 19643, "edge_port": 19644, "stun_port": 19646,
         "dashboard_port": 19647, "edge_readiness_port": 19648, "health_port": 19649,
         "metrics_port": 19650}


def settings():
    root = Path(__file__).resolve().parents[1]
    cfg = {"root": root, "left": HOST, "work": edge.WORK, **PORTS}
    cfg["origin"] = f"https://{edge.HOSTNAME}:{cfg['edge_port']}"
    cfg["credentials"] = edge.artifact(cfg, "credential directory", "stage06-credentials", directory=True)
    cfg["native"] = edge.artifact(cfg, "native edge directory", "native", directory=True)
    cfg["traefik"] = edge.artifact(cfg, "Traefik", "bin/traefik")
    cfg["combined"] = edge.artifact(cfg, "Combined Management", "bin/netbird-server")
    cfg["dashboard"] = {"runtime": "dashboard/serve.py", "site": "dashboard/out",
                        "browser": "guest/dashboard_browser.py", "tools": "dashboard/browser"}
    edge.WORK.mkdir(mode=0o711)
    edge.WORK.chmod(0o711)
    return cfg


def start_combined(cfg):
    data = edge.WORK / "combined-data"
    data.mkdir(mode=0o700)
    for filename, expected in GEO_FIXTURES.items():
        source = edge.artifact(cfg, "geolocation data", f"geo/{filename}")
        management.digest(source, expected)
        shutil.copyfile(source, data / filename)
    config = put(edge.WORK / "combined.yaml", json.dumps({"server": {
        "listenAddress": f"{HOST}:{cfg['management_port']}",
        "exposedAddress": cfg["origin"],
        "healthcheckAddress": f"{HOST}:{cfg['health_port']}",
        "metricsPort": cfg["metrics_port"],
        "stunPorts": [cfg["stun_port"]],
        "authSecret": secrets.token_urlsafe(32),
        "dataDir": str(data),
        "logFile": "console",
        "logLevel": "warn",
        "disableAnonymousMetrics": True,
        "disableGeoliteUpdate": True,
        "store": {"engine": "sqlite", "encryptionKey": base64.b64encode(secrets.token_bytes(32)).decode()},
        "auth": {
            "issuer": cfg["origin"] + "/oauth2",
            "dashboardRedirectURIs": [cfg["origin"] + part for part in ("/nb-auth", "/nb-silent-auth")],
        },
        "reverseProxy": {"trustedHTTPProxies": ["127.0.0.1/32"], "trustedPeers": ["127.0.0.1/32"]},
    }}))
    management.unit(management.MANAGEMENT, [cfg["combined"], "--config", config])


def single_edge_profile(cfg):
    pki = cfg["credentials"] / "pki"
    return {
        "hostname": edge.HOSTNAME,
        "listen": {"address": HOST, "port": cfg["edge_port"]},
        "readiness_port": cfg["edge_readiness_port"],
        "tls": {"certificate": str(pki / "edge.crt"), "key": str(pki / "edge.key")},
        "combined": [f"{HOST}:{cfg['management_port']}"],
        "dashboard": f"{HOST}:{cfg['dashboard_port']}",
        "signal_ha": False,
    }


def wait_for_management(http):
    last = "unreachable"

    def ready():
        nonlocal last
        try:
            status, _, body = http.call("/api/instance")
        except URLError as exc:
            last = (f"TLS verification code {exc.reason.verify_code}"
                    if isinstance(exc.reason, ssl.SSLCertVerificationError) else "transport unavailable")
            return False
        last = f"HTTP {status}"
        return status == 200 and json.loads(body).get("setup_required") is True

    try:
        management.retry(ready, "native Dashboard HTTPS application did not become ready", seconds=65)
    except LabError as exc:
        raise LabError(f"{exc} ({last})") from None


def run():
    cfg = settings()
    try:
        edge.configure_ca(cfg)
        identity = edge.setup_proxy_identity()
        start_combined(cfg)
        edge.start_dashboard(cfg)
        edge.start_edge(cfg, identity, profile=single_edge_profile(cfg))
        http = edge.TLSHTTP(cfg["origin"])
        wait_for_management(http)
        discovery = http.json("/oauth2/.well-known/openid-configuration", "native Dashboard Dex discovery")
        if discovery.get("issuer") != cfg["origin"] + "/oauth2" or not edge.tls_alpn(cfg):
            raise LabError("the Dashboard edge did not provide the planned HTTPS OIDC origin and HTTP/2")
        callback = cfg["origin"] + "/nb-auth"
        email, password, owner, _ = bootstrap_owner(http, discovery, callback, "stage06-browser")
        emit("stage06_dashboard_native_traefik_and_dex", "PASS", tls=True, http2=True, management="combined")
        edge.browser(cfg, email, password, owner)
    finally:
        for service in (edge.EDGESVC, edge.DASHSVC, management.MANAGEMENT):
            stop_unit(service)


def main():
    try:
        require_guest()
        run()
    except (LabError, OSError, ValueError, KeyError) as exc:
        message = str(exc) if isinstance(exc, LabError) else "invalid native Dashboard fixture or service failure"
        emit("stage06_dashboard_native", "FAIL", detail=message)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
