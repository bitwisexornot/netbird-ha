# edge.py|infrastructure_files/native/edge.py|rev 2.0.0
"""Render literal, file-provider Traefik configuration for the native edge."""

import ipaddress
import json
import re
from pathlib import PurePosixPath


STATIC_FILE = "traefik.yml"
ROUTES_FILE = "traefik.routes.yml"
TLS_FILE = "traefik.tls.pem"
HOSTNAME = re.compile(
    r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?\Z"
)
BACKEND = re.compile(r"(?:\[([0-9a-fA-F:]+)\]|([0-9.]+)):([1-9][0-9]{0,4})\Z")
PRIVATE_NETWORKS = tuple(ipaddress.ip_network(value) for value in (
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "::1/128", "fc00::/7",
))


class EdgeError(ValueError):
    """Report an invalid native edge policy without echoing supplied values."""


def check_members(value, required, optional=()):
    if not isinstance(value, dict) or not set(required) <= value.keys() <= set(required) | set(optional):
        raise EdgeError("edge profile has missing or unrecognized fields")


def port_number(value, label):
    if type(value) is not int or not 1 <= value <= 65535:
        raise EdgeError(f"edge {label} must be a TCP port from 1 through 65535")
    return value


def listen_ip(value):
    if isinstance(value, str) and "%" not in value:
        try:
            address = ipaddress.ip_address(value)
            if not address.is_multicast and not address.is_link_local and not getattr(address, "ipv4_mapped", None):
                return address
        except ValueError:
            pass
    raise EdgeError("edge listen address must be a literal unicast or wildcard IP address")


def socket_address(ip, port):
    return f"[{ip}]:{port}" if ip.version == 6 else f"{ip}:{port}"


def private_backend(value, label):
    match = BACKEND.fullmatch(value) if isinstance(value, str) else None
    if match:
        try:
            ip = ipaddress.ip_address(match[1] or match[2])
        except ValueError:
            ip = None
        if ip is not None and any(ip in network for network in PRIVATE_NETWORKS):
            return socket_address(ip, port_number(int(match[3]), label))
    raise EdgeError(f"edge {label} must use a loopback, RFC1918, or IPv6 ULA IP literal and TCP port")


def backend_list(value, label):
    if not isinstance(value, list) or not 1 <= len(value) <= 16:
        raise EdgeError(f"edge {label} requires one through sixteen backends")
    endpoints = [private_backend(endpoint, label) for endpoint in value]
    if len(set(endpoints)) != len(endpoints):
        raise EdgeError(f"edge {label} backends must be unique")
    return endpoints


def scoped_path(path):
    return f"Path(`{path}`) || PathPrefix(`{path}/`)"


def encode(value):
    # The YAML configuration loader accepts JSON as a strict subset. Keeping
    # escaping in the serializer protects values from rule and YAML injection.
    return (json.dumps(value, indent=2) + "\n").encode("utf-8")


def render_config(profile, directory):
    check_members(
        profile, ("hostname", "listen", "readiness_port", "tls", "signal_ha"),
        ("combined", "standalone", "dashboard", "relay", "relay_readiness_port", "access_log", "backend_tls"),
    )
    hostname = profile["hostname"]
    if not isinstance(hostname, str) or not HOSTNAME.fullmatch(hostname):
        raise EdgeError("edge hostname must be an exact lowercase DNS name")
    check_members(profile["listen"], ("address", "port"))
    check_members(profile["tls"], ("certificate", "key"))
    public_port = port_number(profile["listen"]["port"], "listen port")
    probe_port = port_number(profile["readiness_port"], "readiness port")
    if public_port == probe_port:
        raise EdgeError("edge TLS and readiness ports must differ")
    address = listen_ip(profile["listen"]["address"])
    if not address.is_loopback:
        raise EdgeError("Traefik must bind loopback behind the public TLS gateway")
    if type(profile["signal_ha"]) is not bool:
        raise EdgeError("edge signal_ha must be a boolean")
    if type(profile.get("access_log", False)) is not bool:
        raise EdgeError("edge access_log must be a boolean")
    if ("combined" in profile) == ("standalone" in profile):
        raise EdgeError("edge must select exactly one of combined and standalone")

    if "combined" in profile:
        management = signal = backend_list(profile["combined"], "combined")
        relay = private_backend(profile.get("relay", management[0]), "relay")
        relay_probe_port = profile.get("relay_readiness_port")
        if relay not in management and relay_probe_port is None:
            raise EdgeError("edge dedicated relay requires relay_readiness_port")
    else:
        roles = profile["standalone"]
        check_members(roles, ("management", "signal", "relay"))
        if "relay" in profile:
            raise EdgeError("edge standalone already specifies its relay backend")
        management = backend_list(roles["management"], "management")
        signal = backend_list(roles["signal"], "signal")
        relay = private_backend(roles["relay"], "relay")
        relay_probe_port = profile.get("relay_readiness_port", 9000)

    transports = {}
    backend_tls = profile.get("backend_tls")
    if "backend_tls" in profile:
        check_members(backend_tls, ("ca_file", "management", "signal", "relay"))
        ca_file = backend_tls["ca_file"]
        if (not isinstance(ca_file, str) or not re.fullmatch(r"/[A-Za-z0-9_./+-]+", ca_file)
                or str(PurePosixPath(ca_file)) != ca_file or ".." in PurePosixPath(ca_file).parts):
            raise EdgeError("backend CA file must use a canonical absolute path")
        for name in ("management", "signal", "relay"):
            if not isinstance(backend_tls[name], str) or not HOSTNAME.fullmatch(backend_tls[name]):
                raise EdgeError("backend server names must be exact lowercase DNS names")
            transports[name] = {"serverName": backend_tls[name], "rootCAs": [ca_file]}

    routers = {}
    services = {}
    host_rule = f"Host(`{hostname}`)"

    def service(name, endpoints, scheme, probe_path, status, probe_port=None):
        role = name.split("-")[0]
        tls = role in transports
        if not tls and any(not ipaddress.ip_address(ep.rsplit(":", 1)[0].strip("[]")).is_loopback
                           for ep in endpoints):
            raise EdgeError("cross-host services require verified backend TLS")
        if tls:
            scheme = "https"
        probe = {
            "hostname": hostname, "path": probe_path, "scheme": "https" if tls else "http",
            "interval": "2s", "timeout": "1s",
            "status": status, "followRedirects": False,
        }
        if probe_port is not None:
            probe["port"] = port_number(probe_port, "relay readiness port")
        services[name] = {"loadBalancer": {
            "healthCheck": probe, "passHostHeader": True,
            **({"serversTransport": role} if tls else {}),
            "servers": [{"url": f"{scheme}://{endpoint}"} for endpoint in endpoints],
        }}

    def router(name, service_name, path_rule, priority=100):
        routers[name] = {
            "entryPoints": ["edge"],
            "rule": f"{host_rule} && ({path_rule})" if path_rule else host_rule,
            "priority": priority, "service": service_name,
            "middlewares": ["edge-identity"], "tls": {},
        }

    signal_ready = "/health/signal-ha" if profile["signal_ha"] else "/health/signal"
    service("management-grpc", management, "h2c", "/api/health/management", 204)
    service("management-web", management, "http", "/api/health/management", 204)
    service("signal-grpc", signal, "h2c", signal_ready, 204)
    service("signal-web", signal, "http", signal_ready, 204)
    # One public Relay URL identifies one transport state machine. Distributing
    # WebSocket connections across independent Relay instances breaks pairing.
    relay_probe = "/ready" if relay_probe_port is not None else "/api/health/management"
    service("relay", [relay], "http", relay_probe, 200 if relay_probe_port is not None else 204, relay_probe_port)

    router("management-grpc", "management-grpc",
           "PathPrefix(`/management.ManagementService/`)")
    retired_api = ("mcp", "auth", "setup", "instance", "oauth2", "identity-providers",
                   "services", "reverse-proxies", "ssh", "users/invites")
    allowed_api = " && ".join(f"!({scoped_path('/api/' + route)})" for route in retired_api)
    router("management-api", "management-web", f"({scoped_path('/api')}) && {allowed_api}")
    router("management-ws", "management-web", "Path(`/ws-proxy/management`)")
    router("signal-grpc", "signal-grpc", "PathPrefix(`/signalexchange.SignalExchange/`)")
    router("signal-ws", "signal-web", "Path(`/ws-proxy/signal`)")
    router("relay-ws", "relay", "Path(`/relay`)")
    # Bidirectional RPC requests keep the body open for the life of the stream.
    for route in ("management-grpc", "signal-grpc"):
        routers[route]["respondingTimeouts"] = {"readTimeout": "0s", "writeTimeout": "0s"}

    if "dashboard" in profile:
        dashboard = private_backend(profile["dashboard"], "dashboard")
        service("dashboard", [dashboard], "http", "/", 200)
        # Session operations terminate at portalguard. Neither a prefix
        # catch-all nor a legacy callback may reach the static Dashboard.
        excluded = ("/session", "/api", "/.well-known", "/oauth2", "/auth",
                    "/nb-auth", "/nb-silent-auth", "/management.ProxyService",
                    "/mcp", "/setup", "/invite", "/install", "/reverse-proxy")
        allowed = " && ".join(f"!({scoped_path(route)})" for route in excluded)
        router("dashboard", "dashboard", f"(Method(`GET`) || Method(`HEAD`)) && {allowed}", priority=1)

    static = {
        "global": {"checkNewVersion": False, "sendAnonymousUsage": False},
        "entryPoints": {
            "edge": {"address": socket_address(address, public_port),
                     "forwardedHeaders": {"insecure": False},
                     "transport": {"respondingTimeouts": {
                         "readTimeout": "60s", "writeTimeout": "0s", "idleTimeout": "180s",
                     }}},
            "readiness": {"address": f"127.0.0.1:{probe_port}"},
        },
        "ping": {"entryPoint": "readiness"},
        "log": {"level": "WARN"},
        "providers": {"file": {"filename": str(directory / ROUTES_FILE), "watch": False}},
    }
    if profile.get("access_log", False):
        static["accessLog"] = {"format": "json", "fields": {
            "defaultMode": "drop",
            "headers": {"defaultMode": "drop"},
            "queryParameters": {"defaultMode": "drop"},
            "names": dict.fromkeys(
                ("RouterName", "ServiceName", "ServiceAddr", "RequestProtocol", "DownstreamStatus"), "keep",
            ),
        }}
    tls_path = str(directory / TLS_FILE)
    dynamic = {
        "http": {
            "routers": routers, "services": services, "serversTransports": transports,
            "middlewares": {"edge-identity": {"headers": {"customRequestHeaders": {
                "Forwarded": "", "X-Real-Ip": "", "X-Real-Port": "",
                "X-Forwarded-User": "", "X-Forwarded-Tls-Client-Cert": "",
                "X-Forwarded-Tls-Client-Cert-Info": "",
            }}}},
        },
        "tls": {
            "options": {"default": {"minVersion": "VersionTLS13", "sniStrict": True}},
            "certificates": [{"certFile": tls_path, "keyFile": tls_path}],
        },
    }
    return {ROUTES_FILE: encode(dynamic), STATIC_FILE: encode(static)}
