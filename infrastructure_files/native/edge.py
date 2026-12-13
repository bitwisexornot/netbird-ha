# edge.py|infrastructure_files/native/edge.py|rev 1.0.0
# Copyright 2024-2027 Brian Verre, All Rights Reserved.
"""Render literal, file-provider Traefik configuration for the native edge."""

import ipaddress
import json
import re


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
        ("combined", "standalone", "dashboard", "relay", "relay_readiness_port", "access_log"),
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

    routers = {}
    services = {}
    host_rule = f"Host(`{hostname}`)"

    def service(name, endpoints, scheme, probe_path, status, probe_port=None):
        probe = {
            "hostname": hostname, "path": probe_path, "scheme": "http",
            "interval": "2s", "timeout": "1s",
            "status": status, "followRedirects": False,
        }
        if probe_port is not None:
            probe["port"] = port_number(probe_port, "relay readiness port")
        services[name] = {"loadBalancer": {
            "healthCheck": probe,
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
    service("management-grpc", management, "h2c", "/api/instance", 200)
    service("management-web", management, "http", "/api/instance", 200)
    service("signal-grpc", signal, "h2c", signal_ready, 204)
    service("signal-web", signal, "http", signal_ready, 204)
    # One public Relay URL identifies one transport state machine. Distributing
    # WebSocket connections across independent Relay instances breaks pairing.
    relay_probe = "/ready" if relay_probe_port is not None else "/api/instance"
    service("relay", [relay], "http", relay_probe, 200, relay_probe_port)

    router("management-grpc", "management-grpc",
           "PathPrefix(`/management.ManagementService/`) || PathPrefix(`/management.ProxyService/`)")
    router("management-api", "management-web", scoped_path("/api"))
    router("management-ws", "management-web", "Path(`/ws-proxy/management`)")
    router("management-oidc", "management-web", scoped_path("/oauth2"))
    router("management-mcp-discovery", "management-web",
           "Path(`/.well-known/oauth-protected-resource/api/mcp`) || "
           "Path(`/.well-known/oauth-authorization-server/api/mcp/auth`)")
    router("signal-grpc", "signal-grpc", "PathPrefix(`/signalexchange.SignalExchange/`)")
    router("signal-ws", "signal-web", "Path(`/ws-proxy/signal`)")
    router("relay-ws", "relay", "Path(`/relay`)")
    # Bidirectional RPC requests keep the body open for the life of the stream.
    for route in ("management-grpc", "signal-grpc"):
        routers[route]["respondingTimeouts"] = {"readTimeout": "0s", "writeTimeout": "0s"}

    if "dashboard" in profile:
        dashboard = private_backend(profile["dashboard"], "dashboard")
        service("dashboard", [dashboard], "http", "/", 200)
        router("dashboard", "dashboard", "", priority=1)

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
            "routers": routers, "services": services,
            "middlewares": {"edge-identity": {"headers": {"customRequestHeaders": {
                "Forwarded": "", "X-Real-Ip": "", "X-Real-Port": "",
                "X-Forwarded-User": "", "X-Forwarded-Tls-Client-Cert": "",
                "X-Forwarded-Tls-Client-Cert-Info": "",
            }}}},
        },
        "tls": {
            "options": {"default": {"minVersion": "VersionTLS12", "sniStrict": True}},
            "certificates": [{"certFile": tls_path, "keyFile": tls_path}],
        },
    }
    return {ROUTES_FILE: encode(dynamic), STATIC_FILE: encode(static)}
