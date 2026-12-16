# identity_profile.py|infrastructure_files/native/identity_profile.py|rev 4.1.0

"""Validate the commissioned identity and protected CA before starting any listener."""

import base64
import ipaddress
import json
import os
from pathlib import Path
import re
import ssl
import stat
from urllib.parse import urlsplit

import yaml


COMBINED = frozenset("""
listenAddress metricsPort healthcheckAddress logLevel logFile tls exposedAddress stunPorts
authSecret dataDir stuns relays signalUri turnConfigFile signalHAConfigFile disableAnonymousMetrics
disableGeoliteUpdate identity store cacheRedisURLFile managementHAConfigFile deploymentFile
activityStore accessLogStore reverseProxy supportedSyncMessageVersions
perAccountSupportedSyncMessageVersions agentNetwork peerAuth
""".split())
STANDALONE = frozenset("""
Stuns TURNConfig Relay Signal TURNConfigFile PeerAuth Datadir DataStoreEncryptionKey ListenAddress
HttpConfig Identity StoreConfig CacheRedisURLFile ManagementHAConfigFile DeploymentFile ReverseProxy AgentNetwork
DisableDefaultPolicy HighestSupportedSyncMessageVersion PerAccountHighestSupportedSyncMessageVersion
""".split())
PROFILE = {"version", "issuer", "jwksURL", "caFile", "dashboardOrigin", "clientOrigin", "tenant",
           "refreshSeconds", "maxStaleSeconds", "peerLeaseSeconds"}


class Blocked(Exception):
    """Only literal diagnostic codes may cross this boundary."""


def require(condition, code="invalid_input"):
    if not condition:
        raise Blocked(code)


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(type(key) is str and key not in result, "duplicate_or_invalid_key")
        result[key] = value
    return result


class StrictLoader(yaml.SafeLoader):
    def compose_node(self, parent, index):
        event = self.peek_event()
        require(not isinstance(event, yaml.AliasEvent) and not getattr(event, "anchor", None),
                "yaml_alias_or_anchor")
        return super().compose_node(parent, index)

    def construct_mapping(self, node, deep=False):
        return unique((self.construct_object(k, deep=True), self.construct_object(v, deep=True))
                      for k, v in node.value)


def path(value):
    require(type(value) is str and value.startswith("/") and not value.startswith("//")
            and str(Path(value)) == value and ".." not in Path(value).parts
            and not any(c in value for c in "\0\r\n"), "invalid_file_reference")
    return Path(value)


def read_file(value, limit, *, public=False):
    p = path(value)
    require(p.resolve(strict=True) == p, "indirect_file_reference")
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= limit,
                "invalid_file")
        mode = stat.S_IMODE(info.st_mode)
        require((mode & 0o022 == 0) if public else (mode in (0o400, 0o600)), "unsafe_mode")
        data = f.read(limit + 1)
        require(len(data) == info.st_size and os.fstat(fd).st_ctime_ns == info.st_ctime_ns,
                "changed_input")
        return data.decode("utf-8")


def document(value, limit, *, json_only=False):
    text = read_file(value, limit)
    if json_only or text.lstrip().startswith("{"):
        obj = json.loads(text, object_pairs_hook=unique,
                         parse_constant=lambda _: require(False, "invalid_number"))
    else:
        obj = yaml.load(text, Loader=StrictLoader)
    require(type(obj) is dict, "expected_mapping")
    return obj


def check_origin(origin):
    require(type(origin) is str, "invalid_origin")
    u = urlsplit(origin)
    require(u.scheme == "https" and u.hostname and u.username is None and "%" not in u.hostname,
            "invalid_origin")
    try:
        addr = ipaddress.ip_address(u.hostname)
    except ValueError:
        require(len(u.hostname) <= 253 and not re.fullmatch(r"[0-9.]+", u.hostname)
                and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part)
                        for part in u.hostname.split(".")), "invalid_origin")
        host = u.hostname
    else:
        require(addr.version == 4 or addr.ipv4_mapped is None, "invalid_origin")
        host = str(addr) if addr.version == 4 else f"[{addr}]"
    require(u.port not in (0, 443), "invalid_origin")
    port = "" if u.port is None else f":{u.port}"
    require(origin == f"https://{host}{port}", "invalid_origin")


def check_profile(p):
    require(set(p) == PROFILE, "identity_fields")
    for name in ("version", "refreshSeconds", "maxStaleSeconds", "peerLeaseSeconds"):
        require(type(p[name]) is int, "identity_types")
    require(p["version"] == 1 and 1 <= p["refreshSeconds"] < p["maxStaleSeconds"] <= 300
            and 15 <= p["peerLeaseSeconds"] <= 3600, "identity_limits")
    require(type(p["tenant"]) is str and re.fullmatch("[!-~]{1,512}", p["tenant"]), "invalid_scope")
    # This validator runs in isolated mode. Match the service preparer's
    # paired issuer grammar without importing from the working directory.
    require(type(p["issuer"]) is str and len(p["issuer"]) <= 128, "invalid_issuer")
    issuer = re.fullmatch(r"https://(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}"
                          r"(?::([1-9][0-9]{0,4}))?", p["issuer"])
    require(issuer and (issuer[1] is None or int(issuer[1]) <= 65535), "invalid_issuer")
    require(p["dashboardOrigin"] != p["clientOrigin"], "identical_origins")
    check_origin(p["dashboardOrigin"])
    check_origin(p["clientOrigin"])
    suffix = "/.well-known/jwks.json"
    require(p["jwksURL"] == p["issuer"] + suffix, "jwks_path")
    check_origin(p["jwksURL"][:-len(suffix)])
    trust = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    pem = read_file(p["caFile"], 1 << 20, public=True)
    require("PRIVATE KEY" not in pem, "invalid_ca")
    trust.load_verify_locations(cadata=pem)
    require(trust.cert_store_stats()["x509_ca"] > 0, "invalid_ca")
