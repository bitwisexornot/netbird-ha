# convert_identity.py|infrastructure_files/native/convert_identity.py|rev 4.0.0

"""Plan an offline identity migration. Never emit a copy of a service configuration."""

import argparse
import base64
import ipaddress
import json
import os
from pathlib import Path
import re
import ssl
import stat
import sys
from urllib.parse import urlsplit

import yaml


COMBINED = frozenset("""
listenAddress metricsPort healthcheckAddress logLevel logFile tls exposedAddress stunPorts
authSecret dataDir stuns relays signalUri turnConfigFile signalHAConfigFile disableAnonymousMetrics
disableGeoliteUpdate auth authStore identity store cacheRedisURLFile managementHAConfigFile deploymentFile
activityStore accessLogStore reverseProxy supportedSyncMessageVersions
perAccountSupportedSyncMessageVersions agentNetwork peerAuth
""".split())
STANDALONE = frozenset("""
Stuns TURNConfig Relay Signal TURNConfigFile PeerAuth Datadir DataStoreEncryptionKey ListenAddress
HttpConfig Identity StoreConfig CacheRedisURLFile ManagementHAConfigFile DeploymentFile ReverseProxy AgentNetwork
DisableDefaultPolicy HighestSupportedSyncMessageVersion PerAccountHighestSupportedSyncMessageVersion
""".split())
RETIRED = ("EmbeddedIdP", "IdpManagerConfig", "DeviceAuthorizationFlow", "PKCEAuthorizationFlow")
HTTP_RETIRED = ("AuthClientID", "AuthAudience", "CLIAuthAudience", "AuthIssuer", "AuthUserIDClaim",
                "AuthKeysLocation", "OIDCConfigEndpoint", "IdpSignKeyRefreshEnabled",
                "ExtraAuthAudience", "AuthCallbackURL")
PROFILE = {"version", "issuer", "jwksURL", "caFile", "dashboardOrigin", "clientOrigin", "tenant",
           "refreshSeconds", "maxStaleSeconds", "peerLeaseSeconds"}
MANUAL = ["generation_two_deployment_and_listener", "owner_and_principal_bindings", "group_provenance_and_withdrawals",
          "credentials_and_session_retirement", "cluster_fingerprint_transition",
          "service_validation_and_live_trust"]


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
    # This converter runs in isolated mode. Match the service preparer's
    # paired issuer grammar without importing from the working directory.
    require(type(p["issuer"]) is str and len(p["issuer"]) <= 128, "invalid_issuer")
    issuer = re.fullmatch(r"https://(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}"
                          r"(?::([1-9][0-9]{0,4}))?", p["issuer"])
    require(issuer and (issuer[1] is None or int(issuer[1]) <= 65535), "invalid_issuer")
    require(p["dashboardOrigin"] != p["clientOrigin"], "identical_origins")
    check_origin(p["dashboardOrigin"])
    check_origin(p["clientOrigin"])
    suffix = "/.well-known/jwks.json"
    require(type(p["jwksURL"]) is str and p["jwksURL"].endswith(suffix), "jwks_path")
    check_origin(p["jwksURL"][:-len(suffix)])
    trust = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    pem = read_file(p["caFile"], 1 << 20, public=True)
    require("PRIVATE KEY" not in pem, "invalid_ca")
    trust.load_verify_locations(cadata=pem)
    require(trust.cert_store_stats()["x509_ca"] > 0, "invalid_ca")


def check_ha(value):
    require(value, "management_ha_required")
    ha = document(value, 16 << 10)
    required = {"clusterID", "postgresDSNFile", "eventPostgresDSNFile", "redisURLFile"}
    optional = {"accessLogPostgresDSNFile", "networkMapPrimaryDSNFile", "networkMapReplicaDSNFile", "mcpConfigFile"}
    require(required <= ha.keys() <= required | optional and
            re.fullmatch("[a-z0-9][a-z0-9._-]{0,63}", ha["clusterID"]), "ha_fields")
    if "mcpConfigFile" in ha:
        path(ha["mcpConfigFile"])
        require(all(ha["mcpConfigFile"] != ref for key, ref in ha.items() if key != "mcpConfigFile"),
                "distinct_listener_reference")
    for field in ha.keys() - {"clusterID"}:
        if field in required or ha[field]:
            path(ha[field])
    require(ha["postgresDSNFile"] != ha["eventPostgresDSNFile"], "distinct_postgres_references")


def plan(kind, source, identity, requested_ha):
    check_profile(identity)
    removed = []
    if kind == "combined":
        require(source.keys() == {"server"} and type(source["server"]) is dict, "combined_root")
        target, prefix = source["server"], "/server/"
        require(target.keys() <= COMBINED, "unknown_combined_field")
        removed.extend(prefix + k for k in ("auth", "authStore") if k in target)
        ident, ha = "identity", "managementHAConfigFile"
        engine = target.get("store", {}).get("engine")
        key = target.get("store", {}).get("encryptionKey")
        require(not target.get("cacheRedisURLFile"), "conflicting_redis_reference")
        for store in ("store", "activityStore", "accessLogStore"):
            fields = target.get(store, {})
            require(not fields.get("dsn") and not fields.get("file") and
                    fields.get("engine", "postgres") == "postgres", "review_store_locations")
    else:
        target, prefix = source, "/"
        require(target.keys() <= STANDALONE.union(RETIRED), "unknown_standalone_field")
        removed.extend(prefix + k for k in RETIRED if k in target)
        http = target.get("HttpConfig") or {}
        require(type(http) is dict and http.keys() <=
                {"LetsEncryptDomain", "CertFile", "CertKey"}.union(HTTP_RETIRED), "unknown_http_field")
        removed.extend("/HttpConfig/" + k for k in HTTP_RETIRED if k in http)
        ident, ha = "Identity", "ManagementHAConfigFile"
        engine = target.get("StoreConfig", {}).get("Engine")
        key = target.get("DataStoreEncryptionKey")
        require(not target.get("CacheRedisURLFile"), "conflicting_redis_reference")
    require(engine == "postgres", "postgres_migration_required")
    require(type(key) is str and len(base64.b64decode(key, validate=True)) == 32,
            "review_datastore_key")
    existing_ha = target.get(ha)
    require(not requested_ha or not existing_ha or requested_ha == existing_ha, "ha_reference_conflict")
    selected = requested_ha or existing_ha
    check_ha(selected)
    sidecar = "deploymentFile" if kind == "combined" else "DeploymentFile"
    if sidecar in target:
        path(target[sidecar])
        require(target[sidecar] not in (selected, identity["caFile"]), "deployment_reference_conflict")

    if ident in target:
        check_profile(target[ident])
        require(not removed and target[ident] == identity, "identity_conflict")
    ops = [{"op": "remove", "path": k} for k in removed]
    if not existing_ha:
        ops.append({"op": "add", "path": prefix + ha, "value": selected})
    if ident not in target:
        ops.append({"op": "add", "path": prefix + ident, "value": identity})
    return ops


def save_candidate(filename, operations):
    p = path(filename)
    require(p.parent.resolve(strict=True) == p.parent, "unsafe_destination")
    parent = os.open(p.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(parent)
        require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700,
                "private_output_directory_required")
        fd = os.open(p.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                os.fchmod(fd, 0o600)
                json.dump(operations, f, indent=2, allow_nan=False)
                f.write("\n")
                f.flush()
                os.fsync(fd)
            os.fsync(parent)
        except Exception:
            os.unlink(p.name, dir_fd=parent)
            raise
    finally:
        os.close(parent)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--kind", choices=("combined", "standalone"), required=True)
    parser.add_argument("--config", required=True)
    parser.add_argument("--profile", required=True, help="approved identity object in JSON or YAML")
    parser.add_argument("--management-ha", help="protected HA file when absent in the old input")
    parser.add_argument("--candidate", help="new private JSON Patch file, never applied by this tool")
    args = parser.parse_args()
    report = {"configuration": args.kind, "automaticMappings": False,
              "manualReview": MANUAL, "candidateWritten": False, "activationApproved": False}
    try:
        old = document(args.config, 1 << 20, json_only=args.kind == "standalone")
        profile = document(args.profile, 32 << 10)
        ops = plan(args.kind, old, profile, args.management_ha)
        report["changes"] = [{"op": item["op"], "path": item["path"]} for item in ops]
        if args.candidate:
            save_candidate(args.candidate, ops)
            report["candidateWritten"] = True
    except Blocked as e:
        report["blocked"] = str(e)
    except FileExistsError:
        report["blocked"] = "destination_exists"
    except (OSError, ArithmeticError, UnicodeError, ValueError, TypeError, AttributeError,
            RecursionError, yaml.YAMLError):
        # Parser and file exceptions can include inputs, credentials or paths.
        report["blocked"] = "invalid_or_unavailable_input_or_output"
    print(json.dumps(report, sort_keys=True))
    return 2 if "blocked" in report else 0


if __name__ == "__main__":
    sys.exit(main())
