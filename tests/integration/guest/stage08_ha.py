# stage08_ha.py|tests/integration/guest/stage08_ha.py|rev 4.0.0

"""Exercise live peers and independently stoppable native HA components in QEMU."""

import argparse
import base64
import contextlib
import errno
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import time
import traceback

import stage05_management as management
import stage06_edge as edge
import stage06_peer as peer
from stage01 import GuestHTTP, LabError, authenticate, checked_command, create_setup_key, emit, require_guest
from stage04_signal import assert_role, put, stop_unit

SIGNAL_SERVICE = "netbranch-stage08-signal"
SIGNAL_PORT = 19654
SIGNAL_METRICS_PORT = 19655
SIGNAL_LEASE_SECONDS = 12
HEALTHY_SECONDS = 90
ROLES = ("left", "right")
DELEGATED_ACTIONS = {
    "prepare", "stun", "peer-enroll", "peer-transport-key", "peer-state",
    "peer-path", "peer-reconnect", "peer-relay", "peer-stop", "auth-evidence",
}


def loaded(path):
    cfg = edge.load(path)
    used = {cfg[name] for name in edge.PORTS}
    if used.intersection((SIGNAL_PORT, SIGNAL_METRICS_PORT)):
        raise LabError("the standalone Signal ports overlap an existing lab port")
    cfg["signal"] = edge.artifact(cfg, "fresh native Signal", "bin/netbranch-signal")
    return cfg


def readiness(cfg, role):
    return GuestHTTP(f"http://{cfg[role]}:{SIGNAL_PORT}").call("/health/signal-ha")[0]


def start_signal(cfg, role):
    pki = cfg["credentials"] / "pki"
    der = checked_command(["openssl", "pkey", "-in", str(pki / "issuer.pem"),
                           "-pubout", "-outform", "DER"], "read disposable Signal issuer public key", timeout=8)
    if len(der) != 44 or not der.startswith(bytes.fromhex("302a300506032b6570032100")):
        raise LabError("the disposable Signal issuer is not Ed25519")
    public = base64.b64encode(der[12:]).decode("ascii")
    password = put(edge.WORK / "soak-signal-redis", cfg["secrets"]["redis"] + "\n")
    envelope = put(edge.WORK / "soak-signal-envelope", (pki / "signal-envelope").read_text(encoding="ascii"))
    profile = put(edge.WORK / "soak-signal.yml", json.dumps({
        "redisAddress": f"{cfg['left']}:{cfg['redis_port']}", "redisUsername": "stage05",
        "redisPasswordFile": str(password), "namespace": "stage08-signal", "instanceID": role,
        "leaseTTL": f"{SIGNAL_LEASE_SECONDS}s", "timeout": "1s", "signingKeyFile": str(envelope),
    }))
    host = put(edge.WORK / "soak-signal.bind", cfg[role] + "\n")
    management.unit(SIGNAL_SERVICE, [cfg["signal"], "run", "--signal-ha-config", profile,
                                    "--listen-host-file", str(host), "--metrics-host-file", str(host),
                                    "--port", str(SIGNAL_PORT), "--metrics-port", str(SIGNAL_METRICS_PORT),
                                    "--peer-auth-public-keys", public, "--peer-auth-required",
                                    "--peer-auth-hostnames", edge.HOSTNAME, "--log-file", "console",
                                    "--log-level", "warn"])
    management.retry(lambda: readiness(cfg, role) == 204, f"{role} standalone Signal did not become ready", seconds=22)


def start_management(cfg, role):
    command = edge.paired_config(cfg, role)
    path = Path(command[-1])
    profile = json.loads(path.read_text(encoding="utf-8"))
    profile["server"].pop("signalHAConfigFile")
    profile["server"]["signalUri"] = cfg["origin"]
    put(path, json.dumps(profile))
    management.unit(management.MANAGEMENT, command)
    direct = GuestHTTP(management.base(cfg, role))
    management.retry(lambda: type(direct.json("/api/instance", "soak Management readiness").get("setup_required")) is bool,
                     f"{role} Management did not become ready", seconds=65)


def start_services(cfg, role):
    start_signal(cfg, role)
    start_management(cfg, role)


def front_profile(cfg):
    profile = edge.edge_profile(cfg)
    profile["standalone"] = {
        "management": profile.pop("combined"),
        "signal": [f"{cfg[role]}:{SIGNAL_PORT}" for role in ROLES],
        "relay": profile.pop("relay"),
    }
    return profile


def restart_edge(cfg):
    profile = edge.WORK / "traefik" / "traefik.yml"
    management.unit(edge.EDGESVC, [edge.INSTALL / "traefik", f"--configFile={profile}"], user=edge.EDGEUSER)
    management.retry(lambda: GuestHTTP(f"http://127.0.0.1:{cfg['edge_readiness_port']}").call("/ping")[0] == 200,
                     "Traefik readiness did not return after restart", seconds=25)


def kill_management():
    checked_command(["systemctl", "kill", "--signal=SIGKILL", "--kill-whom=main", management.MANAGEMENT],
                    "kill the occupied fixture Management process and its workers", timeout=10)


def remote_control(cfg, action):
    assert_role(cfg, "right")
    if action in DELEGATED_ACTIONS:
        return edge.remote_control(cfg, action)
    result = None
    if action == "services-start":
        start_services(cfg, "right")
    elif action == "services-stop":
        stop_unit(management.MANAGEMENT)
        stop_unit(SIGNAL_SERVICE)
    elif action == "management-kill":
        kill_management()
    elif action == "management-start":
        start_management(cfg, "right")
    elif action == "signal-stop":
        stop_unit(SIGNAL_SERVICE)
    elif action == "signal-start":
        start_signal(cfg, "right")
    elif action == "peer-snapshot":
        result = peer.peer_state(cfg)
    elif action == "peer-denied":
        data = edge.read_command()
        if data.keys() != {"destination"} or ipaddress.ip_address(data["destination"]) not in peer.OVERLAY:
            raise LabError("peer denial probe must target the enrolled overlay")
        result = management.denied_ping(peer.NAMESPACE, data["destination"])
    elif action == "cleanup":
        try:
            peer.cleanup(cfg, "right")
        finally:
            stop_unit(management.MANAGEMENT)
            stop_unit(SIGNAL_SERVICE)
    else:
        raise LabError("unknown restricted native soak action")
    print(json.dumps({"fixture_action": action, "data": result}), flush=True)


def signal_sessions(cfg, role):
    endpoint = GuestHTTP(f"http://{cfg[role]}:{SIGNAL_METRICS_PORT}")
    code, _, payload = endpoint.call("/metrics")
    if code != 200:
        raise LabError("live Signal metrics endpoint refused verification")
    values = re.findall(rb"^(?:signal_)?active_peers(?:_ratio)?(?:\{[^\r\n]*\})?\s+([0-9.eE+\-]+)",
                        payload, re.MULTILINE)
    return sum(int(float(value)) for value in values)


def listener_down(host, port):
    with socket.socket() as client:
        client.settimeout(2)
        return client.connect_ex((host, port)) == errno.ECONNREFUSED


def balance_signal(cfg, addresses):
    for role in ("right", "left", "right", "left"):
        try:
            return management.retry(lambda: all(signal_sessions(cfg, side) >= 1 for side in ROLES),
                                    "both independent Signal sessions were not observed", seconds=5)
        except LabError:
            pass
        state = (edge.safe_remote(cfg, "peer-reconnect", {"force_relay": False}) if role == "right"
                 else peer.reconnect(cfg, role, force_relay=False))
        if state["address"] != addresses[role]:
            raise LabError("exercising native Signal distribution changed a peer identity")
    return management.retry(lambda: all(signal_sessions(cfg, role) >= 1 for role in ROLES),
                            "native Signal edge did not distribute both live streams", seconds=20)


def require_peers(cfg, addresses, transport):
    left = peer.ready_state(cfg)["address"]
    right = edge.safe_remote(cfg, "peer-state")["address"]
    if {"left": left, "right": right} != addresses:
        raise LabError("a recovered peer changed its enrolled overlay identity")
    edge.exercise_paths(cfg, left, right, transport)
    if transport == "Relayed":
        return management.retry(lambda: edge.relay_websocket_pair(cfg),
                                "the dedicated Relay did not retain two authenticated WebSocket peers", seconds=20)
    return None


def enroll(cfg, http, credential):
    keys = {role: create_setup_key(http, credential, f"stage08-{role}") for role in ROLES}
    peer.bring_up(cfg, "left", keys["left"])
    addresses = {"left": peer.ready_state(cfg)["address"],
                 "right": edge.safe_remote(cfg, "peer-enroll", {"key": keys["right"]})["address"]}
    if len(set(addresses.values())) != 2:
        raise LabError("the two native clients did not receive independent identities")
    edge.distribute_streams(cfg, addresses["left"], addresses["right"])
    balance_signal(cfg, addresses)
    require_peers(cfg, addresses, "P2P")
    emit("stage08_real_peer_http2_and_direct_traffic", "PASS", independent_guests=True,
         native_signal_both_replicas=True, bidirectional=True)
    return addresses, list(keys.values())


def healthy_soak(cfg, addresses):
    start = time.monotonic()
    checks = 0
    while time.monotonic() - start < HEALTHY_SECONDS:
        require_peers(cfg, addresses, "Relayed")
        checks += 1
        time.sleep(5)
    emit("stage08_steady_authenticated_relay_workload", "PASS",
         elapsed_seconds=round(time.monotonic() - start, 3), bidirectional_samples=checks)


def occupied(cfg, sample):
    counts = {role: sample(cfg, role) for role in ROLES}
    failed, survivor = ("right", "left") if counts["right"] else ("left", "right")
    if not counts[failed]:
        raise LabError("controlled outage requires an occupied service")
    return failed, survivor, counts[failed]


def management_fault(cfg, addresses, credential):
    failed, survivor, affected = occupied(cfg, edge.active_streams)
    start = time.monotonic()
    if failed == "right":
        edge.safe_remote(cfg, "management-kill")
    else:
        kill_management()
    management.retry(lambda: listener_down(cfg[failed], cfg["management_port"]),
                     "the occupied Management listener did not close", seconds=12)
    management.retry(lambda: edge.active_streams(cfg, survivor) >= 2,
                     "the surviving Management replica did not accept both existing sessions", seconds=80)
    require_peers(cfg, addresses, "Relayed")
    emit("stage08_management_process_and_worker_loss", "PASS", failed_replica=failed, affected_streams=affected,
         survivor=survivor, elapsed_seconds=round(time.monotonic() - start, 3))

    if failed == "right":
        edge.safe_remote(cfg, "management-start")
    else:
        start_management(cfg, "left")
    writer = GuestHTTP(management.base(cfg, failed))
    management.set_default_policy(writer, credential, enabled=False)
    try:
        def denied():
            return (management.denied_ping(peer.NAMESPACE, addresses["right"]) and
                    edge.safe_remote(cfg, "peer-denied", {"destination": addresses["left"]}))

        management.retry(denied, "cross-replica policy write did not deny live peer traffic", seconds=40)
    finally:
        management.set_default_policy(writer, credential, enabled=True)
    require_peers(cfg, addresses, "Relayed")
    emit("stage08_post_failover_durable_policy_projection", "PASS", authenticated_write_on_restarted_replica=True,
         both_live_peers_denied_then_allowed=True)


def signal_fault(cfg, addresses):
    failed, survivor, affected = occupied(cfg, signal_sessions)
    start = time.monotonic()
    if failed == "right":
        edge.safe_remote(cfg, "signal-stop")
    else:
        stop_unit(SIGNAL_SERVICE)
    management.retry(lambda: listener_down(cfg[failed], SIGNAL_PORT),
                     "the occupied Signal listener did not close", seconds=12)
    management.retry(lambda: signal_sessions(cfg, survivor) >= 2,
                     "both native Signal sessions did not converge on the survivor", seconds=80)
    require_peers(cfg, addresses, "Relayed")
    emit("stage08_independent_signal_replica_loss", "PASS", failed_replica=failed, affected_streams=affected,
         survivor=survivor, elapsed_seconds=round(time.monotonic() - start, 3))
    if failed == "right":
        edge.safe_remote(cfg, "signal-start")
    else:
        start_signal(cfg, "left")


def current_peer_maps(cfg, addresses, present):
    states = {"left": peer.peer_state(cfg), "right": edge.safe_remote(cfg, "peer-snapshot")}
    for role, other in (("left", "right"), ("right", "left")):
        state = states[role]
        member = any(value["address"] == addresses[other] for value in state["peers"])
        if not state["management"] or member is not present:
            return False
    return True


def redis_fault(cfg, addresses, credential):
    start = time.monotonic()
    stop_unit(management.REDIS_SERVICE)
    management.retry(lambda: all(readiness(cfg, role) == 503 for role in ROLES),
                     "native Signal readiness did not reflect Redis loss", seconds=22)
    writer_role = min(ROLES, key=lambda role: edge.active_streams(cfg, role))
    writer = GuestHTTP(management.base(cfg, writer_role))
    management.set_default_policy(writer, credential, enabled=False)
    try:
        management.retry(lambda: current_peer_maps(cfg, addresses, present=False),
                         "live Management maps did not reconcile the deny without Redis wake hints", seconds=35)
    finally:
        management.set_default_policy(writer, credential, enabled=True)
    management.retry(lambda: current_peer_maps(cfg, addresses, present=True),
                     "live Management maps did not reconcile the allow without Redis wake hints", seconds=35)
    emit("stage08_live_maps_reconcile_without_redis_wake", "PASS", both_live_management_peers=True,
         deny_and_allow_observed=True)
    management.retry(lambda: all(signal_sessions(cfg, role) == 0 for role in ROLES),
                     "existing Signal streams survived their Redis lease", seconds=SIGNAL_LEASE_SECONDS + 18)
    expired = time.monotonic()
    management.start_redis(cfg)
    management.retry(lambda: all(readiness(cfg, role) == 204 for role in ROLES),
                     "both native Signal subscriptions did not recover with Redis", seconds=32)
    management.retry(lambda: sum(signal_sessions(cfg, role) for role in ROLES) >= 2,
                     "the two Signal peers did not resume after Redis restore", seconds=85)
    require_peers(cfg, addresses, "Relayed")
    emit("stage08_redis_loss_expires_signal_leases_and_recovers", "PASS", lease_expiration_seconds=round(expired - start, 3),
         elapsed_seconds=round(time.monotonic() - start, 3), persisted_redis_authority=True)


def pg_fault(cfg, http, addresses, credential):
    marker = "stage08-write-must-refuse-during-pg-loss"
    enrollment = {"name": marker, "type": "one-off", "expires_in": 600, "usage_limit": 1, "auto_groups": []}
    start = time.monotonic()
    stop_unit(management.PG_SERVICE)
    management.retry(lambda: listener_down(cfg["left"], cfg["pg_port"]),
                     "the common PostgreSQL socket did not close", seconds=15)
    rejected = {}
    for role in ROLES:
        direct = GuestHTTP(management.base(cfg, role))
        try:
            code, _, _ = direct.call("/api/setup-keys", enrollment, token=credential)
        except (OSError, TimeoutError):
            code = "unavailable"
        if isinstance(code, int) and not 400 <= code < 600:
            raise LabError("a normal Management write succeeded while PostgreSQL was down")
        rejected[role] = code
    management.start_pg(cfg)
    management.retry(lambda: all(GuestHTTP(management.base(cfg, role)).call("/api/setup-keys", token=credential)[0] == 200
                                 for role in ROLES), "both authenticated Management replicas did not recover after PostgreSQL",
                     seconds=40)
    direct_ready = time.monotonic()
    # The edge re-admits backends only after its next active health probe.
    def public_inventory():
        code, _, payload = http.call("/api/setup-keys", token=credential)
        return payload if code == 200 else None

    names = json.loads(management.retry(public_inventory,
                                        "the TLS edge did not re-admit authenticated Management after PostgreSQL", seconds=24))
    edge_ready = time.monotonic()
    if any(record["name"] == marker for record in names):
        raise LabError("a refused write became visible after PostgreSQL restart")
    created = set()
    for role in ROLES:
        direct = GuestHTTP(management.base(cfg, role))
        recovered = direct.json("/api/setup-keys", "accepted replay after PostgreSQL recovery", enrollment, token=credential)
        if not recovered.get("id") or recovered.get("name") != marker:
            raise LabError("the same write did not succeed after PostgreSQL recovery")
        created.add(recovered["id"])
    inventory = http.json("/api/setup-keys", "stored writes after PostgreSQL recovery", token=credential)
    if len(created) != len(ROLES) or not created.issubset({record["id"] for record in inventory}):
        raise LabError("the accepted writes were not visible through the recovered inventory")
    if management.sql(cfg, "SHOW server_version_num;") != "170011":
        raise LabError("unexpected native PostgreSQL after restart")
    require_peers(cfg, addresses, "Relayed")
    emit("stage08_postgres_loss_refuses_writes_and_recovers", "PASS", write_status=rejected,
         no_partial_write=True, direct_ready_seconds=round(direct_ready - start, 3),
         edge_ready_seconds=round(edge_ready - start, 3), elapsed_seconds=round(time.monotonic() - start, 3))


def ordered_restart(cfg, http, discovery, callback, email, password, owner, addresses):
    start = time.monotonic()
    stop_unit(edge.EDGESVC)
    management.retry(lambda: listener_down(cfg["left"], cfg["edge_port"]), "the public TLS listener did not close",
                     seconds=15)
    for role in ROLES:
        if readiness(cfg, role) != 204 or GuestHTTP(management.base(cfg, role)).call("/api/instance")[0] != 200:
            raise LabError("losing the edge unexpectedly stopped a private control service")
    emit("stage08_edge_loss_keeps_private_control_ready", "PASS", isolated_public_edge=True)

    edge.safe_remote(cfg, "services-stop")
    stop_unit(management.MANAGEMENT)
    stop_unit(SIGNAL_SERVICE)
    stop_unit(management.REDIS_SERVICE)
    stop_unit(management.PG_SERVICE)
    management.start_pg(cfg)
    management.start_redis(cfg)
    start_services(cfg, "left")
    edge.safe_remote(cfg, "services-start")
    restart_edge(cfg)
    edge.public_ready(cfg, http)
    public_ready = time.monotonic()
    require_peers(cfg, addresses, "Relayed")
    credential = authenticate(http, discovery, callback, email, password)
    edge.validate_fresh_account(cfg, http, owner, credential, "ordered_native_restart")
    emit("stage08_native_dependency_restart_order_and_reconvergence", "PASS",
         order=["postgres", "redis", "signal-and-management", "traefik", "peers"],
         edge_ready_seconds=round(public_ready - start, 3),
         elapsed_seconds=round(time.monotonic() - start, 3))
    return credential


def h2_closed_streams():
    rows = edge.edge_records()[1]
    return {kind: sum(row.get("RouterName", "").startswith(kind + "-grpc@") and
                      row.get("RequestProtocol") == "HTTP/2.0" for row in rows) for kind in ("management", "signal")}


def verify_logs(cfg, canaries):
    counts = h2_closed_streams()
    stop_unit(peer.SERVICE)
    edge.safe_remote(cfg, "peer-stop")

    def native_h2():
        latest = h2_closed_streams()
        return latest if all(latest[kind] >= counts[kind] + 2 for kind in counts) else None

    closed = management.retry(native_h2, "native Traefik did not retain two closed peer HTTP/2 streams per service",
                              seconds=22)
    journal, records = edge.edge_records()
    allowed = {"RouterName", "ServiceName", "ServiceAddr", "RequestProtocol", "DownstreamStatus", "level", "time", "msg"}
    if not records or any(set(row) - allowed or row.get("msg", "") for row in records):
        raise LabError("the native ingress log did not preserve its documented field allowlist")
    if any(canary in journal for canary in canaries):
        raise LabError("the native ingress log disclosed a fixture credential")
    emit("stage08_actual_peer_http2_and_redacted_ingress", "PASS",
         closed_management_streams=closed["management"] - counts["management"],
         closed_signal_streams=closed["signal"] - counts["signal"])


def cleanup(cfg):
    try:
        edge.safe_remote(cfg, "cleanup")
    finally:
        with contextlib.ExitStack() as stack:
            for unit in (management.PG_SERVICE, management.REDIS_SERVICE, SIGNAL_SERVICE, management.MANAGEMENT,
                         edge.RELAYSVC, edge.EDGESVC):
                stack.callback(stop_unit, unit)
            stack.callback(peer.cleanup, cfg, "left")


def qualify(cfg):
    assert_role(cfg, "left")
    start = time.monotonic()
    try:
        edge.configure_ca(cfg)
        peer.prepare(cfg, "left")
        edge.safe_remote(cfg, "prepare")
        management.prepare_pg(cfg)
        management.start_redis(cfg)
        identity = edge.setup_proxy_identity()
        edge.start_relay(cfg)
        start_services(cfg, "left")
        edge.safe_remote(cfg, "services-start")
        edge.start_edge(cfg, identity, front_profile(cfg))
        http, discovery, callback, email, password, owner, credential, canary, rejected = edge.front_door(cfg)
        if not edge.safe_remote(cfg, "stun"):
            raise LabError("native private STUN Binding did not return the right guest's mapped address")
        emit("stage08_native_stun_and_oidc_front_door", "PASS")
        edge.verify_transport_keys(cfg)
        addresses, issued = enroll(cfg, http, credential)
        peer.relay_only(cfg, "left")
        edge.safe_remote(cfg, "peer-relay")
        websocket = require_peers(cfg, addresses, "Relayed")
        emit("stage08_forced_authenticated_websocket_relay", "PASS", active_peers=websocket, bidirectional=True)
        healthy_soak(cfg, addresses)
        management_fault(cfg, addresses, credential)
        signal_fault(cfg, addresses)
        redis_fault(cfg, addresses, credential)
        pg_fault(cfg, http, addresses, credential)
        recovered = ordered_restart(cfg, http, discovery, callback, email, password, owner, addresses)
        verify_logs(cfg, [password, rejected, credential, recovered, canary, *issued, *cfg["secrets"].values()])
    finally:
        cleanup(cfg)
    emit("stage08_native_ha_soak", "PASS", elapsed_seconds=round(time.monotonic() - start, 3))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default=Path("edge-lab.json"), type=Path)
    parser.add_argument("action", choices=("qualify", "remote-control"))
    parser.add_argument("argument", nargs="?")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        require_guest()
        cfg = loaded(args.config)
        if args.action == "remote-control":
            remote_control(cfg, args.argument)
        else:
            qualify(cfg)
    except LabError as exc:
        emit("stage08_ha_fixture", "FAIL", reason=str(exc))
        return 1
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        locations = [f"{Path(frame.filename).name}:{frame.lineno}" for frame in traceback.extract_tb(exc.__traceback__)
                     if Path(frame.filename).name in {"stage08_ha.py", "stage06_edge.py", "stage06_peer.py"}]
        emit("stage08_ha_fixture", "FAIL", reason=type(exc).__name__, locations=locations[-4:])
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
