# tests/integration/guest/stage02.py | rev 1.0.0

import argparse
import base64
import hashlib
import json
import os
import secrets
import subprocess
import tempfile
import time
from pathlib import Path
from urllib import parse

from mesh import GUEST_BRIDGE, peer_network, round_trip
from stage01 import (
    GuestHTTP,
    LabError,
    authenticate,
    bootstrap_owner,
    combined_server,
    create_setup_key,
    emit,
    enroll_client,
    load_smoke_config,
    require_guest,
    require_tun,
)


CLIENT = "netbranch-cli"


def smoke(work, configuration):
    raise LabError("pre-cutover identity scenario retired; use the revision acceptance fixtures")


def traffic(work, configuration):
    settings = load_smoke_config(configuration, extra_binaries=("legacy_client",))
    require_tun()
    with peer_network() as namespaces, combined_server(work, configuration, settings, host=GUEST_BRIDGE) as (
        http, discovery, callback,
    ):
        _, _, _, token = bootstrap_owner(http, discovery, callback, "stage02-traffic")
        round_trip(work, namespaces, (settings["client"], settings["legacy_client"]), http, token, "P2P")
        round_trip(work, namespaces, (settings["client"], settings["client"]), http, token, "Relayed")


def peer_identity(http, token, address):
    peers = http.json("/api/peers", "persisted peer lookup", token=token)
    matches = [peer for peer in peers if peer.get("ip") == address and peer.get("id")]
    if len(matches) != 1:
        raise LabError("the enrolled address did not resolve to exactly one persisted peer")
    return matches[0]["id"]


def upgrade(work, configuration):
    settings = load_smoke_config(configuration, extra_binaries=("legacy_client", "legacy_server"))
    require_tun()
    old_settings = {**settings, "server": settings["legacy_server"]}
    peer = work / "persisted-peer"
    peer.mkdir(mode=0o700)
    hostname = "stage02-persisted"
    with combined_server(work, configuration, old_settings) as (http, discovery, callback):
        email, password, owner_id, token = bootstrap_owner(http, discovery, callback, "stage02-upgrade")
        setup_key = create_setup_key(http, token, hostname)
        address, public_key = enroll_client(peer, settings["legacy_client"], http.base, setup_key, token, http,
                                           scenario="legacy_sqlite_seed", hostname=hostname)
        peer_id = peer_identity(http, token, address)
    with combined_server(work, configuration, settings, reuse_state=True) as (http, discovery, callback):
        token = authenticate(http, discovery, callback, email, password)
        if http.json("/api/users/current", "upgraded owner lookup", token=token).get("id") != owner_id:
            raise LabError("the upgrade did not preserve the legacy owner identity")
        if peer_identity(http, token, address) != peer_id:
            raise LabError("the upgrade did not preserve the legacy persisted peer identity")
        new_address, new_public_key = enroll_client(peer, settings["client"], http.base, None, token, http,
                                                   scenario="upgraded_client_reconnect", hostname=hostname)
        if not public_key or new_address != address or new_public_key != public_key:
            raise LabError("the upgraded client did not retain its WireGuard identity and overlay address")
        emit("legacy_to_upstream_sqlite_upgrade", "PASS", retained_owner=True, retained_peer=True,
             retained_wireguard_key=True, retained_address=True)


def main():
    parser = argparse.ArgumentParser(description="Verify upstream NetBranch in the native QEMU lab")
    cases = {"smoke": smoke, "traffic": traffic, "upgrade": upgrade}
    parser.add_argument("case", choices=cases)
    parser.add_argument("--config", required=True, type=Path)
    args = parser.parse_args()
    try:
        require_guest()
        os.umask(0o077)
        with tempfile.TemporaryDirectory(prefix="nb-v0851-", dir="/run") as work:
            cases[args.case](Path(work), args.config)
        emit("temporary_state_cleanup", "PASS")
    except LabError as exc:
        emit(args.case, "FAIL", reason=str(exc))
        return 1
    except (OSError, ValueError, KeyError, IndexError, AttributeError, TypeError, subprocess.SubprocessError) as exc:
        emit(args.case, "FAIL", reason=f"fixture error ({type(exc).__name__})")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit("This pre-cutover identity suite is retired. Use the revision acceptance fixtures.")
