# tests/integration/guest/stage02.py | rev 1.0.0
# Copyright 2024-2027 Brian Verre, All Rights Reserved.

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
    DexPage,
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


CLIENT = "netbird-cli"
DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"


def verify_device_in_browser(browser, verification_url, user_code, email, password):
    target = browser.local_url(verification_url)
    body = None
    submitted = set()
    responses = {"user_code": user_code, "login": email, "password": password}
    for _ in range(10):
        status, location, page = browser.call(target, body=body, form=True)
        body = None
        if status in (301, 302, 303) and location:
            target = browser.local_url(location, target)
            continue
        if status != 200:
            raise LabError(f"device browser flow returned HTTP {status}")
        if parse.urlsplit(target).path.endswith("/device/callback") or b"Return to your device" in page:
            return
        browser_page = DexPage(page)
        for action, fields in browser_page.forms:
            supplied = fields.keys() & responses.keys()
            if supplied and not supplied & submitted:
                target = browser.local_url(action, target)
                body = {**fields, **{name: responses[name] for name in supplied}}
                submitted.update(supplied)
                break
        else:
            local_links = [link for link in browser_page.links if parse.urlsplit(link).path.endswith("/local")]
            if len(local_links) == 1 and "login" not in submitted:
                target = browser.local_url(local_links[0], target)
            else:
                raise LabError("device browser flow failed to advance through its local verification and login forms")
    raise LabError("device browser flow exceeded its redirect limit")


def device_oauth(http, discovery, email, password, owner_id):
    endpoint = discovery.get("device_authorization_endpoint")
    if not isinstance(endpoint, str) or not endpoint:
        raise LabError("OIDC discovery omitted the configured device authorization endpoint")
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    response = http.json(endpoint, "device authorization", {
        "client_id": CLIENT, "scope": "openid profile email", "code_challenge": challenge,
        "code_challenge_method": "S256",
    }, form=True)
    required = ("device_code", "user_code", "verification_uri_complete", "interval")
    if any(not response.get(name) for name in required):
        raise LabError("device authorization did not return the required verification and polling fields")
    token_request = {
        "grant_type": DEVICE_GRANT, "client_id": CLIENT, "device_code": response["device_code"],
        "code_verifier": verifier,
    }
    status, _, payload = http.call(discovery["token_endpoint"], body=token_request, form=True)
    if status != 400 or json.loads(payload).get("error") != "authorization_pending":
        raise LabError("the device token endpoint did not require user authorization")

    browser = GuestHTTP(http.base)
    verify_device_in_browser(browser, response["verification_uri_complete"], response["user_code"], email, password)
    token = poll_device_token(http, discovery["token_endpoint"], token_request, response["interval"])
    identity = http.json("/api/users/current", "device-authenticated owner API", token=token)
    if identity.get("id") != owner_id:
        raise LabError("the device-issued token did not authorize the expected owner")
    emit("oauth_device_authorization", "PASS", prior_authorization_required=True, authorized_identity=True)


def poll_device_token(http, endpoint, request, interval):
    if type(interval) is not int or not 1 <= interval <= 15:
        raise LabError("the device authorization response produced an unusable polling interval")
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        time.sleep(interval)
        status, _, payload = http.call(endpoint, body=request, form=True)
        data = json.loads(payload)
        if status == 200 and isinstance(data.get("id_token"), str) and data["id_token"]:
            return data["id_token"]
        if status == 400 and data.get("error") == "slow_down":
            interval += 5
        elif status != 400 or data.get("error") != "authorization_pending":
            raise LabError(f"device token exchange rejected the user-authorized request (HTTP {status})")
    raise LabError("the device token exchange did not complete before its deadline")


def smoke(work, configuration):
    settings = load_smoke_config(configuration, extra_binaries=("legacy_client",))
    require_tun()
    with combined_server(work, configuration, settings) as (http, discovery, callback):
        email, password, owner_id, token = bootstrap_owner(http, discovery, callback, "stage02")
        emit("oauth_authorization_code_pkce", "PASS", authorized_identity=True)
        for variant, binary in (("upstream", settings["client"]), ("legacy", settings["legacy_client"])):
            peer = f"stage02-{variant}"
            state = work / peer
            state.mkdir(mode=0o700)
            setup_key = create_setup_key(http, token, peer)
            enroll_client(state, binary, http.base, setup_key, token, http,
                          scenario=f"{variant}_client_to_upstream_server", hostname=peer)
        device_oauth(http, discovery, email, password, owner_id)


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
    parser = argparse.ArgumentParser(description="Verify upstream NetBird in the native QEMU lab")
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
    raise SystemExit(main())
