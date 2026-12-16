# export_boundary.py|infrastructure_files/native/export_boundary.py|rev 2.0.0
"""Measure a frozen installation. The output is unsigned until separately reviewed."""

import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import stat
import tempfile
import time
from urllib.parse import urlsplit
import uuid

import identity_profile as converter
import edge

ARTIFACTS = {"managementBinary", "portalguardBinary", "nativeClient", "proxyBinary"}
EVIDENCE = {"authenticationRefusals", "nativeRenewal", "browserRefusals", "privateProxyDecisions",
            "managementPreflight", "eventsPreflight", "dashboardProfile", "cliProfile"}
FIELDS = {"mode", "source", "effective", "dashboard", "guard", "edge", "serviceDirectory",
          "release", "arm", "assets", "evidence", "commissioning", "issuerEndpoints", "expectedFiles"}
SCOPE = "netbranch.deployment"
BINDING = "netbranch.release"


def check(value):
    if not value:
        raise ValueError("boundary input rejected")


def exact(obj, names):
    check(type(obj) is dict and set(obj) == set(names))


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pin(value):
    check(type(value) is str and re.fullmatch("[0-9a-f]{64}", value) and int(value, 16))
    return value


def rooted(path):
    p = Path(path)
    check(p.is_absolute() and str(p) == str(path) and ".." not in p.parts)
    for ancestor in p.parents:
        info = ancestor.lstat()
        check(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022)
    return p


def measure(path, limit=131072, large=False):
    path = rooted(path)
    with os.fdopen(os.open(path, os.O_NOFOLLOW | os.O_NONBLOCK | os.O_RDONLY), "rb") as f:
        info = os.fstat(f.fileno())
        check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == 0 and
              not info.st_mode & 0o022 and 0 < info.st_size <= limit)
        data = hashlib.file_digest(f, "sha256").hexdigest() if large else f.read(limit + 1)
        check(info.st_ctime_ns == os.fstat(f.fileno()).st_ctime_ns)
        return data


def parse(raw):
    obj = json.loads(raw.decode(), object_pairs_hook=converter.unique, parse_float=lambda _: check(False),
                     parse_constant=lambda _: check(False))
    check(type(obj) is dict)
    return obj


def encode(value):
    return (json.dumps(value, separators=(",", ":"), sort_keys=True, ensure_ascii=True) + "\n").encode()


def uuid4(value):
    obj = uuid.UUID(value)
    check(obj.version == 4 and str(obj) == value)


def endpoint(value):
    host, port = value.rsplit(":", 1)
    ip = ipaddress.ip_address(host.strip("[]"))
    check(not ip.is_multicast and not ip.is_unspecified and not ip.is_loopback and
          1 <= int(port) <= 65535 and value == edge.socket_address(ip, int(port)))


def profile(path, mode):
    rooted(path)
    check(Path(path).lstat().st_uid == 0)
    service = converter.document(path, 1 << 20, json_only=mode == "standalone")
    if mode == "combined":
        exact(service, ["server"])
        check(set(service["server"]) <= converter.COMBINED | {"deploymentFile"})
        value = service["server"]["identity"]
    else:
        check(mode == "standalone" and set(service) <= converter.STANDALONE | {"DeploymentFile"})
        value = service["Identity"]
    converter.check_profile(value)
    check(value["jwksURL"] == value["issuer"] + "/.well-known/jwks.json")
    return value


def projection(cfg):
    exact(cfg, FIELDS)
    identity = profile(cfg["source"], cfg["mode"])
    check(identity == profile(cfg["effective"], cfg["mode"]))
    check(measure(cfg["source"], 1048576) == measure(cfg["effective"], 1048576))
    files = {"identity.json": encode(identity), "dashboard.json": measure(cfg["dashboard"]),
             "portalguard.json": measure(cfg["guard"])}
    origin = identity["dashboardOrigin"]
    check(parse(files["dashboard.json"]) == {"publicOrigin": origin})
    guard = parse(files["portalguard.json"])
    exact(guard, "version role replicas publicOrigin listen readiness certificate portal traefik".split())
    check(guard["version"] == 2 and guard["role"] == "dashboard" and
          type(guard["replicas"]) is int and 1 <= guard["replicas"] <= 5 and guard["publicOrigin"] == origin)
    server = urlsplit(origin).hostname
    peer = cfg["issuerEndpoints"]
    exact(peer, "orgId dashboardAddress cliAddress dashboardLeafSha256 cliLeafSha256".split())
    uuid4(peer["orgId"])
    check(pin(peer["dashboardLeafSha256"]) != pin(peer["cliLeafSha256"]))
    for key in ("dashboardAddress", "cliAddress"):
        endpoint(peer[key])
    check(peer["dashboardAddress"] != peer["cliAddress"] and guard["portal"]["address"] == peer["dashboardAddress"])
    for link in ("portal", "traefik"):
        exact(guard[link], ["address", "serverName", "ca"])
        check(guard[link]["serverName"] == server)
    for path in (guard["certificate"], guard["portal"]["ca"], guard["traefik"]["ca"]):
        check(re.fullmatch(r"/etc/netbranch/[a-zA-Z0-9_./-]+", path) and ".." not in path)
    check(re.fullmatch(r"(?:127\.0\.0\.1|\[::1\]):[0-9]{1,5}", guard["readiness"]))
    check(re.fullmatch(r"(?:[0-9.]+|\[[a-fA-F0-9:]+\]):[0-9]{1,5}", guard["listen"]))
    edge_cfg = parse(measure(cfg["edge"]))["edge"]
    directory = Path(cfg["serviceDirectory"])
    expected = edge.render_config(edge_cfg, directory)
    check(edge_cfg["hostname"] == server and parse(expected["traefik.yml"])["entryPoints"]["edge"]["address"]
          == guard["traefik"]["address"])
    for name, content in expected.items():
        check(content == measure(directory / name))
        files[name] = content
    digests = {name: sha(value) for name, value in files.items()}
    check(cfg["expectedFiles"] == digests)
    exact(cfg["assets"], ARTIFACTS | {"unit", "dashboardManifest"})
    exact(cfg["evidence"], EVIDENCE)
    measured = {key: measure(path, 512 << 20, True) for key, path in cfg["assets"].items()}
    evidence = {k: measured[k] for k in ARTIFACTS}
    evidence.update({k: pin(v) for k, v in cfg["evidence"].items()})
    check(evidence["managementPreflight"] != evidence["eventsPreflight"])
    evidence["managementConfiguration"] = sha(encode(dict(unit=measured["unit"], static=measured["dashboardManifest"],
                                                          files=digests)))
    commissioning = cfg["commissioning"]
    exact(commissioning, ("planSha256", "reviewedSha256", "signer"))
    uuid4(commissioning["signer"])
    check(pin(commissioning["planSha256"]) == commissioning["reviewedSha256"])
    raw = measure(cfg["release"])
    release = parse(raw)
    exact(release, ARTIFACTS | {"contract", "generation", "revision", "pair", "expires", "forkArchiveSha256"})
    check(release["contract"] == BINDING and all(release[k] == measured[k] for k in ARTIFACTS))
    check(type(release["expires"]) is int and release["expires"] > time.time())
    check(type(release["revision"]) is int and release["revision"] > 0 and cfg["arm"] in ("A", "B"))
    check(re.fullmatch(r"[a-zA-Z0-9_.-]{1,128}", release["pair"]))
    uuid4(release["generation"])
    projection = dict(peer, dashboardAudience="netbranch-dashboard", cliAudience="netbranch-cli")
    projection.update({k: identity[k] for k in ("issuer", "tenant", "dashboardOrigin", "clientOrigin")})
    # No credentials can be commissioned through a human-only evidence export.
    policy = dict(authentication="user-only", machineEnrollment=False, setupEnrollment=False,
                  patAuthentication=False, workloadCredentials="service-identity-only",
                  nativeRenewal="fresh-interactive", browserSSH=True, browserRDP=False,
                  browserVNC=True, interactiveProxy=False, privateProxy="live-management-per-request",
                  reuseDecision=False, decisionTimeoutSeconds=5)
    files["boundary.json"] = encode(dict(contract=SCOPE, pair=release["pair"], generation=release["generation"],
        revision=release["revision"], arm=cfg["arm"], files=digests, policy=policy, issuer=projection,
        evidence=evidence, commissioning=commissioning, activation=None, releasePolicySha256=sha(raw),
        forkArchiveSha256=pin(release["forkArchiveSha256"])))
    check(len(files["boundary.json"]) <= 65536)
    return files


def export(config, output):
    check(os.geteuid() == 0)
    out = rooted(output)
    check(not os.path.lexists(out))
    files = projection(parse(measure(config)))
    tmp = Path(tempfile.mkdtemp(dir=out.parent))
    try:
        for name, data in files.items():
            with os.fdopen(os.open(tmp / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
        for path in (tmp, out.parent):
            fd = os.open(path, os.O_DIRECTORY | os.O_RDONLY)
            try:
                os.fsync(fd)
                if path == tmp:
                    os.rename(tmp, out)
            finally:
                os.close(fd)
    finally:
        if tmp.exists():
            shutil.rmtree(tmp)
    return sha(files["boundary.json"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    try:
        print(export(args.config, args.output))
    except Exception:
        parser.exit(1, "boundary export refused or unconfirmed\n")
