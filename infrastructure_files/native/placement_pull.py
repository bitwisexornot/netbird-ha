# placement_pull.py|infrastructure_files/native/placement_pull.py|rev 3.0.0
"""Serve an enrolled arm's original placement statement over restricted mutual TLS."""
import asyncio
import grp
import ipaddress
import os
from pathlib import Path
import pwd
import re
import ssl
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import placement as p

PURPOSE = "netbird-ha.placement-pull.v1"
FAILURES = (OSError, TypeError, KeyError, ValueError, AttributeError, RecursionError, p.InvalidSignature)


def setup():
    cfg = p.strict_json(p.signed_file("pull.json", PURPOSE))
    p.shape(cfg, "version host address port observationSHA256 clients")
    p.need(p.positive(cfg["version"]) == 1 and len(cfg["host"]) <= 253 and
           re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", cfg["host"]),
           "specific DNS host required")
    ip = ipaddress.IPv4Address(cfg["address"])
    p.need(str(ip) == cfg["address"] and any(ip in n for n in p.CLASSIC), "private address required")
    p.positive(cfg["port"], 65535, 1024)
    p.need(type(cfg["clients"]) is list and 1 <= len(cfg["clients"]) <= 4, "review recipient limits")
    p.need(len({p.digest(pin) for pin in cfg["clients"]}) == len(cfg["clients"]), "duplicate client")
    obs = p.read(p.CONFIG / "observation.json")
    p.need(p.checksum(obs) == p.digest(cfg["observationSHA256"]), "observation profile changed")
    scope = p.strict_json(obs)
    p.shape(scope, "version arm deploymentID allocationSHA256 generation publicKey")
    owner = p.approved()
    ident = pwd.getpwnam("netbird-pull")
    group = grp.getgrnam("netbird-placement")
    p.need(ident.pw_uid > 0 and group.gr_gid > 0 and ident.pw_shell.endswith("/nologin"),
           "dedicated locked account required")
    p.need(p.positive(scope["version"]) == 1 and p.identity(scope["deploymentID"]) and
           scope["arm"] == owner["intent"]["arm"] in ("A", "B") and
           scope["generation"] == owner["generation"] and
           scope["allocationSHA256"] == owner["allocationSHA256"], "wrong generation or scope")
    row, = [r for r in owner["sockets"] if r["role"] == "placement-pull"]
    p.need(row["protocol"] == "tcp" and row["uid"] == ident.pw_uid and
           any(p.addr(row["advertised"]) in n for n in p.CLASSIC) and row["advertised_first"] >= 1024 and
           row["address"] == str(ip) and row["first"] == row["last"] == cfg["port"],
           "dedicated placement socket missing")
    ca, cert, key = (p.CONFIG / ("pull-" + name) for name in ("ca.pem", "cert.pem", "key.pem"))
    for path in (ca, cert, key):
        p.read(path)
    p.need(key.stat().st_mode & 0o777 in (0o400, 0o600), "private key permissions")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.verify_mode = ssl.CERT_REQUIRED
    context.num_tickets = 0
    context.load_verify_locations(cafile=ca)
    context.load_cert_chain(cert, key, password=b"")
    context.set_servername_callback(lambda sock, name, ctx: None if name == cfg["host"]
                                    else ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME)
    server = Export(dict(cfg, port=row["advertised_first"]), scope, owner["expires"])
    server.bind_port = cfg["port"]
    # The listening socket must belong to the UID in the signed local allocation.
    os.setgroups([])
    os.setgid(group.gr_gid)
    os.setuid(ident.pw_uid)
    return server, context


class Export:
    def __init__(self, cfg, scope, expiry):
        self.cfg = cfg
        self.bind_port = cfg["port"]
        self.scope = scope
        self.expires = expiry
        self.key = p.Ed25519PublicKey.from_public_bytes(bytes.fromhex(p.digest(scope["publicKey"])))
        self.active = self.period = self.budget = 0
        self.request = (f'GET /placement/v1/{scope["arm"]} HTTP/1.1\r\n'
                        f'Host: {cfg["host"]}:{cfg["port"]}\r\nConnection: close\r\n\r\n').encode("ascii")

    def current(self):
        raw = p.read(p.STATE / (self.scope["arm"] + ".json"), 2048)
        frame = p.strict_json(raw)
        p.shape(frame, "version deploymentID arm allocationSHA256 observedMS expiresMS healthy signature")
        p.need(all(frame[k] == self.scope[k] for k in ("deploymentID", "arm", "allocationSHA256"))
               and p.positive(frame["version"]) == 1 and frame["healthy"] is True, "wrong observation")
        sig = frame.pop("signature")
        p.need(re.fullmatch("[a-f0-9]{128}", sig), "invalid signature")
        self.key.verify(bytes.fromhex(sig), b"netbird-ha/site-observation/v1\0" + p.encode(frame)[:-1])
        start, stop = p.positive(frame["observedMS"]), p.positive(frame["expiresMS"])
        p.need(start <= time.time_ns() // 1000000 < stop <= min(start + 5000, self.expires * 1000),
               "stale observation")
        return raw

    async def connection(self, reader, writer):
        self.active += 1
        try:
            now = int(time.monotonic())
            if now != self.period:
                self.period, self.budget = now, 32
            if self.active > 8 or not self.budget:
                return
            self.budget -= 1
            async with asyncio.timeout(1.5):
                peer = writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
                if not peer or p.checksum(peer) not in self.cfg["clients"]:
                    return
                if await reader.readuntil(b"\r\n\r\n") != self.request:
                    return
                try:
                    payload = self.current()
                    status = "200 OK"
                except FAILURES:
                    payload, status = b"", "503 Service Unavailable"
                writer.write((f"HTTP/1.1 {status}\r\nContent-Length: {len(payload)}\r\n"
                              "Content-Type: application/json\r\nCache-Control: no-store\r\n"
                              "Connection: close\r\n\r\n").encode("ascii") + payload)
                await writer.drain()
        except (OSError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
            pass
        finally:
            writer.close()
            self.active -= 1

    async def run(self, context):
        async with await asyncio.start_server(self.connection, self.cfg["address"], self.bind_port,
                                              ssl=context, ssl_handshake_timeout=2.75, ssl_shutdown_timeout=1,
                                              limit=512, backlog=8) as listener:
            await listener.serve_forever()


if __name__ == "__main__":
    try:
        p.need(sys.argv[1:] in (["serve"], ["check"]), "specify check or serve")
        instance, tls = setup()
        if sys.argv[1] == "serve":
            asyncio.run(instance.run(tls))
    except FAILURES:
        sys.exit("placement delivery refused, verify signatures, endpoint and service credentials")
