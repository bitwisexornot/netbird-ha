# service_front.py|infrastructure_files/native/service_front.py|rev 4.2.0
"""One approved TLS application per direct endpoint socket. No subnet forwarding."""
import asyncio
import contextlib
import fcntl
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import placement as site
import underlay

BASE = Path("/etc/netbranch-fronts")
STATE = Path("/var/lib/netbranch-fronts")
CONTRACT = "netbranch.service-front"
boot = lambda: time.clock_gettime(time.CLOCK_BOOTTIME)


def validate(p, name):
    site.shape(p, "name machine service generation previous expires overlay interface listen port target path")
    site.need(p["name"] == name and p["machine"] == Path("/etc/machine-id").read_text().strip(),
              "wrong service host")
    site.need(re.fullmatch("[a-z][a-z0-9-]{0,47}", p["service"]), "invalid service")
    site.positive(p["generation"])
    site.need(time.time() < site.positive(p["expires"]), "expired approval")
    site.need(p["previous"] == "0"*64 or site.digest(p["previous"]), "invalid predecessor")
    site.need(re.fullmatch("[a-zA-Z0-9_.-]{1,15}", p["interface"]) and
              p["interface"] not in ("lo", p["path"]["interface"]), "require separate interfaces")
    net, = site.addresses([p["overlay"]])
    local = site.addr(p["listen"])
    site.need(net.subnet_of(site.POOLS[0]) and 10 <= net.prefixlen <= 30 and
              local in net and local not in (net.broadcast_address, net.network_address),
              "listener must use the assigned overlay address")
    for field in ("port", "target"):
        value = site.positive(p[field], 65535, 1024 if field == "port" else 1)
        site.need(value not in (22, 53, 2375, 2376, 3306, 5432, 5433, 5900, 6379, 22022, 25900),
                  "reserved infrastructure port")
    site.need(len(p["path"]["destinations"]) == 1, "expected one enrolled TLS application")
    return net


def approved(name):
    path = BASE / (name + ".json")
    raw = site.read(path)
    keys = {role: site.read(BASE / ("allocation-" + role + ".der"), 44) for role in site.DUTIES}
    sigs = {role: site.read(Path(str(path) + "." + role + ".sig"), 64) for role in site.DUTIES}
    site.verify(raw, CONTRACT, keys, sigs)
    p = site.strict_json(raw)
    validate(p, name)
    return p, site.checksum(raw)


def inspect(p):
    underlay.inspect(p["path"])
    link, = site.strict_json(site.run("ip", "-j", "-4", "addr", "show", "dev", p["interface"]))
    site.need("UP" in link["flags"] and any(x["local"] == p["listen"] and
              x["prefixlen"] == int(p["overlay"].split("/")[1]) for x in link["addr_info"]),
              "local overlay changed")


def apply(name, path):
    site.need(os.geteuid() == 0, "root commissioning only")
    site.directory(STATE)
    with contextlib.ExitStack() as stack:
        fd = os.open(STATE, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        stack.callback(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX)
        p, fingerprint = approved(name)
        inspect(p)
        record = dict(generation=p["generation"], digest=fingerprint)
        try:
            previous = site.strict_json(site.read(path))
        except FileNotFoundError:
            previous = dict(generation=0, digest="0"*64)
        if previous != record:
            site.need(p["previous"] == previous["digest"] and
                      p["generation"] == previous["generation"] + 1, "wrong successor")
            site.publish(path, record)
        print(fingerprint)


def bound(device):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.setblocking(False)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, device.encode("ascii")+b"\0")
        return sock
    except BaseException:
        sock.close()
        raise


async def transfer(reader, writer, admit):
    while chunk := await asyncio.wait_for(reader.read(32768), 180):
        admit()
        writer.write(chunk)
        await asyncio.wait_for(writer.drain(), 10)
    admit()
    writer.write_eof()


async def serve(name, path):
    site.need(os.geteuid() != 0, "use dedicated service account")
    p, fingerprint = approved(name)
    subnet = validate(p, name)
    start, wall = boot(), time.time()
    end = start + max(0, p["expires"] - wall)
    checked = None
    clients = set()
    devices = (p["interface"], p["path"]["interface"])
    indices = tuple(socket.if_nametoindex(x) for x in devices)

    def bound_devices():
        # Linux retains the original ifindex on an existing socket. Rebind
        # only via a clean restart after tunnel recreation.
        site.need(tuple(socket.if_nametoindex(x) for x in devices) == indices, "device replaced")

    def lifetime():
        bound_devices()
        now = boot()
        age = now - start
        stamp = time.time()
        site.need(0 <= age and now < end and abs(stamp - wall - age) < 1 and stamp < p["expires"],
                  "clock or approval changed")

    def current():
        lifetime()
        site.need(site.strict_json(site.read(path)) == dict(generation=p["generation"], digest=fingerprint)
                  and approved(name)[1] == fingerprint, "recommission on changed approval")
        inspect(p)
        lifetime()

    def admission():
        lifetime()
        site.need(checked is not None and 0 <= boot()-checked < 3, "service verification unavailable")

    async def monitor():
        nonlocal checked
        while True:
            observed = boot()
            await asyncio.wait_for(asyncio.to_thread(current), 3)
            checked = observed
            await asyncio.sleep(1)

    async def expiry():
        while True:
            admission()
            await asyncio.sleep(min(0.2, max(0, end-boot())))

    async def session(reader, writer):
        task = asyncio.current_task()
        if len(clients) >= 64:
            writer.close()
            return
        clients.add(task)
        upstream = None
        try:
            admission()
            peer = site.addr(writer.get_extra_info("peername")[0])
            if peer not in subnet or str(peer) == p["listen"]:
                return
            # Carry the original TLS stream to the single configured service.
            # No protocol negotiation, client-selected target or private keys.
            async with asyncio.timeout(5):
                first = await reader.readexactly(6)
                if first[:2] != b"\x16\x03" or first[2] not in (1, 2, 3) or first[5] != 1:
                    return
                admission()
                with contextlib.ExitStack() as pending:
                    s = bound(p["path"]["interface"])
                    pending.callback(s.close)
                    s.bind((p["path"]["source"], 0))
                    await asyncio.get_running_loop().sock_connect(s, (p["path"]["destinations"][0], p["target"]))
                    admission()
                    remote, upstream = await asyncio.open_connection(sock=s)
                    pending.pop_all()
                admission()
                upstream.write(first)
                await upstream.drain()
            async with asyncio.TaskGroup() as pair:
                pair.create_task(transfer(reader, upstream, admission))
                pair.create_task(transfer(remote, writer, admission))
        except (OSError, ValueError, asyncio.IncompleteReadError):
            writer.transport.abort()
            if upstream:
                upstream.transport.abort()
        except ExceptionGroup as errors:
            writer.transport.abort()
            if upstream:
                upstream.transport.abort()
            unexpected = errors.subgroup(lambda ex: not isinstance(ex, (BaseExceptionGroup, OSError, ValueError)))
            if unexpected:
                raise unexpected
        except asyncio.CancelledError:
            writer.transport.abort()
            if upstream:
                upstream.transport.abort()
            raise
        finally:
            clients.discard(task)
            writer.close()
            if upstream:
                upstream.close()

    observed = boot()
    current()
    checked = observed
    admission()
    with bound(p["interface"]) as listener:
        # A cleanly withdrawn generation may have TCP TIME_WAIT entries.
        # Permit immediate restart of this listener without sharing it with
        # any concurrently running process (do not use SO_REUSEPORT).
        listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        bound_devices()
        listener.bind((p["listen"], p["port"]))
        srv = await asyncio.start_server(session, sock=listener, backlog=32, limit=65536)
        async with srv:
            print("direct service verified", name, fingerprint, flush=True)
            tasks = [asyncio.create_task(monitor()), asyncio.create_task(expiry())]
            try:
                await asyncio.gather(*tasks)
            finally:
                srv.close()
                outstanding=[*tasks,*clients]
                for task in outstanding:
                    task.cancel()
                await asyncio.gather(*outstanding, return_exceptions=True)


if __name__ == "__main__":
    try:
        action, instance = sys.argv[1:]
        site.need(re.fullmatch("[a-z][a-z0-9-]{0,47}", instance), "bad instance")
        receipt = STATE / (instance + ".json")
        if action == "apply":
            apply(instance, receipt)
        elif action == "serve":
            asyncio.run(serve(instance, receipt))
        else:
            raise ValueError()
    except OSError as error:
        sys.exit("service withheld: operating system error %s" % (error.errno if error.errno is not None else "unknown"))
    except (TypeError, KeyError, ValueError, AttributeError, IndexError, RecursionError,
            subprocess.SubprocessError, site.InvalidSignature):
        sys.exit("service withheld, verify approvals, deployment, time and path")
