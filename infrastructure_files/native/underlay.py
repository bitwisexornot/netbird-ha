# underlay.py|infrastructure_files/native/underlay.py|rev 4.1.0
"""Read-only underlay check for independently managed services on a shared site."""
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import placement as site


def zone(name):
    site.need(isinstance(name, str) and 1 < len(name) <= 253 and "." in name and
              all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                  for label in name.split(".")), "invalid zone")
    return "." + name


def inspect(plan):
    site.shape(plan, "interface source destinations zone zones routes")
    dev = plan["interface"]
    site.need(re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}", dev) and dev != "lo", "invalid underlay")
    local = zone(plan["zone"])
    site.need(type(plan["zones"]) is list and len(plan["zones"]) <= 256, "invalid zone list")
    for item in plan["zones"]:
        managed = zone(item)
        site.need(not (local.endswith(managed) or managed.endswith(local)), "DNS ownership conflict")
    site.need(type(plan["routes"]) is list and len(plan["routes"]) <= 1024, "invalid route list")
    routes = site.addresses(plan["routes"])
    site.need(set(site.POOLS).issubset(routes), "missing overlay reservations")
    dests = plan["destinations"]
    src = plan["source"]
    site.need(type(dests) is list and 1 <= len(dests) <= 16 and
              len(set([src, *dests])) == len(dests) + 1, "ambiguous targets")
    for raw in [src, *dests]:
        addr = site.addr(raw)
        site.need(any(addr in block for block in site.CLASSIC) and
                  not any(addr in block for block in (*routes, *site.RESERVED)), "address collision")
    link, = site.strict_json(site.run("ip", "-j", "-details", "link", "show", "dev", dev))
    site.need(link["ifname"] == dev and "UP" in link["flags"] and link["link_type"] == "ether" and
              link.get("linkinfo", {}).get("info_kind", "") in ("", "vlan", "bond", "bridge", "veth"),
              "unavailable or tunneled device")
    for target in dests:
        route, = site.strict_json(site.run("ip", "-j", "-4", "route", "get", target, "from", src))
        site.need(route.get("dev") == dev and route.get("from") == src and route.get("dst") == target and
                  route.get("table", "main") in ("main", 254) and route.get("type", "unicast") == "unicast"
                  and not route.get("encap"), "path was redirected")
    return site.checksum(site.encode(plan))


if __name__ == "__main__":
    try:
        raw = sys.stdin.buffer.read(65537)
        site.need(len(sys.argv) == 1 and len(raw) <= 65536, "invalid input")
        print(inspect(site.strict_json(raw)))
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, AttributeError,
            RecursionError, IndexError, TypeError):
        sys.exit("underlay verification withheld")
