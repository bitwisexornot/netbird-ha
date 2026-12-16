#!/usr/bin/python3 -IB
# install.py|infrastructure_files/native/time-sync/install.py|rev 4.1.0
"""Commission one distribution clock service on a fresh NetBranch host."""
from pathlib import Path
import argparse
import fcntl
import ipaddress
import json
import os
import stat
import subprocess
import tempfile
import time

SETTINGS = Path("/etc/netbranch/time-sync.json")
SERVICES = ("systemd-timesyncd", "chrony", "ntp", "ntpsec", "openntpd", "ptp4l", "phc2sys")
OWNER = "# NetBranch site clock\n"


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def check_parents(path):
    for parent in path.parents:
        s = parent.lstat()
        require(stat.S_ISDIR(s.st_mode) and s.st_uid == 0 and s.st_mode & 0o022 == 0,
                "insecure directory " + str(parent))


def read_root(path, private=False):
    check_parents(path)
    st = path.lstat()
    modes = (0o600, 0o400) if private else (0o644, 0o640, 0o600, 0o400)
    require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == 0
            and st.st_size <= 8192 and stat.S_IMODE(st.st_mode) in modes, "insecure file " + str(path))
    return path.read_text("ascii")


def unique(items):
    cfg = dict(items)
    require(len(items) == len(cfg), "duplicate setting")
    return cfg


def command(*args, check=True):
    return subprocess.run(args, capture_output=True, check=check, timeout=35, text=True)


def unit(*args, check=True):
    return command("/usr/bin/systemctl", *args, check=check)


def profile():
    data = json.loads(read_root(SETTINGS, True), object_pairs_hook=unique)
    require(type(data) is dict and set(data) == {"daemon", "servers", "unmask"}
            and type(data["unmask"]) is bool, "unexpected clock profile")
    daemon, servers = data["daemon"], data["servers"]
    require(daemon in SERVICES[:2] and type(servers) is list and 1 <= len(servers) <= 8,
            "choose one supported service and one to eight trusted clock addresses")
    for value in servers:
        require(type(value) is str, "clock addresses must be literal strings")
        addr = ipaddress.ip_address(value)
        require(str(addr) == value and "%" not in value and not addr.is_multicast
                and not addr.is_unspecified and not addr.is_loopback and not addr.is_link_local
                and (addr.version == 4 or not addr.ipv4_mapped) and not addr.is_reserved,
                "invalid clock source")
    require(len(set(servers)) == len(servers), "duplicate clock source")
    return daemon, servers, data["unmask"]


def configuration(daemon, servers):
    endpoints = " ".join(servers)
    unit_path = Path("/etc/systemd/system") / (daemon + ".service.d") / "99-site-clock.conf"
    policy = "[Service]\nIPAddressDeny=any\nIPAddressAllow=\nIPAddressAllow=" + endpoints + "\n"
    if daemon == "systemd-timesyncd":
        config = Path("/etc/systemd/timesyncd.conf.d/99-site-clock.conf")
        text = "[Time]\nNTP=\nNTP=" + endpoints + "\nFallbackNTP=\n"
        text += "PollIntervalMinSec=16\nPollIntervalMaxSec=64\n"
    else:
        config = Path("/etc/chrony/netbranch-clock.conf")
        text = "".join("server " + s + " iburst minpoll 4 maxpoll 6\n" for s in servers)
        text += "driftfile /var/lib/chrony/chrony.drift\nmakestep 0.1 3\nrtcsync\nport 0\ncmdport 0\n"
        policy += "BindReadOnlyPaths=" + str(config) + ":/etc/chrony/chrony.conf\n"
    return {config: OWNER + text, unit_path: OWNER + policy}


def write(path, text):
    with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", delete=False) as f:
        try:
            f.write(text)
            f.flush()
            os.fchmod(f.fileno(), 0o644)
            os.fsync(f.fileno())
            os.replace(f.name, path)
        finally:
            Path(f.name).unlink(missing_ok=True)


def ready(daemon, sources):
    if unit("is-active", "--quiet", daemon, check=False).returncode != 0:
        return False
    if daemon == "chrony":
        result = command("/usr/bin/chronyc", "-c", "sources", check=False)
        if result.returncode:
            return False
        # CSV preserves long IPv6 literals and excludes reverse lookups.
        rows = [line.split(",") for line in result.stdout.splitlines()]
        return (all(len(row) >= 3 and row[0] == "^" for row in rows)
                and sorted(row[2] for row in rows) == sorted(sources)
                and any(row[1] == "*" for row in rows)
                and command("/usr/bin/chronyc", "waitsync", "1", check=False).returncode == 0)
    ctl = "/usr/bin/timedatectl"
    out = command(ctl, "show-timesync", check=False).stdout
    d = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
    return (d.get("ServerAddress") in sources and d.get("SystemNTPServers", "").split() == sources
            and not any(d.get(k) for k in ["LinkNTPServers", "RuntimeNTPServers", "FallbackNTPServers"])
            and command(ctl, "show", "-p", "NTPSynchronized", "--value", check=False).stdout.strip() == "yes")


def main(action):
    install = action == "install"
    daemon, addresses, allow_mask = profile()
    for name in SERVICES:
        if name != daemon:
            require(unit("is-active", "--quiet", name, check=False).returncode != 0,
                    "other clock service active: " + name)
    if action == "shared":
        unit("is-enabled", "--quiet", daemon)
        require(ready(daemon, addresses), "shared clock is not synchronized with the enrolled sources")
        print("shared clock verified:", daemon)
        return
    files = configuration(daemon, addresses)
    for path, content in files.items():
        if install and path.parent.name.endswith(".d"):
            check_parents(path.parent)
            path.parent.mkdir(mode=0o755, exist_ok=True)
        check_parents(path)
        if path.exists() or path.is_symlink() or not install:
            require(read_root(path) == content, "existing clock policy differs: " + str(path))
    if install:
        state = unit("show", "-p", "LoadState", "--value", daemon).stdout.strip()
        if state == "masked" and allow_mask:
            unit("unmask", daemon)
            state = unit("show", "-p", "LoadState", "--value", daemon).stdout.strip()
        require(state == "loaded", "install the selected daemon or review its mask")
        for path, content in files.items():
            if not path.exists():
                write(path, content)
        unit("daemon-reload")
        unit("enable", daemon)
        unit("restart", daemon)
    unit("is-enabled", "--quiet", daemon)
    end = time.monotonic() + (100 if install else 0)
    while not ready(daemon, addresses):
        require(time.monotonic() < end, "no verified selected clock source, keep admission closed")
        time.sleep(2)
    print("clock service synchronized:", daemon)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["install", "check", "shared"])
    options = parser.parse_args()
    try:
        require(os.geteuid() == 0, "run as root")
        os.umask(0o022)
        with open("/run/site-clock.lock", "a") as guard:
            fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
            main(options.action)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise SystemExit(str(exc)) from exc
