# dashboard_ready.py|tests/integration/guest/dashboard_ready.py|rev 4.2.0
"""Check the first service activation after signed installation and daemon-reload."""

import base64
import gzip
import hashlib
import http.client
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import time

UNIT = "netbranch-dashboard.service"
UNIT_FILE = Path("/etc/systemd/system") / UNIT
SERVER = Path("/usr/libexec/netbranch/dashboard-serve.py")
BOOT = Path("/proc/sys/kernel/random/boot_id")
EXPECTED = {
    UNIT_FILE: "9aa36e456cd904e2d2f30c4a2b8a3e621e9369e0b53b22cae12ff3e09595a005",
    SERVER: "6baa6225e9670f2f1390da51aeb9c886c5c630b002149d91deeaf81c3fee963e",
}
FIELDS = ("LoadState", "ActiveState", "SubState", "Type", "NotifyAccess", "MainPID",
          "NeedDaemonReload", "FragmentPath", "NRestarts", "InvocationID", "ExecStart")


def require(ok, why):
    if not ok:
        raise SystemExit("STOP " + why)


def command(*args):
    return subprocess.check_output(args, timeout=135, text=True).strip()


def status(running):
    properties = command("/usr/bin/systemctl", "show", "--all", "-p", ",".join(FIELDS), UNIT)
    row = dict(line.split("=", 1) for line in properties.splitlines() if "=" in line)
    for name, expected in {
        "LoadState": "loaded", "Type": "notify", "NotifyAccess": "main",
        "NeedDaemonReload": "no", "FragmentPath": str(UNIT_FILE),
        "NRestarts": "0", "ActiveState": "active" if running else "inactive",
        "SubState": "running" if running else "dead",
    }.items():
        require(row.get(name) == expected, "unit property " + name)
    require(str(SERVER) in row["ExecStart"] and "--notify-ready" in row["ExecStart"],
            "wrong main command")
    pid = int(row["MainPID"])
    if running:
        require(pid > 1 and re.fullmatch("[0-9a-f]{32}", row["InvocationID"]), "missing invocation")
        require(b"--notify-ready" in Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\x00"),
                "running command missing notify flag")
        return pid, row["InvocationID"]
    require(pid == 0, "unit already occupied")


def get(path, expected=200, mime="text/html", encoding="identity"):
    conn = http.client.HTTPConnection("127.0.0.1", 19647, timeout=10)
    try:
        conn.request("GET", path, headers={"Accept-Encoding": encoding})
        with conn.getresponse() as res:
            require(res.status == expected and res.headers.get_content_type() == mime, path)
            require(res.getheader("Content-Encoding", "identity") == encoding, "encoding " + path)
            require(res.length and res.length <= 129 << 20, "length " + path)
            if mime == "application/wasm":
                require(res.getheader("Vary") == "Accept-Encoding", "missing variation header")
                digest = hashlib.sha256()
                body = gzip.GzipFile(fileobj=res, mode="rb") if encoding == "gzip" else res
                count = 0
                while chunk := body.read(1 << 18):
                    count += len(chunk)
                    require(count <= 128 << 20, "decoded length")
                    digest.update(chunk)
                require(res.length == 0 and digest.hexdigest() == sys.argv[1], "Wasm " + encoding)
                return count
            require(res.length < 8 << 20, "unexpected page size")
            return res.read()
    finally:
        conn.close()


def main():
    require(len(sys.argv) == 2 and re.fullmatch("[0-9a-f]{64}", sys.argv[1]),
            "usage: dashboard-ready-check INDEPENDENT_RAW_WASM_SHA256")
    require(os.geteuid() == 0 and command("/usr/bin/systemd-detect-virt", "--vm") in ("qemu", "kvm"),
            "expected root in Debian QEMU")
    release = platform.freedesktop_os_release()
    require(release["ID"] == "debian" and release["VERSION_CODENAME"] == "trixie", "guest OS")
    boot = BOOT.read_text()
    for path, expected in EXPECTED.items():
        require(path.is_file() and not path.is_symlink() and path.stat().st_uid == 0
                and not path.stat().st_mode & 0o022
                and hashlib.sha256(path.read_bytes()).hexdigest() == expected,
                "unexpected installed file " + path.name)
    status(False)
    started = time.monotonic()
    command("/usr/bin/systemctl", "--no-ask-password", "start", UNIT)
    ready = time.monotonic()
    home = get("/")
    first = time.monotonic()
    identity = status(True)
    script = get("/netbranch-runtime-config.js", mime="application/javascript")
    integrity = b'sha384-' + base64.b64encode(hashlib.sha384(script).digest())
    require(integrity in home and b'src="/netbranch-runtime-config.js"' in home, "runtime integrity")
    for path in ("/peer/ssh", "/peer/vnc"):
        require(get(path), path)
    for path in ("/peer/rdp", "/oauth2", "/nb-auth", "/nb-silent-auth"):
        get(path, 404)
    size = get("/netbranch.wasm", mime="application/wasm")
    require(get("/netbranch.wasm", mime="application/wasm", encoding="gzip") == size,
            "Wasm representations differ")
    require(identity == status(True) and boot == BOOT.read_text(), "unit or guest changed")
    print("PASS static-dashboard Type=notify NotifyAccess=main",
          f"start_ms={1000*(ready-started):.0f} first_200_ms={1000*(first-ready):.0f}",
          "same_boot=1 same_invocation=1 restarts=0 home=200 runtime_sri=1 ssh=200 vnc=200",
          "rdp_auth_callbacks=404 identity_and_gzip=1", f"bytes={size}", "sha256=" + sys.argv[1])


if __name__ == "__main__":
    main()
