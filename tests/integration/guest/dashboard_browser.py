# tests/integration/guest/dashboard_browser.py | rev 4.1.0

"""Verify the native Dashboard in a real Chromium browser inside QEMU."""

import argparse
import hashlib
import json
import os
import pwd
import re
import shutil
import stat
import socket
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import ProxyHandler, Request, build_opener

from stage01 import LabError, emit, require_guest

VERSION = "159.0.8154.59"
ELEMENT = "element-6066-11e4-a52e-4f735466cecf"


class WebDriver:
    def __init__(self, port):
        self.url = f"http://127.0.0.1:{port}"
        self.opener = build_opener(ProxyHandler({}))
        self.session = ""

    def call(self, method, endpoint, value=None):
        payload = json.dumps(value).encode("utf-8") if value is not None else None
        request = Request(self.url + endpoint, data=payload, method=method,
                          headers={"Content-Type": "application/json; charset=utf-8"})
        try:
            with self.opener.open(request, timeout=340) as response:
                return json.load(response)["value"]
        except HTTPError as exc:
            with exc:
                try:
                    code = json.loads(exc.read(65536))["value"]["error"]
                except (ValueError, TypeError, KeyError):
                    code = ""
            safe = {"session not created", "insecure certificate", "invalid session id",
                    "script timeout", "timeout", "unknown command", "unknown error"}
            label = code if isinstance(code, str) and code in safe else exc.code
            raise LabError(f"ChromeDriver command failed ({label})") from None
        except (URLError, OSError, ValueError, KeyError):
            raise LabError("ChromeDriver command failed") from None

    def command(self, method, route, data=None):
        return self.call(method, f"/session/{self.session}/{route}", data)

    def script(self, javascript, *args, asynchronous=False):
        mode = "async" if asynchronous else "sync"
        return self.command("POST", f"execute/{mode}", {"script": javascript, "args": args})

    def navigate(self, url):
        self.command("POST", "url", {"url": url})

    def input_element(self, selector):
        elements = self.command("POST", "elements", {"using": "css selector", "value": selector})
        return elements[0][ELEMENT] if elements else None

    def send_keys(self, element, text):
        self.command("POST", f"element/{element}/value", {"text": text})

    def click(self, element):
        self.command("POST", f"element/{element}/click", {})

def package_integrity(tools):
    manifest = json.loads((tools / "manifest.json").read_text(encoding="utf-8"))
    if manifest["version"] != VERSION:
        raise LabError("unexpected headless Chromium build")
    for name, digest in manifest["sha256"].items():
        path = (tools / name).resolve()
        if not path.is_relative_to(tools) or not path.is_file():
            raise LabError("browser fixture is incomplete")
        with path.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                raise LabError("browser fixture checksum mismatch")
    return manifest


def free_port():
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        return server.getsockname()[1]


def start_process(binary, args, work, tools, diagnostics=subprocess.DEVNULL):
    # Use an unprivileged browser identity and a temporary NSS trust store.
    return subprocess.Popen(
        ["runuser", "-u", "nobody", "--", "env", f"HOME={work}",
         f"XDG_CONFIG_HOME={work / 'config'}", f"FONTCONFIG_FILE={work / 'fonts.conf'}",
         f"LD_LIBRARY_PATH={tools / 'lib'}:{tools}",
         *[str(part) for part in (binary, *args)]],
        stdout=diagnostics,
        stderr=diagnostics,
    )


def run_certutil(tools, work, args):
    process = start_process(tools / "certutil", args, work, tools)
    if process.wait(timeout=60) != 0:
        raise LabError("could not install the fixture CA into Chromium's NSS database")


def ready(check, description, deadline=300):
    end = time.monotonic() + deadline
    while time.monotonic() < end:
        try:
            result = check()
            if result:
                return result
        except LabError:
            pass
        time.sleep(0.3)
    raise LabError(description)


def stop_process(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(12)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def wait_debugger(process, port, log):
    opener = build_opener(ProxyHandler({}))
    end = time.monotonic() + 320
    while time.monotonic() < end and process.poll() is None:
        try:
            with opener.open(f"http://127.0.0.1:{port}/json/version", timeout=1.5) as response:
                if json.load(response)["Browser"].endswith("/" + VERSION):
                    return
        except (URLError, OSError, ValueError, KeyError):
            time.sleep(0.3)
    with log.open("r", encoding="utf-8", errors="replace") as stream:
        output = stream.read(65536)
    shared_library = re.search(r"error while loading shared libraries: (lib[\w.+-]+):", output)
    if shared_library:
        raise LabError(f"Chromium startup lacked {shared_library[1]}")
    reasons = {"No usable sandbox": "sandbox", "inotify_init": "inotify", "Failed to create": "resource creation",
               "Illegal instruction": "CPU instruction", "Segmentation fault": "segmentation fault",
               "No space left on device": "guest storage"}
    reason = next((label for indicator, label in reasons.items() if indicator in output), "debugger unavailable")
    raise LabError(f"Chromium did not start ({reason}, process status {process.poll()})")


@contextmanager
def chromium(tools, work, ca):
    database = work / ".pki" / "nssdb"
    database.mkdir(parents=True)
    nobody = pwd.getpwnam("nobody")
    for path in (work, database.parent, database):
        os.chown(path, nobody.pw_uid, nobody.pw_gid)
    certificate = work / "test-root.crt"
    shutil.copyfile(ca, certificate)
    certificate.chmod(0o644)
    (work / "fonts.conf").write_text(
        f'<fontconfig><dir>{tools / "fonts"}</dir><cachedir>{work / "font-cache"}</cachedir></fontconfig>\n',
        encoding="utf-8",
    )
    (work / "fonts.conf").chmod(0o644)
    run_certutil(tools, work, ["-N", "--empty-password", "-d", f"sql:{database}"])
    run_certutil(tools, work, ["-A", "-i", certificate, "-n", "Guest fixture CA",
                              "-t", "C,,", "-d", f"sql:{database}"])
    debugger_port = free_port()
    args = ["--disable-dev-shm-usage", "--disable-gpu", "--renderer-process-limit=1",
            "--disable-background-networking", "--disable-default-apps", "--no-proxy-server",
            "--no-first-run", "--lang=en-US", "--window-size=1280,900", "--remote-debugging-address=127.0.0.1",
            f"--remote-debugging-port={debugger_port}", f"--user-data-dir={work / 'browser-profile'}", "about:blank"]
    startup = work / "browser-startup.log"
    with os.fdopen(os.open(startup, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as diagnostic:
        chromium_process = start_process(tools / "chrome-headless-shell", args, work, tools, diagnostic)
    process = None
    driver = None
    try:
        wait_debugger(chromium_process, debugger_port, startup)
        port = free_port()
        driver = WebDriver(port)
        process = start_process(tools / "chromedriver", [f"--port={port}", "--allowed-ips=127.0.0.1"], work, tools)
        ready(lambda: driver.call("GET", "/status").get("ready"), "ChromeDriver did not become ready", 125)
        session = driver.call("POST", "/session", {"capabilities": {"alwaysMatch": {
            "browserName": "chrome",
            "acceptInsecureCerts": False,
            "pageLoadStrategy": "eager",
            "goog:chromeOptions": {"debuggerAddress": f"127.0.0.1:{debugger_port}"},
        }}})
        driver.session = session["sessionId"]
        browser = session["capabilities"]["browserVersion"]
        if browser != VERSION:
            raise LabError("unexpected running Chromium version")
        driver.command("POST", "timeouts", {"script": 300000, "pageLoad": 300000, "implicit": 0})
        emit("dashboard_chromium_started", "PASS", chromium=browser)
        yield driver
    finally:
        if driver is not None and driver.session:
            try:
                driver.call("DELETE", f"/session/{driver.session}")
            except LabError:
                pass
        if process is not None:
            stop_process(process)
        stop_process(chromium_process)


def verify_browser(driver, fixture):
    mode = fixture["mode"]
    origin = fixture["origin"]
    if mode not in ("dashboard", "ssh", "vnc"):
        raise LabError("unsupported browser scenario")
    url = origin + "/"
    if mode != "dashboard":
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", fixture["peerID"]):
            raise LabError("invalid target")
        fields = {"id": fixture["peerID"]}
        if mode == "ssh" or fixture.get("osUser"):
            if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,30}", fixture["osUser"]) or fixture["osUser"] == "root":
                raise LabError("explicit unprivileged OS account required")
            fields.update(user=fixture["osUser"])
            if mode == "ssh":
                fields.update(port="22")
            else:
                fields.update(mode="session")
        url += "peer/" + mode + "?" + urlencode(fields)
    driver.navigate(url)
    ready(lambda: driver.input_element("input[name=username]:enabled"), "sign-in unavailable")
    if driver.script("return location.href") != url:
        raise LabError("unapproved sign-in target")
    if driver.script("return document.activeElement.name") != "username":
        raise LabError("sign-in keyboard focus unavailable")
    for name in ("username", "password"):
        driver.send_keys(driver.input_element(f"input[name={name}]"), fixture[name])
    code = ""
    if "factorFile" in fixture:
        # Independently supplied fresh code in a protected, guest-only file.
        # Never capture account factors, issuance responses or login traffic.
        factor = Path(fixture["factorFile"])
        emit("dashboard_factor_required", "READY")
        ready(factor.is_file, "factor not supplied", 100)
        info = factor.lstat()
        if info.st_uid or info.st_mode & 0o077 or not stat.S_ISREG(info.st_mode):
            raise LabError("unprotected approval")
        code = factor.read_text().strip()
        if not re.fullmatch(r"[0-9]{6,10}", code):
            raise LabError("invalid approval format")
    # Simulate a single paste and submit. A sequence of separate browser
    # commands can consume the one-time code's entire lifetime under TCG.
    # Use the actual form, including constraint checks and the submit handler.
    if not driver.script("""
        if (location.href !== arguments[0]) return false;
        const input = document.querySelector('input[name=totp]:enabled');
        const form = input && input.form;
        const submit = form && form.querySelector('button[type=submit]:enabled');
        if (!submit || form.method !== 'post' || form.action !== location.href) return false;
        input.value = arguments[1];
        input.dispatchEvent(new Event('input', {bubbles: true}));
        if (!form.checkValidity()) return false;
        form.requestSubmit(submit);
        return true;
    """, url, code):
        raise LabError("sign-in form unavailable")
    button = "Array.from(document.querySelectorAll('button')).find(b=>b.textContent.trim()==='Sign out')"
    ready(lambda: driver.script("return !!" + button), "authenticated page unavailable", 110)
    try:
        if driver.script("return Boolean(navigator.serviceWorker.controller || document.cookie)"):
            raise LabError("unexpected browser credentials or service worker")
        if mode == "dashboard":
            original = driver.command("GET", "window")
            tab = driver.command("POST", "window/new", {"type": "tab"})["handle"]
            try:
                driver.command("POST", "window", {"handle": tab})
                driver.navigate(url)
                ready(lambda: driver.input_element("input[name=username]:enabled"), "second tab inherited sign-in")
                if driver.script("return Boolean(navigator.serviceWorker.controller || document.cookie)"):
                    raise LabError("unexpected credentials in second tab")
            finally:
                driver.command("DELETE", "window")
                driver.command("POST", "window", {"handle": original})
            if not driver.script("return !!" + button):
                raise LabError("lost foreground session")
            emit("dashboard_independent_tabs", "PASS")
        if mode == "vnc":
            ready(lambda: driver.script("""
                const b=Array.from(document.querySelectorAll('button')).find(b=>b.textContent.trim()==='Connect');
                if (!b || b.disabled) return false;
                b.click();
                return true;
            """), "VNC attach action unavailable")
        if mode != "dashboard":
            emit("dashboard_host_requested", "READY", mode=mode)
            marker = ".xterm .xterm-screen" if mode == "ssh" else "canvas"
            ready(lambda: driver.input_element(marker), "host console unavailable", 300)
            if not driver.script("return typeof NetBranchClient==='function' && typeof netbranchGenerateVNCSessionKey==='function'"):
                raise LabError("unexpected browser peer runtime")
            if mode == "ssh":
                terminal = ready(lambda: driver.input_element("textarea.xterm-helper-textarea"),
                                 "interactive terminal unavailable")
                driver.send_keys(terminal, "id -un\ue007")
                ready(lambda: driver.script("""
                    return Array.from(document.querySelectorAll('.xterm-rows > div'))
                      .some(row => row.textContent.trim() === arguments[0]);
                """, fixture["osUser"]), "shell did not confirm the authorized OS account")
            else:
                ready(lambda: driver.script("""
                    return Array.from(document.querySelectorAll('button'))
                      .some(b => b.textContent.trim()==='End session') &&
                      Array.from(document.querySelectorAll('canvas'))
                        .some(c => c.offsetWidth > 1 && c.offsetHeight > 1 && c.width > 1 && c.height > 1);
                """), "no connected remote framebuffer", 300)
    finally:
        driver.script(button + ".click()")
        ready(lambda: driver.script("return document.body.innerText.includes('Signed out.')"), "logout unconfirmed")
    emit("dashboard_" + mode, "PASS")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--tools", type=Path, required=True)
    cli.add_argument("--config", type=Path, required=True)
    args = cli.parse_args()
    try:
        require_guest()
        tools = args.tools.resolve(strict=True)
        package_integrity(tools)
        emit("dashboard_browser_artifacts_verified", "PASS", chromium=VERSION)
        info = args.config.lstat()
        if info.st_uid or info.st_mode & 0o077 or not stat.S_ISREG(info.st_mode):
            raise LabError("browser fixture credentials must be private")
        fixture = json.loads(args.config.read_text(encoding="utf-8"))
        if set(fixture) - {"origin", "username", "password", "caFile", "mode", "peerID", "osUser", "factorFile"}:
            raise LabError("unexpected browser fixture fields")
        if not re.fullmatch(r"https://[a-z0-9.-]+\.test:[0-9]+", fixture["origin"]):
            raise LabError("browser fixture must use a private .test origin")
        with tempfile.TemporaryDirectory(dir="/var/lib", prefix="dashboard-browser-") as work:
            # QEMU's staged artifact directory is private to its SSH account.
            # Use the guest root filesystem to avoid duplicating the binaries
            # or moving hundreds of MiB into the guest's temporary memory.
            browser_tools = Path(work) / "tools"
            shutil.copytree(tools, browser_tools, copy_function=os.link)
            with chromium(browser_tools, Path(work), Path(fixture["caFile"])) as driver:
                verify_browser(driver, fixture)
    except (LabError, OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        message = str(exc) if isinstance(exc, LabError) else "invalid browser fixture or browser process failure"
        emit("dashboard_browser", "FAIL", detail=message)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
