# tests/integration/guest/dashboard_browser.py | rev 1.0.0
# Copyright 2024-2027 Brian Verre, All Rights Reserved.

"""Verify the native Dashboard in a real Chromium browser inside QEMU."""

import argparse
import hashlib
import json
import os
import pwd
import re
import shutil
import socket
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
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
            with self.opener.open(request, timeout=70) as response:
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

    def read_performance(self, state):
        for value in self.command("POST", "se/log", {"type": "performance"}):
            message = json.loads(value["message"])["message"]
            if message["method"] == "Network.requestWillBeSent":
                url = urlsplit(message["params"]["request"]["url"])
                state["callback"] |= url.path == "/nb-auth" and "code=" in url.query
            if message["method"] != "Network.responseReceived":
                continue
            response = message["params"]["response"]
            url = urlsplit(response["url"])
            if response["status"] == 200:
                state["responses"].add(url.path)
                if url.path == "/api/users/current":
                    state["ownerRequest"] = message["params"]["requestId"]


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
    if process.wait(timeout=12) != 0:
        raise LabError("could not install the fixture CA into Chromium's NSS database")


def ready(check, description, deadline=70):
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
    end = time.monotonic() + 65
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
    run_certutil(tools, work, ["-N", "--empty-password", "-d", f"sql:{database}"])
    run_certutil(tools, work, ["-A", "-i", certificate, "-n", "Stage 06 fixture CA",
                              "-t", "C,,", "-d", f"sql:{database}"])
    debugger_port = free_port()
    args = ["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu", "--renderer-process-limit=1",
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
        ready(lambda: driver.call("GET", "/status").get("ready"), "ChromeDriver did not become ready", 25)
        session = driver.call("POST", "/session", {"capabilities": {"alwaysMatch": {
            "browserName": "chrome",
            "acceptInsecureCerts": False,
            "pageLoadStrategy": "eager",
            "goog:chromeOptions": {"debuggerAddress": f"127.0.0.1:{debugger_port}"},
            "goog:loggingPrefs": {"performance": "ALL"},
        }}})
        driver.session = session["sessionId"]
        browser = session["capabilities"]["browserVersion"]
        if browser != VERSION:
            raise LabError("unexpected running Chromium version")
        driver.command("POST", "timeouts", {"script": 60000, "pageLoad": 60000, "implicit": 0})
        emit("stage06_dashboard_chromium_started", "PASS", chromium=browser)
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
    origin = fixture["origin"]
    driver.navigate(origin + "/")
    login = ready(lambda: driver.input_element('input[name="login"],input[type="email"]'),
                  "Dashboard did not redirect to the embedded Dex login form")
    location = urlsplit(driver.command("GET", "url"))
    if f"{location.scheme}://{location.netloc}" != origin or not location.path.startswith("/oauth2/"):
        raise LabError("dashboard redirected outside the fixture HTTPS issuer")
    password = driver.input_element('input[type="password"]')
    submit = driver.input_element('button[type="submit"],input[type="submit"]')
    if not password or not submit:
        raise LabError("embedded Dex login form is incomplete")
    driver.send_keys(login, fixture["email"])
    driver.send_keys(password, fixture["password"])
    driver.click(submit)
    state = {"callback": False, "responses": set()}

    def authenticated():
        driver.read_performance(state)
        return state["callback"] and "/api/accounts" in state["responses"]

    ready(authenticated, "Dashboard did not complete the HTTPS OAuth callback and load account data")
    expected_owner = fixture.get("ownerID")
    if expected_owner and state.get("ownerRequest"):
        body = driver.command("POST", "chromium/send_command_and_get_result", {
            "cmd": "Network.getResponseBody", "params": {"requestId": state["ownerRequest"]},
        })
        if json.loads(body["body"]).get("id") != expected_owner:
            raise LabError("Dashboard loaded a different authenticated user")
    driver.navigate(origin + "/peers")

    def peer_page():
        driver.read_performance(state)
        return "/api/peers" in state["responses"] and driver.script(
            "return location.pathname === '/peers' && /Peers/.test(document.body.innerText)"
        )

    ready(peer_page, "Dashboard peer view did not load through the native edge")
    emit("stage06_dashboard_browser_oidc_account_and_peers", "PASS", chromium=VERSION)

    checks = driver.script("""
        const done = arguments[arguments.length - 1];
        Promise.all([
            fetch('/nb-silent-auth'), fetch('/no-such-dashboard-asset.js'),
            fetch('/netbird-runtime-config.js'), navigator.serviceWorker.getRegistrations(),
        ]).then(async ([callback, missing, configResponse, registrations]) => {
            const csp = callback.headers.get('content-security-policy') || '';
            window.nbInlineRan = false;
            const injected = document.createElement('script');
            injected.textContent = 'window.nbInlineRan = true';
            document.head.appendChild(injected);
            const config = window.netbirdPublicConfig;
            done({
                secure: window.isSecureContext,
                callback: callback.status === 200 && callback.headers.get('content-type').startsWith('text/html'),
                missing: missing.status === 404,
                config: config.apiOrigin === location.origin && !Object.hasOwn(config, 'authClientSecret')
                    && configResponse.headers.get('cache-control') === 'no-store',
                csp: csp.includes("script-src 'self' 'wasm-unsafe-eval'") && !window.nbInlineRan,
                worker: registrations.length === 0 && csp.includes("worker-src 'none'"),
            });
        }).catch(() => done(null));
    """, asynchronous=True)
    if not checks or not all(checks.values()):
        raise LabError("Dashboard public configuration, callback fallback, CSP or worker check failed")
    emit("stage06_dashboard_browser_csp_oidc_worker_and_static", "PASS")

    wasm = driver.script("""
        const done = arguments[arguments.length - 1];
        const script = document.createElement('script');
        script.src = '/wasm_exec.js';
        script.onerror = () => done(false);
        script.onload = async () => {
            try {
                const response = await fetch('/netbird.wasm');
                if (response.headers.get('content-type') !== 'application/wasm') return done(false);
                const go = new window.Go();
                const wasm = await WebAssembly.instantiateStreaming(response, go.importObject);
                void go.run(wasm.instance);
                done(await new Promise((resolve) => {
                    let i = 0;
                    const loop = setInterval(() => {
                        if (window.NetBirdClient || ++i === 80) {
                            clearInterval(loop);
                            resolve(Boolean(window.NetBirdClient));
                        }
                    }, 100);
                }));
            } catch (_) { done(false); }
        };
        document.head.appendChild(script);
    """, asynchronous=True)
    if not wasm:
        raise LabError("pinned Dashboard WASM client and runtime did not initialize")
    emit("stage06_dashboard_browser_wasm_runtime", "PASS", client="0.85.1")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--tools", type=Path, required=True)
    cli.add_argument("--config", type=Path, required=True)
    args = cli.parse_args()
    try:
        require_guest()
        tools = args.tools.resolve(strict=True)
        package_integrity(tools)
        emit("stage06_dashboard_browser_artifacts_verified", "PASS", chromium=VERSION)
        if args.config.stat().st_mode & 0o077:
            raise LabError("browser fixture credentials must be private")
        fixture = json.loads(args.config.read_text(encoding="utf-8"))
        if set(fixture) - {"origin", "email", "password", "caFile", "ownerID"}:
            raise LabError("unexpected browser fixture fields")
        if not re.fullmatch(r"https://[a-z0-9.-]+\.test:[0-9]+", fixture["origin"]):
            raise LabError("browser fixture must use a private .test origin")
        with tempfile.TemporaryDirectory(dir="/var/lib", prefix="stage06-dashboard-browser-") as work:
            # QEMU's staged artifact directory is private to its SSH account.
            # Use the guest root filesystem to avoid duplicating the binaries
            # or moving hundreds of MiB into the guest's temporary memory.
            browser_tools = Path(work) / "tools"
            shutil.copytree(tools, browser_tools, copy_function=os.link)
            with chromium(browser_tools, Path(work), Path(fixture["caFile"])) as driver:
                verify_browser(driver, fixture)
    except (LabError, OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        message = str(exc) if isinstance(exc, LabError) else "invalid browser fixture or browser process failure"
        emit("stage06_dashboard_browser", "FAIL", detail=message)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
