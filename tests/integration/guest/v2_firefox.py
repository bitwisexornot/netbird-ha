# v2_firefox.py|tests/integration/guest/v2_firefox.py|rev 2.1.0
"""Run Firefox ESR and the Dashboard gateway together in the isolated Debian guest."""

import argparse
import contextlib
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time

import websocket


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


class Browser:
    """Minimal WebDriver BiDi client. Do not put command payloads into failure messages."""

    def __init__(self, stack, profile, cert):
        profile.mkdir(mode=0o700)
        store = "sql:" + str(profile)
        subprocess.run(["certutil", "-N", "--empty-password", "-d", store], check=True)
        subprocess.run(["certutil", "-A", "-d", store, "-n", "Disposable portal", "-t", "C,,",
                        "-i", str(cert)], check=True)
        # Conserve memory in the small full-system guest. Keep site isolation,
        # certificate verification and browser sandboxing enabled.
        prefs = {"dom.ipc.processPrelaunch.enabled": False, "dom.ipc.processCount": 1,
                 "dom.ipc.processCount.webIsolated": 1, "browser.cache.memory.capacity": 8192,
                 "network.proxy.type": 0, "network.trr.mode": 5, "browser.shell.checkDefaultBrowser": False,
                 "datareporting.policy.dataSubmissionEnabled": False, "toolkit.telemetry.enabled": False,
                 "browser.startup.homepage_override.mstone": "ignore", "browser.startup.page": 0,
                 "browser.newtabpage.enabled": False, "browser.safebrowsing.downloads.remote.enabled": False,
                 "browser.search.update": False, "app.update.auto": False, "signon.rememberSignons": False}
        (profile / "user.js").write_text("".join(f"user_pref({json.dumps(k)}, {json.dumps(v)});\n"
                                                  for k, v in prefs.items()))
        process = subprocess.Popen(["firefox-esr", "--headless", "--no-remote", "--profile", profile,
                                    "--remote-debugging-port", "19448", "about:blank"],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        def stop():
            process.terminate()
            try:
                process.wait(timeout=12)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()

        stack.callback(stop)
        deadline = time.monotonic() + 105
        while time.monotonic() < deadline and process.poll() is None:
            try:
                self.ws = websocket.create_connection("ws://127.0.0.1:19448/session", timeout=30,
                                                      suppress_origin=True, http_no_proxy=["127.0.0.1"])
                break
            except (OSError, websocket.WebSocketException):
                time.sleep(0.5)
        else:
            raise RuntimeError("local Firefox startup timed out")
        stack.callback(self.ws.close)
        self.ws.settimeout(120)
        self.seq = 0
        result = self.call("session.new", capabilities={"alwaysMatch": {"acceptInsecureCerts": False}})
        require(not result["capabilities"]["acceptInsecureCerts"], "TLS validation disabled")
        print("Firefox", result["capabilities"]["browserVersion"], flush=True)
        self.tab = self.call("browsingContext.getTree")["contexts"][0]["context"]

    def call(self, method, **params):
        self.seq += 1
        self.ws.send(json.dumps({"id": self.seq, "method": method, "params": params}))
        while True:
            response = json.loads(self.ws.recv())
            if response.get("id") == self.seq:
                require(response.get("type") == "success", "BiDi failure for " + method + " (" + str(response.get("error", "unknown")) + ")")
                return response["result"]

    def check(self, expr):
        value = self.call("script.evaluate", expression=expr, target={"context": self.tab}, awaitPromise=True)
        require(value["type"] == "success", "page script failed")
        return value["result"].get("value")

    def type_text(self, field, value):
        self.check(f'document.querySelector("input[name={field}]").focus()')
        actions = [{"type": event, "value": c} for c in value for event in ("keyDown", "keyUp")]
        self.call("input.performActions", context=self.tab, actions=[{"type": "key", "id": "kb", "actions": actions}])


def browser_certificate(tmp, host):
    """Issue a fixture server leaf with a distinct temporary root trusted only by this browser."""
    ca, issuer = tmp / "root.pem", tmp / "root-key.pem"
    leaf, key = tmp / "leaf.pem", tmp / "leaf-key.pem"
    csr, extensions = tmp / "leaf.csr", tmp / "leaf.cnf"
    extensions.write_text(f"basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:{host}\n"
                          "extendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature\n")
    base = ["openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
    subprocess.run([*base, "-x509", "-days", "2", "-subj", "/CN=Disposable Browser Root",
                    "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign",
                    "-keyout", issuer, "-out", ca], check=True, stderr=subprocess.DEVNULL)
    subprocess.run([*base, "-subj", "/CN=" + host, "-keyout", key, "-out", csr],
                   check=True, stderr=subprocess.DEVNULL)
    subprocess.run(["openssl", "x509", "-req", "-days", "1", "-in", csr, "-CA", ca, "-CAkey", issuer,
                    "-CAcreateserial", "-out", leaf, "-extfile", extensions],
                   check=True, stderr=subprocess.DEVNULL)
    issuer.unlink()
    return leaf, key, ca


def exercise(browser, fixture):
    browser.call("browsingContext.navigate", context=browser.tab, url=fixture.ORIGIN + "/", wait="interactive")
    js = browser.check
    form = '!!document.querySelector("input[name=username]:enabled")'
    signed_in = 'Array.from(document.querySelectorAll("button")).some(b => b.textContent==="Sign out")'
    fixture.wait(lambda: js(form), "sign-in form", 90)
    require(js("document.activeElement.name==='username'"), "keyboard focus")
    for width, height in ((1280, 800), (1440, 900)):
        browser.call("browsingContext.setViewport", context=browser.tab, viewport={"width": width, "height": height})
        fixture.wait(lambda: js(f"innerWidth === {width} && document.documentElement.scrollWidth <= innerWidth && "
                                "Array.from(document.querySelectorAll('input')).every(x=>"
                                "x.getBoundingClientRect().right<=innerWidth && x.getBoundingClientRect().left>=0)"),
                     "sign-in viewport")
    print("PASS Firefox desktop layouts at 1280 and 1440", flush=True)
    for code in ("000000", fixture.CODE):
        for field, value in (("username", fixture.USER), ("password", fixture.SECRET), ("totp", code + "\ue007")):
            browser.type_text(field, value)
        if code != fixture.CODE:
            fixture.wait(lambda: js('document.body.innerText.includes("Verification failed")'), "invalid MFA")
            require(js('!document.querySelector("input[name=password]").value && '
                       '!document.querySelector("input[name=totp]").value'), "secret clearing")
    fixture.wait(lambda: js(signed_in), "Dashboard login", 75)
    fixture.wait(lambda: fixture.Fixture.used, "authenticated API access")
    require(js("!navigator.serviceWorker.controller && !document.cookie"), "cookie or worker")
    sentinels = json.dumps([fixture.SECRET, fixture.CODE, *fixture.Fixture.issued])
    require(js(sentinels + ".every(v=>![location.href, document.documentElement.outerHTML,"
               "JSON.stringify(localStorage), JSON.stringify(sessionStorage)].some(s=>s.includes(v)))"),
            "sensitive browser persistence")
    fixture.wait(lambda: len(fixture.Fixture.issued) == 2, "foreground renewal", 75)
    require(fixture.Fixture.seen.count("/session/token") == 1, "duplicate renewal")
    require(js(signed_in), "renewal lost the tab")
    print("PASS Firefox foreground renewal", flush=True)
    original = browser.tab
    browser.tab = browser.call("browsingContext.create", type="tab")["context"]
    browser.call("browsingContext.navigate", context=browser.tab, url=fixture.ORIGIN + "/", wait="interactive")
    fixture.wait(lambda: js(form), "independent tab sign-in", 90)
    browser.call("browsingContext.close", context=browser.tab)
    browser.tab = original
    browser.call("browsingContext.activate", context=original)
    require(js(signed_in), "original tab must retain its own session")
    js('Array.from(document.querySelectorAll("button")).find(b=>b.textContent==="Sign out").click()')
    fixture.wait(lambda: js('document.body.innerText.includes("Signed out.")'), "explicit logout")
    require(fixture.Fixture.seen.count("/session/logout") == 1, "duplicate or missing logout")
    require(not fixture.Fixture.violations, "unexpected upstream metadata or routing")
    print("PASS keyboard MFA, API bearer, storage, independent tabs and logout", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--site", type=Path, required=True)
    parser.add_argument("--guard", type=Path, required=True)
    parser.add_argument("--dashboard", type=Path, required=True, help="native/dashboard from this exact checkout")
    args = parser.parse_args()
    require(subprocess.check_output(["systemd-detect-virt", "--vm"]).strip() in (b"qemu", b"kvm")
            and 'VERSION_CODENAME=trixie' in Path("/etc/os-release").read_text(), "requires Trixie QEMU")
    require(os.geteuid() != 0, "run as a non-root guest user")
    os.umask(0o077)
    spec = importlib.util.spec_from_file_location("portal_smoke", args.dashboard / "portal_smoke.py")
    fixture = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fixture)
    require(socket.gethostbyname(fixture.HOST) == "127.0.0.1", "pin fixture name to loopback")
    with tempfile.TemporaryDirectory() as root, contextlib.ExitStack() as stack:
        tmp = Path(root)
        issued = browser_certificate(tmp, fixture.HOST)
        fixture.serve(stack, tmp, args, certificates=issued)
        exercise(Browser(stack, tmp / "firefox", issued[2]), fixture)


if __name__ == "__main__":
    main()
