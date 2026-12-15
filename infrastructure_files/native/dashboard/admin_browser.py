# admin_browser.py|infrastructure_files/native/dashboard/admin_browser.py|rev 3.0.0
"""Run the isolated owner settings component inside a disposable QEMU browser."""
import argparse
import base64
import hashlib
import os
from pathlib import Path
import secrets
import signal
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def exercise(browser, fixture, engine):
    result = threading.Event()
    token = "/" + secrets.token_hex(20) + "/"
    script = fixture.read_bytes()
    if b"</script" in script.lower():
        raise ValueError("bundle contains an unsafe script delimiter")
    digest = base64.b64encode(hashlib.sha256(script).digest()).decode("ascii")

    class Handler(BaseHTTPRequestHandler):
        passed = False

        def log_message(self, *_):
            pass

        def do_GET(self):
            if self.path == token:
                print("Loaded test harness",flush=True)
                body = b'<!doctype html><meta charset="utf-8"><main id="root"></main><script>' + script + b'</script>'
                kind = "text/html"
            else:
                return self.send_error(404)
            self.send_response(200)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy", f"default-src 'none'; script-src 'sha256-{digest}'; connect-src 'self'")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Type", kind)
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            print("Received test response",flush=True)
            if self.path not in ("/pass", "/fail") or self.headers.get("Referer") != url:
                return self.send_error(400)
            Handler.passed = self.path == "/pass"
            self.send_response(204)
            self.end_headers()
            result.set()

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server, tempfile.TemporaryDirectory() as profile:
        url = f"http://127.0.0.1:{server.server_port}" + token
        proc = [str(browser)]
        if engine == "chromium":
            proc.extend(["--headless=new", "--disable-gpu", "--disable-background-networking",
                         "--disable-features=OptimizationGuideModelDownloading,Translate,MediaRouter",
                         "--disable-sync", "--no-first-run", "--no-proxy-server", "--disable-dev-shm-usage",
                         "--user-data-dir=" + profile])
        else:
            (Path(profile) / "user.js").write_text(
                'user_pref("browser.shell.checkDefaultBrowser",false);\n'
                'user_pref("browser.startup.page",0);\n'
                'user_pref("browser.startup.homepage_override.mstone","ignore");\n'
                'user_pref("browser.newtabpage.enabled",false);\n'
                'user_pref("dom.ipc.processCount",1);\n'
                'user_pref("dom.ipc.processPrelaunch.enabled",false);\n'
                'user_pref("browser.cache.disk.enable",false);\n'
                'user_pref("browser.aboutwelcome.enabled",false);\n'
                'user_pref("browser.sessionstore.resume_from_crash",false);\n')
            proc.extend(["-no-remote", "-headless", "-profile", profile])
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        child = subprocess.Popen([*proc, url], start_new_session=True)
        try:
            for _ in range(1200):
                if result.wait(1):
                    break
                if child.poll() is not None:
                    raise RuntimeError("browser exited early")
            if not result.is_set() or not Handler.passed:
                raise RuntimeError("component fixture was not acknowledged")
        finally:
            server.shutdown()
            if child.poll() is None:
                os.killpg(child.pid, signal.SIGTERM)
                try:
                    child.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    os.killpg(child.pid, signal.SIGKILL)
                    child.wait()
        print(f"PASS {engine} owner form, focus, duplicate submit, response loss, "
              "invalidation, role denial, tenant mismatch, stale state, redaction")


if __name__ == "__main__":
    options = argparse.ArgumentParser(description=__doc__)
    options.add_argument("engine", choices=["chromium", "firefox"])
    options.add_argument("browser", type=Path)
    options.add_argument("fixture", type=Path)
    args = options.parse_args()
    if (os.geteuid() == 0 or subprocess.check_output(["systemd-detect-virt", "--vm"]).strip() not in (b"qemu", b"kvm")
            or "VERSION_CODENAME=trixie" not in Path("/etc/os-release").read_text()):
        options.error("run as an unprivileged user in a Debian Trixie QEMU guest")
    exercise(args.browser, args.fixture, args.engine)
