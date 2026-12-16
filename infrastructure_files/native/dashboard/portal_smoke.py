# portal_smoke.py|infrastructure_files/native/dashboard/portal_smoke.py|rev 4.1.0

"""Exercise the real gateway and static SPA against isolated TLS test doubles in Debian QEMU."""

import argparse
import base64
import contextlib
import hashlib
import http.client
import importlib.util
import json
import os
import secrets
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
HOST = "console.example"
AUTHORITY = HOST + ":19443"
ORIGIN = "https://" + AUTHORITY
POST = {"Origin": ORIGIN, "Accept": "application/json"}
LOGIN = {**POST, "Content-Type": "application/json"}
USER = "operator"
SECRET = secrets.token_urlsafe(16)
CODE = "001234"
KEYS = b'{"keys":[{"kid":"test-key"}]}\n'


def require(value, label):
    if not value:
        raise RuntimeError(label)


def wait(predicate, label, seconds=60):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            value = predicate()
            if value:
                return value
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(0.25)
    raise RuntimeError(label)


def token():
    claims = json.dumps({"sub": "test", "aud": "netbranch-dashboard", "exp": int(time.time()) + 120,
                         "jti": secrets.token_hex(8)}).encode()
    return "test." + base64.urlsafe_b64encode(claims).decode().rstrip("=") + ".test"


class Fixture(BaseHTTPRequestHandler):
    # Use a generated, non-cryptographic fixture. This checks HTTP binding and
    # browser behavior. It cannot establish signature or issuer conformance.
    seen = []
    issued = []
    used = []
    violations = []
    unknown = False
    stale = False

    def log_message(self, *_):
        pass

    def reply(self, status, body, kind="application/json", extra=None):
        if not isinstance(body, bytes):
            body = json.dumps(body).encode()
        self.send_response_only(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.connection.version() != "TLSv1.3" or self.headers.get("Host") != AUTHORITY:
            Fixture.violations.append("TLS or Host")
        if self.path == "/.well-known/jwks.json":
            if self.headers.get("Authorization") or self.server.server_port != 19441:
                Fixture.violations.append("key publication")
            return self.reply(200, KEYS, extra={
                "X-WAVE-JWKS-Version": "1", "X-WAVE-JWKS-Epoch": "8", "X-WAVE-JWKS-Purpose": "sig",
                "X-WAVE-JWKS-Issuer": "https://auth.example", "X-WAVE-JWKS-SHA256": hashlib.sha256(KEYS).hexdigest(),
                "X-Test-JWKS-Private": "discard", "Age": "1" if Fixture.stale else "0",
            })
        if self.server.server_port != 19442:
            Fixture.violations.append("misrouted GET")
            return self.reply(404, {})
        if self.path.startswith("/api/"):
            if self.headers.get("Authorization", "").removeprefix("Bearer ") not in Fixture.issued:
                Fixture.violations.append("missing API bearer")
                return self.reply(401, {})
            Fixture.used.append(self.headers["Authorization"])
            user = {"name": "Test Operator", "id": "test", "role": "owner", "status": "active",
                    "is_current": True, "permissions": {}, "auto_groups": []}
            if self.path.startswith("/api/users/current"):
                return self.reply(200, user)
            if self.path.startswith("/api/users"):
                return self.reply(200, [user])
            return self.reply(200, [])
        if self.headers.get("Authorization") or self.headers.get("Cookie"):
            Fixture.violations.append("credential on static route")
        with contextlib.closing(http.client.HTTPConnection("127.0.0.1", 19647, timeout=10)) as c:
            c.request("GET", self.path)
            response = c.getresponse()
            keys = ("Content-Security-Policy", "Cache-Control", "X-Frame-Options", "Referrer-Policy")
            self.reply(response.status, response.read(), response.getheader("Content-Type"),
                       {key: response.getheader(key) for key in keys if response.getheader(key)})

    def do_POST(self):
        Fixture.seen.append(self.path)
        size = int(self.headers.get("Content-Length", "0"))
        if (self.server.server_port != 19441 or self.connection.version() != "TLSv1.3"
                or self.headers.get("Host") != AUTHORITY or self.headers.get("Origin") != ORIGIN
                or self.headers.get("Accept") != "application/json" or self.headers.get("Cookie")
                or self.headers.get("X-Forwarded-For") or self.headers.get("Forwarded")):
            Fixture.violations.append("POST metadata")
        if self.path == "/session":
            if self.headers.get("Authorization") or self.headers.get("Content-Type") != "application/json":
                Fixture.violations.append("login header")
            fields = json.loads(self.rfile.read(size))
            if fields.get("password") != SECRET or fields.get("username") != USER:
                return self.reply(401, {"error": "invalid_credentials"})
            if fields.get("totp") != CODE:
                return self.reply(401, {"error": "mfa_invalid" if fields.get("totp") else "mfa_required"})
        elif self.path in ("/session/logout", "/session/token"):
            if size or not Fixture.issued or self.headers.get("Authorization") != "Bearer " + Fixture.issued[-1]:
                Fixture.violations.append("current generation")
                return self.reply(401, {"error": "invalid_token"})
            if Fixture.unknown:
                return self.reply(503, {"error": "outcome_unknown"})
            if self.path == "/session/logout":
                return self.reply(200, {"revoked": True})
        else:
            Fixture.violations.append("misrouted POST")
            return self.reply(404, {})
        Fixture.issued.append(token())
        self.reply(200, {"access_token": Fixture.issued[-1], "expires_in": 35, "token_type": "Bearer"})


class Server(ThreadingHTTPServer):
    request_queue_size = 64

    def handle_error(self, *_):
        Fixture.violations.append("fixture error")


def start(stack, argv):
    proc = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def stop():
        proc.terminate()
        proc.wait(timeout=20)
    stack.callback(stop)
    return proc


def serve(stack, tmp, args, certificates=None):
    if certificates is None:
        cert = tmp / "cert.pem"
        key = tmp / "key.pem"
        subprocess.run(["openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                        "-x509", "-nodes", "-days", "1", "-subj", "/CN=" + HOST,
                        "-addext", "subjectAltName=DNS:" + HOST, "-keyout", key, "-out", cert],
                       check=True, stderr=subprocess.DEVNULL)
        trust = cert
    else:
        cert, key, trust = certificates
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_3
    tls.load_cert_chain(cert, key)
    for port in (19441, 19442):
        srv = stack.enter_context(Server(("127.0.0.1", port), Fixture))
        srv.socket = tls.wrap_socket(srv.socket, server_side=True)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        stack.callback(srv.shutdown)
    dashboard = tmp / "dashboard.json"
    dashboard.write_text(json.dumps({"publicOrigin": ORIGIN}))
    dashboard.chmod(0o600)
    guard = tmp / "guard.json"
    endpoint = {"serverName": HOST, "ca": str(trust)}
    guard.write_text(json.dumps({
        "version": 2, "role": "dashboard", "replicas": 1, "publicOrigin": ORIGIN, "listen": "127.0.0.1:19443",
        "readiness": "127.0.0.1:19445", "certificate": str(cert),
        "portal": {**endpoint, "address": "127.0.0.1:19441"},
        "traefik": {**endpoint, "address": "127.0.0.1:19442"},
    }))
    start(stack, ["python3", "-I", HERE / "serve.py", "--site", args.site, "--config", dashboard])
    start(stack, [args.guard, "-config", guard, "-key", key])
    wait(lambda: get("127.0.0.1", 19445, "/ready")[0] == 204, "gateway key health")
    wait(lambda: get("127.0.0.1", 19647, "/")[0] == 200, "static readiness")
    return cert


def get(host, port, target, method="GET", body=None):
    with contextlib.closing(http.client.HTTPConnection(host, port, timeout=90)) as c:
        c.request(method, target, body=body, headers={"Content-Type": "application/json"})
        response = c.getresponse()
        return response.status, response.read()


def gateway_checks(cert):
    tls = ssl.create_default_context(cafile=str(cert))
    tls.minimum_version = ssl.TLSVersion.TLSv1_3

    def send(path, method="GET", headers=None, body=b"", extra=None):
        with socket.create_connection(("127.0.0.1", 19443), timeout=15) as tcp:
            with tls.wrap_socket(tcp, server_hostname=HOST) as conn:
                lines = [method + " " + path + " HTTP/1.1", "Host: " + AUTHORITY, "Connection: close",
                         "Content-Length: " + str(len(body))]
                lines.extend(k + ": " + v for k, v in (headers or {}).items())
                conn.sendall(("\r\n".join(lines + (extra or [])) + "\r\n\r\n").encode() + body)
                response = http.client.HTTPResponse(conn)
                response.begin()
                return response.status, response.headers, response.read()

    status, headers, html = send("/")
    require(status == 200 and b'integrity="sha384-' in html and headers["X-Frame-Options"] == "DENY"
            and "worker-src 'none'" in headers["Content-Security-Policy"]
            and headers["Cache-Control"] == "no-store", "static export policy")
    status, headers, keys = send("/.well-known/jwks.json")
    require(status == 200 and keys == KEYS and headers["X-WAVE-JWKS-Epoch"] == "8"
            and headers["X-WAVE-JWKS-SHA256"] == hashlib.sha256(KEYS).hexdigest()
            and "X-Test-JWKS-Private" not in headers, "key publication")
    Fixture.stale = True
    require(send("/.well-known/jwks.json")[0] == 503, "cached publication accepted")
    Fixture.stale = False
    for path in ("/private/decide", "/private/poll", "/nb-auth", "/nb-silent-auth", "/oauth2", "/api/mcp", "/session/admission",
                 "/session?x=y", "/session/", "/session/token", "/setup", "/invite", "/peer/rdp", "/peer/ssh/other", "/other.wasm",
                 "/.well-known/openid-configuration", "/management.ProxyService/Connect",
                 "/%73ession", "//session", "/other/../session", "/session%2ftoken"):
        require(send(path)[0] >= 400, "unexpected route")
    for page in ("/peer/ssh", "/peer/vnc"):
        status, headers, html = send(page)
        require(status == 200 and b'integrity="sha384-' in html and
                "'wasm-unsafe-eval'" in headers["Content-Security-Policy"], "host page unavailable")
    body = json.dumps({"username": USER, "password": SECRET, "totp": CODE}).encode()
    for headers, extra in (({**LOGIN, "Origin": "https://other.example"}, []),
                           ({**LOGIN, "Authorization": "Bearer x.y.z"}, []),
                           ({**LOGIN, "Cookie": "test=0"}, []),
                           (LOGIN, ["Origin: " + ORIGIN]), (LOGIN, ["Accept: application/json"]),
                           (LOGIN, ["Transfer-Encoding: chunked"])):
        require(send("/session", "POST", headers, body, extra)[0] >= 400, "ambiguous request")
    require(send("/session", "OPTIONS", LOGIN)[0] >= 400, "preflight")
    require(send("/session", "POST", LOGIN, b'{"username":"a","username":"b","password":"x","totp":""}')[0]
            == 400, "duplicate credential")
    require(not Fixture.seen, "unexpected upstream request")
    for attempt in range(4):
        require(send("/session", "POST", {**LOGIN, "X-Forwarded-For": "192.0.2." + str(attempt)}, body)[0]
                == 200, "login")
    require(send("/session", "POST", LOGIN, body)[0] == 429, "rate limit")
    for path in ("/session/token", "/session/logout"):
        auth = {**POST, "Authorization": "Bearer " + Fixture.issued[-1]}
        require(send(path, "POST", auth, b"{}")[0] == 400, "unexpected session body")
        require(send(path, "POST", auth, extra=["Authorization: Bearer x.y.z"])[0] == 400, "duplicate bearer")
        require(send(path, "POST", auth)[0] == 200, "session operation")
    Fixture.unknown = True
    auth = {**POST, "Authorization": "Bearer " + Fixture.issued[-1]}
    require(send("/session/logout", "POST", auth)[0] == 503, "ambiguous logout")
    require(Fixture.seen == ["/session"] * 4 + ["/session/token", "/session/logout", "/session/logout"],
            "unexpected replay")
    print("PASS TLS 1.3, health, publication, static policy, exact routes, headers, framing, quota, rotation and logout")


def check_routes(tmp):
    path = HERE.parent / "edge.py"
    spec = importlib.util.spec_from_file_location("edge", path)
    edge = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(edge)
    cfg = json.loads((HERE.parent / "edge.example.json").read_text())["edge"]
    rendered = edge.render_config(cfg, tmp)
    dynamic = json.loads(rendered[edge.ROUTES_FILE])
    services = dynamic["http"]["services"]
    require(dynamic["tls"]["options"]["default"]["minVersion"] == "VersionTLS13", "edge TLS")
    require(services["management-web"]["loadBalancer"]["healthCheck"]["status"] == 204, "health")
    require(len(services["relay"]["loadBalancer"]["servers"]) == 1, "single relay")
    cfg["combined"] = ["10.1.1.1:33073", "10.1.1.2:33073"]
    try:
        edge.render_config(cfg, tmp)
    except edge.EdgeError:
        pass
    else:
        raise RuntimeError("plaintext remote management accepted")
    cfg["backend_tls"] = dict(ca_file="/etc/netbranch/ca.pem", management="management.example",
                              signal="signal.example", relay="relay.example")
    routes = json.loads(edge.render_config(cfg, tmp)[edge.ROUTES_FILE])
    service = routes["http"]["services"]["management-grpc"]["loadBalancer"]
    require(service["serversTransport"] == "management" and service["servers"][0]["url"].startswith("https://"),
            "remote management transport")
    print("PASS edge rendering, plaintext refusal, verified backend transport and single relay")


def browser_checks(stack, tmp, cert, chrome=None):
    # Pin just the disposable test certificate, never disable CA checks globally.
    public = subprocess.check_output(["openssl", "x509", "-pubkey", "-noout", "-in", cert])
    der = subprocess.check_output(["openssl", "pkey", "-pubin", "-outform", "DER"], input=public)
    pin = base64.b64encode(hashlib.sha256(der).digest()).decode()
    start(stack, ["chromedriver", "--port=19444", "--silent"])

    def webdriver(target, data=None):
        code, body = get("127.0.0.1", 19444, target, "POST" if data is not None else "GET",
                         None if data is None else json.dumps(data))
        require(code == 200, "WebDriver command failed on " + target.split("/")[-1])
        return json.loads(body)["value"]

    wait(lambda: webdriver("/status").get("ready"), "driver startup")
    flags = ["--headless=new", "--disable-gpu", "--disable-background-networking", "--disable-sync",
             "--no-first-run", "--no-proxy-server", "--disable-dev-shm-usage",
             "--user-data-dir=" + str(tmp / "browser"),
             "--host-resolver-rules=MAP " + HOST + " 127.0.0.1",
             "--ignore-certificate-errors-spki-list=" + pin]
    caps = {"browserName": "chrome", "goog:chromeOptions": {"args": flags}}
    if chrome:
        caps["goog:chromeOptions"]["binary"] = str(chrome.resolve(strict=True))
    browser = webdriver("/session", {"capabilities": {"alwaysMatch": caps}})
    session = "/session/" + browser["sessionId"]
    stack.callback(get, "127.0.0.1", 19444, session, "DELETE")
    print("Chromium", browser["capabilities"]["browserVersion"], flush=True)
    webdriver(session + "/url", {"url": ORIGIN + "/"})

    def js(script, *args):
        return webdriver(session + "/execute/sync", {"script": script, "args": list(args)})

    def submit(code):
        for name, value in (("username", USER), ("password", SECRET), ("totp", code)):
            field = webdriver(session + "/element", {"using": "css selector", "value": "input[name=" + name + "]"})
            key = next(iter(field.values()))
            if value:
                webdriver(session + "/element/" + key + "/value", {"text": value})
        webdriver(session + "/element/" + key + "/value", {"text": "\ue007"})

    def signed_in():
        return js('return Array.from(document.querySelectorAll("button")).some(x=>x.textContent==="Sign out")')

    def signout():
        js('Array.from(document.querySelectorAll("button")).find(x=>x.textContent==="Sign out").click()')

    wait(lambda: js('return !!document.querySelector("input[name=username]:enabled")'), "sign-in form")
    require(js("return document.activeElement.name === 'username'"), "initial focus")
    for width, height in ((1280, 800), (1440, 900)):
        webdriver(session + "/window/rect", {"width": width, "height": height})
        wait(lambda: js("return innerWidth >= arguments[0] - 32 && innerWidth <= arguments[0] + 5 && "
                        "document.documentElement.scrollWidth <= innerWidth && "
                        "Array.from(document.querySelectorAll('input')).every(x=>"
                        "x.getBoundingClientRect().right<=innerWidth && x.getBoundingClientRect().left>=0)",
                        width), "sign-in viewport")
    print("PASS Chromium desktop layouts at 1280 and 1440", flush=True)
    submit("")
    wait(lambda: js('return document.body.innerText.includes("verification code is required")'), "factor challenge")
    require(js('return !document.querySelector("input[name=password]").value && !document.querySelector("input[name=totp]").value'),
            "credential fields were not cleared")
    submit("000000")
    wait(lambda: js('return document.body.innerText.includes("Verification failed")'), "wrong factor")
    submit(CODE)
    wait(signed_in, "authenticated Dashboard")
    wait(lambda: Fixture.used, "authenticated API")
    require(js('return !navigator.serviceWorker.controller && !document.cookie'), "worker or cookie found")
    require(js('return arguments[0].every(v=>![location.href,document.documentElement.outerHTML,'
               'JSON.stringify(localStorage),JSON.stringify(sessionStorage)].some(s=>s.includes(v)))',
               [SECRET, CODE, *Fixture.issued]), "credential persistence")
    wait(lambda: len(Fixture.issued) == 2, "single renewal", 75)
    signout()
    wait(lambda: js('return document.body.innerText.includes("Signed out.")'), "confirmed revocation")
    require(Fixture.seen == ["/session"] * 3 + ["/session/token", "/session/logout"], "unexpected retry")
    Fixture.unknown = True
    submit(CODE)
    wait(signed_in, "fresh sign-in")
    signout()
    wait(lambda: js('return document.body.innerText.includes("unconfirmed")'), "unknown revocation")
    require(Fixture.seen.count("/session/logout") == 2, "replayed logout")
    print("PASS Chromium keyboard, MFA, leading zeroes, API header, storage, renewal and sign-out")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--site", type=Path, required=True)
    parser.add_argument("--guard", type=Path, required=True)
    parser.add_argument("--browser", action="store_true")
    parser.add_argument("--chrome-bin", type=Path, help="pinned Chromium executable")
    args = parser.parse_args()
    require(subprocess.check_output(["systemd-detect-virt", "--vm"]).strip() in (b"qemu", b"kvm")
            and 'VERSION_CODENAME=trixie' in Path("/etc/os-release").read_text(), "requires Trixie QEMU")
    require(os.geteuid() != 0, "run as a non-root guest user")
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmpdir, contextlib.ExitStack() as stack:
        tmp = Path(tmpdir)
        check_routes(tmp)
        cert = serve(stack, tmp, args)
        if args.browser:
            browser_checks(stack, tmp, cert, args.chrome_bin)
        else:
            gateway_checks(cert)
        require(not Fixture.violations, "unexpected upstream metadata or routing")
        print("PASS no credentials reached static or key routes")


if __name__ == "__main__":
    main()
