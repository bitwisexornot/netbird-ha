# revision_issuer.py|tests/integration/guest/revision_issuer.py|rev 1.0.0

"""Synthetic key publisher for a disposable QEMU guest, without an account or login service."""

import base64
import contextlib
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import ssl
import threading
import time
import uuid

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

from revision_postgresql import CA, WORK

SUBJECT = "00000000-0000-4000-8000-000000000001"
ISSUER = "https://auth.example"
TENANT = "site-test"
DASHBOARD = "netbranch-dashboard"
JWKS = "/.well-known/jwks.json"
ORIGIN = "https://console.example"
PROFILE = {
    "version": 1, "issuer": ISSUER, "jwksURL": ORIGIN + JWKS, "caFile": str(CA),
    "dashboardOrigin": ORIGIN, "clientOrigin": "https://client-login.example", "tenant": TENANT,
    "refreshSeconds": 240, "maxStaleSeconds": 300, "peerLeaseSeconds": 900,
}


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("ascii")


class Signer:
    def __init__(self):
        self._key = ec.generate_private_key(ec.SECP256R1())
        numbers = self._key.public_key().public_numbers()
        self.body = encode({"keys": [{
            "kid": "primary", "use": "sig", "alg": "ES256", "kty": "EC", "crv": "P-256",
            "x": b64url(numbers.x.to_bytes(32, "big")), "y": b64url(numbers.y.to_bytes(32, "big")),
        }]}) + b"\n"
        self.digest = hashlib.sha256(self.body).hexdigest()
        self.published = threading.Event()

    def token(self, **overrides):
        now = int(time.time()) - 1
        claims = {
            "iss": ISSUER, "sub": SUBJECT, "aud": DASHBOARD, "iat": now, "exp": now + 900,
            "jti": str(uuid.uuid4()), "groups": [], "preferred_username": "example-owner",
            "name": "Lab Owner", "email": "owner@example.test",
        }
        claims.update(overrides)
        header = {"kid": "primary", "typ": "JWT", "alg": "ES256"}
        message = b64url(encode(header)) + "." + b64url(encode(claims))
        der = self._key.sign(message.encode("ascii"), ec.ECDSA(hashes.SHA256()))
        r, s = utils.decode_dss_signature(der)
        return message + "." + b64url(r.to_bytes(32, "big") + s.to_bytes(32, "big"))


@contextlib.contextmanager
def publisher(epoch):
    signer = Signer()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.path != JWKS or self.headers.get("Host") != "console.example":
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(signer.body)))
            self.send_header("X-WAVE-JWKS-Version", "1")
            self.send_header("X-WAVE-JWKS-Issuer", ISSUER)
            self.send_header("X-WAVE-JWKS-Purpose", "sig")
            self.send_header("X-WAVE-JWKS-Epoch", str(epoch))
            self.send_header("X-WAVE-JWKS-SHA256", signer.digest)
            self.end_headers()
            self.wfile.write(signer.body)
            signer.published.set()

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(WORK / "portal.crt", WORK / "portal.key")
    with ThreadingHTTPServer(("127.0.0.1", 443), Handler) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield signer
        finally:
            server.shutdown()
            thread.join(timeout=10)
