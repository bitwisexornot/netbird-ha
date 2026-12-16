# dashboard_transport.py|tests/integration/guest/dashboard_transport.py|rev 4.1.0
"""Verify the installed browser module through the loopback static service."""

import gzip
import hashlib
import http.client
import json
from pathlib import Path

from stage01 import LabError, emit, require_guest


def check(method, accept, status, coding, expected):
    client = http.client.HTTPConnection("127.0.0.1", 19647, timeout=90)
    try:
        client.putrequest(method, "/netbranch.wasm", skip_accept_encoding=True)
        if accept is not None:
            client.putheader("Accept-Encoding", accept)
        client.endheaders()
        response = client.getresponse()
        if (response.status != status or response.getheader("Vary") != "Accept-Encoding"
                or response.getheader("Content-Encoding") != coding):
            raise LabError("module content negotiation failed")
        size = int(response.getheader("Content-Length"))
        if status == 200 and response.getheader("Content-Type") != "application/wasm":
            raise LabError("module media type mismatch")
        if method == "HEAD" or status != 200:
            if response.read():
                raise LabError("unexpected module response body")
            return size
        body = gzip.GzipFile(fileobj=response, mode="rb") if coding else response
        digest = hashlib.sha256()
        while chunk := body.read(1 << 20):
            digest.update(chunk)
        if digest.hexdigest() != expected:
            raise LabError("module digest differs from signed export")
        return size
    finally:
        client.close()


def main():
    require_guest()
    metadata = Path("/srv/netbranch/site/licenses/versions.json")
    digest = json.loads(metadata.read_bytes())["browserPeerSHA256"]["netbranch.wasm"]
    raw = check("GET", None, 200, None, digest)
    compressed = check("GET", "br, gzip, deflate", 200, "gzip", digest)
    if not 0 < compressed < raw:
        raise LabError("unexpected encoded length")
    for accept, coding, status, size in (
        ("GZIP", "gzip", 200, compressed),
        ("*;q=0.4", "gzip", 200, compressed),
        ("gzip;q=0, *;q=1", None, 200, raw),
        ("identity;q=1, gzip;q=0.5", None, 200, raw),
        ("identity;q=0, gzip;q=0", None, 406, 0),
        ("*;q=0", None, 406, 0),
    ):
        if check("HEAD", accept, status, coding, digest) != size:
            raise LabError("representation size differs between GET and HEAD")
    emit("dashboard_transport", "PASS", raw=raw, gzip=compressed, sha256=digest)


if __name__ == "__main__":
    main()
