# review.py|management/internals/modules/mcpapi/review.py|rev 3.0.0
"""Offline drift check using the checked-out Management and shared trees."""
import collections
import hashlib
import json
import pathlib
import re
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[3]
SPEC = ROOT / "shared/management/http/api/openapi.yml"


def verify():
    ledger = json.loads((HERE / "catalog-review.json").read_bytes())
    for name, digest in ledger["reviewedSHA256"].items():
        if hashlib.sha256((ROOT / name).read_bytes()).hexdigest() != digest:
            raise ValueError(f"review required before changing {name}")
    # The strict path and method matching is valid for the exact pinned spec.
    # Any future layout change invalidates the digest above first.
    methods = set()
    path = None
    for line in SPEC.read_text().splitlines():
        if line.startswith("  /"):
            path = line[2:].removesuffix(":")
        if path and (match := re.fullmatch(r"    (get|post|put|delete):", line)):
            methods.add((path, match[1].upper()))
    projected = 0
    rows = ledger["operations"]
    if collections.Counter(row["kind"] for row in rows) != ledger["counts"]:
        raise ValueError("historical constructor drift")
    for row in rows:
        if (row["route"], row["method"]) not in methods:
            raise ValueError(f"undocumented REST operation {row['oldName']}")
        if row["decision"] == "deny":
            continue
        projected += 1
        owner = row["owner"].split("/")[1]
        code = (ROOT / f"management/server/http/handlers/{owner}/{owner}_handler.go").read_text()
        path = re.escape(row["route"].removeprefix("/api"))
        if not re.search(r'HandleFunc\("' + path + r'",[^)]+\)\.\s*Methods\([^)]*"GET"', code):
            raise ValueError(f"missing registered handler for {row['oldName']}")
    if len(rows) != 75 or projected != 6:
        raise ValueError("unexpected catalog size")
    print("75 REST operations, 6 projected reads and 69 exclusions match the pinned sources")
    return ledger


def donor(ledger):
    def original(name):
        return subprocess.check_output(["git", "show", ledger["donor"] + ":" + name], cwd=ROOT)

    for name, digest in ledger["donorSHA256"].items():
        if hashlib.sha256(original(name)).hexdigest() != digest:
            raise ValueError(f"unexpected donor hash for {name}")
    source = original("management/internals/modules/mcpapi/catalog.go").decode()
    found = re.findall(r'\n\s*(read|create|update|remove)\("([a-z_0-9]+)",', source)
    expected = [(r["kind"], r["oldName"]) for r in ledger["operations"]]
    if found != expected:
        raise ValueError("historical name or operation drift")
    print("Original constructor names, counts and donor hashes match")


if __name__ == "__main__":
    result = verify()
    if sys.argv[1:] == ["--with-donor"]:
        donor(result)
    elif sys.argv[1:]:
        sys.exit("Usage: python3 review.py [--with-donor]")
