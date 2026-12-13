# stage07_proxy_token.py|tests/integration/guest/stage07_proxy_token.py|rev 0.85.1
# Copyright 2024-2027 Brian Verre, All Rights Reserved.

"""Issue a legacy proxy credential and verify it against live upgraded state."""

import os
from pathlib import Path
import re
import stat
import subprocess

from stage01 import LabError, emit, require_guest, store_private


def issue(legacy_combined, legacy_config, work):
    """Issue one expiring, management-wide token with the legacy operator CLI."""
    require_guest()
    try:
        result = subprocess.run(
            [legacy_combined, "--config", legacy_config, "token", "create",
             "--name", "stage07-legacy-proxy", "--expires-in", "2h"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=40, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise LabError("legacy proxy token issuance did not complete") from error
    if result.returncode != 0:
        raise LabError(f"legacy proxy token issuance exited with status {result.returncode}")
    matches = re.findall(rb"^Token: (nbx_[A-Za-z0-9]{36})\r?$", result.stdout, re.MULTILINE)
    if len(matches) != 1:
        raise LabError("legacy CLI did not return one issued proxy token")
    path = Path(work) / "stage07-legacy-proxy.token"
    store_private(path, matches[0].decode("ascii") + "\n")
    emit("legacy_proxy_token_issued", "PASS", scope="management")
    return path


def verify(probe, management_address, credential_path, work, phase):
    """Receive a real mapping snapshot with the exact original credential."""
    require_guest()
    path = Path(credential_path)
    if path != Path(work) / "stage07-legacy-proxy.token":
        raise LabError("proxy token probe requires the original private fixture path")
    try:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as token:
            info = os.fstat(token.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600:
                raise LabError("fixture proxy token file must be root-owned and private")
            result = subprocess.run(
                [probe, management_address], stdin=token, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, timeout=17, check=False,
            )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise LabError("authorized proxy mapping probe did not complete") from error
    if result.returncode != 0:
        grpc_code = re.search(rb": ([A-Za-z]+)\s*$", result.stderr)
        code = grpc_code[1].decode("ascii") if grpc_code else "unavailable"
        raise LabError(f"authorized proxy mapping probe failed (phase={phase}, gRPC code={code})")
    if result.stdout.strip() != b"authorized legacy mapping snapshot complete":
        raise LabError("proxy probe did not confirm receipt of the mapping snapshot")
    emit("legacy_proxy_token_mapping_snapshot", "PASS", phase=phase)
