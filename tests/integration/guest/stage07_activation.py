# stage07_activation.py|tests/integration/guest/stage07_activation.py|rev 1.0.0

"""Verify post-commit installer recovery with a native QEMU service."""

import hashlib
import json
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile

from installer_postgres import preinstalled_postgres
from stage01 import LabError, emit, require_guest, store_private
from stage03 import invoke
from stage03_lifecycle import UNITS, control, fault_command, require_healthy, unit_stat


UNIT = "netbranch-recovery-fixture.service"
PORT = 19879
FIRST = "0.85.1-ha.7.first"
SECOND = "0.85.1-ha.7.second"


def run(work, postgres):
    installer = Path(__file__).resolve().parent.parent / "native/install.py"
    profile = work / "runtime.json"
    endpoint = {"address": "127.0.0.1", "port": PORT}
    store_private(profile, json.dumps({"services": [{
        "unit": UNIT,
        "ports": [{**endpoint, "protocol": "tcp"}],
        "readiness": {**endpoint, "kind": "tcp"},
    }]}))
    root = work / "install"
    artifacts = work / "artifacts"
    artifacts.mkdir(mode=0o755)
    target = "bin/netbranch-server"
    script = "share/recovery-listener.py"
    executable = artifacts / "python3"
    shutil.copyfile(Path(sys.executable).resolve(strict=True), executable)
    interpreter = {"path": executable.name, "sha256": hashlib.sha256(executable.read_bytes()).hexdigest(),
                   "mode": "executable"}
    configs = {}
    for generation in (FIRST, SECOND):
        payload = (
            f"# Test release {generation}\n"
            "from socketserver import BaseRequestHandler, TCPServer\n"
            "class Listener(TCPServer):\n"
            "    allow_reuse_address = True\n"
            f"with Listener(('127.0.0.1', {PORT}), BaseRequestHandler) as server:\n"
            "    server.serve_forever()\n"
        ).encode()
        (artifacts / generation).write_bytes(payload)
        config = work / f"{generation}.json"
        store_private(config, json.dumps({
            "schema": 1, "install_root": str(root), "postgresql": str(postgres.profile),
            "artifact_dir": str(artifacts), "release": generation, "runtime": str(profile),
            "payloads": {target: interpreter, script: {"path": generation,
                         "sha256": hashlib.sha256(payload).hexdigest(), "mode": "data"}},
        }))
        configs[generation] = [sys.executable, str(installer), "--config", str(config)]

    for action in ("check", "dry-run"):
        result = json.loads(invoke([*configs[FIRST], action], f"installer {action}"))
        if result.get("postgresql_version_num") != 170011 or root.exists():
            raise LabError("installer preflight changed state or did not verify the existing PostgreSQL server")
    postgres.sql("postgres", "ALTER ROLE netbranch_main CREATEDB;")
    try:
        invoke([*configs[FIRST], "prepare"], "refuse a privileged PostgreSQL account",
               error=rb"PostgreSQL role or database settings are not ready")
        if root.exists():
            raise LabError("PostgreSQL prerequisite refusal created an installation root")
    finally:
        postgres.sql("postgres", "ALTER ROLE netbranch_main NOCREATEDB;")
    emit("installer_external_postgresql_prerequisite", "PASS", version="17.11", checked_existing_roles=True,
         privileged_role_refused=True, preflight_read_only=True)

    for generation in (FIRST, SECOND):
        invoke([*configs[generation], "prepare"], "prepare lightweight native test generation")

    unit = UNITS / UNIT
    if unit.exists() or unit.is_symlink():
        raise LabError("activation recovery requires a dedicated QEMU fixture")
    store_private(unit, "[Service]\nType=exec\nUser=nobody\nNoNewPrivileges=yes\n"
                  f"ExecStart={root / 'current' / target} {root / 'current' / script}\n")
    try:
        if control("daemon-reload").returncode:
            raise LabError("systemd could not load the activation fixture")
        invoke([*configs[FIRST], "activate"], "activate first test generation")
        command = fault_command(installer, configs[SECOND][-1], "commit")
        with (work / "interrupted.log").open("xb") as log:
            child = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT, check=False, timeout=65)
        active = root / ".activation-state.json"
        pending = root / ".activation-pending.json"
        pointer = root / "current"
        if (child.returncode != -signal.SIGKILL or pointer.resolve().name != SECOND
                or json.loads(active.read_bytes()).get("generation") != SECOND or not pending.is_file()):
            raise LabError("installer did not reach the committed state before the interruption")
        before = unit_stat(UNIT, "InvocationID")
        result = json.loads(invoke([*configs[SECOND], "recover"], "recover the committed generation"))
        if (result != {"generation": SECOND, "recovered": True} or pending.exists()
                or pointer.resolve().name != SECOND or not before or unit_stat(UNIT, "InvocationID") != before):
            raise LabError("recovery changed the committed release or restarted the fixture service")
        require_healthy((UNIT,))
        emit("installer_committed_activation_recovery", "PASS", retained_generation=SECOND,
             restarted_services=False)
    finally:
        control("stop", UNIT)
        unit.unlink(missing_ok=True)
        control("daemon-reload")


if __name__ == "__main__":
    try:
        require_guest()
        with tempfile.TemporaryDirectory(prefix="nb-ha-activation-", dir="/var/lib") as directory:
            work = Path(directory)
            work.chmod(0o755)
            with preinstalled_postgres(work, Path.cwd()) as postgres:
                run(work, postgres)
    except (LabError, OSError, subprocess.TimeoutExpired) as error:
        emit("installer_committed_activation_recovery", "FAIL", detail=str(error))
        sys.exit(1)
