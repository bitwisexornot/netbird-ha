# tests/integration/guest/legacy_ha.py | rev 1.0.1
# Copyright 2024-2027 Brian Verre, All Rights Reserved.

"""Verify that the Stage 02 server entry points reject legacy HA requests."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile

from stage01 import LabError, emit, require_guest


def guard(name, argv, legacy_environment=False):
    env = os.environ.copy()
    env.pop("NB_HA_ENABLED", None)
    if legacy_environment:
        env["NB_HA_ENABLED"] = "true"
    try:
        result = subprocess.run(argv, env=env, capture_output=True, check=False, timeout=8)
    except subprocess.TimeoutExpired:
        emit(name, "FAIL", classification="process_timeout")
        return False
    except OSError as exc:
        emit(name, "FAIL", classification="execution_failed", errno=exc.errno)
        return False

    output = result.stdout + result.stderr
    classifications = (
        (b"legacy NetBird HA was requested", "legacy_ha_refused"),
        (b"unknown flag", "invalid_cli_flag"),
        (b"unknown command", "invalid_cli_command"),
        (b"failed initializing log", "log_initialization_failed"),
        (b"failed reading provided config file", "configuration_error"),
    )
    classification = next((label for marker, label in classifications if marker in output), "unclassified_exit")
    passed = result.returncode != 0 and classification == "legacy_ha_refused"
    emit(name, "PASS" if passed else "FAIL", exit_code=result.returncode, classification=classification)
    return passed


def main():
    try:
        require_guest()
        with tempfile.TemporaryDirectory(prefix="nb-ha-guard-", dir="/run") as directory:
            root = Path(directory)
            yaml = root / "combined.yaml"
            yaml.write_text("server:\n  ha:\n    enabled: true\n", encoding="utf-8")
            config = root / "management.json"
            config.write_text('{"HA":{"Enabled":true}}\n', encoding="utf-8")
            checks = [
                guard("combined_yaml_ha_guard", ["bin/netbird-server", "--config", str(yaml)]),
                guard("management_json_ha_guard", ["bin/netbird-management", "management", "--log-file", "console",
                                                   "--config", str(config)]),
                guard("signal_cli_ha_guard", ["bin/netbird-signal", "run", "--log-file", "console", "--ha-enabled"]),
                guard("signal_environment_ha_guard", ["bin/netbird-signal", "run", "--log-file", "console"],
                      legacy_environment=True),
            ]
        return int(not all(checks))
    except (OSError, LabError) as exc:
        emit("legacy_ha_guard", "FAIL", reason=str(exc) if isinstance(exc, LabError) else type(exc).__name__)
        return 1


if __name__ == "__main__":
    sys.exit(main())
