# test_underlay.py|infrastructure_files/native/test_underlay.py|rev 4.1.0
"""Read-only guest checks of the deployed underlay, with no route mutations."""
import copy
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import underlay
import placement

if __name__ == "__main__":
    base = placement.strict_json(sys.stdin.buffer.read(65537))
    print("verified path", underlay.inspect(base))
    for change in (
        {"zones": [base["zone"]]}, {"zones": ["sub." + base["zone"]]},
        {"zones": [base["zone"].split(".", 1)[1]]}, {"routes": ["fd00::/8"]},
        {"routes": base["routes"] + [base["source"] + "/32"]},
        {"destinations": [base["source"]]}, {"destinations": ["10.240.0.4"]},
        {"interface": "lo"}, {"interface": "unassigned0"}, {"destinations": ["100.103.7.1"]},
        {"destinations": ["203.0.113.10"]}, {"destinations": ["127.0.0.1"]},
    ):
        plan = copy.deepcopy(base)
        plan.update(change)
        try:
            underlay.inspect(plan)
        except placement.Refusal:
            continue
        sys.exit("unsafe placement")
    print("PASS live Linux path, reserved network, device and DNS refusals")
