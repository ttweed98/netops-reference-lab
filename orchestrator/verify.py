"""Verification (design doc §4.7 steps 7 and 8). Built in part O2.

Until then it reports grey, never green, and grey means the orchestrator rolls the
change back. That makes a run before O2 a safe rehearsal: real commit, real
rollback.

The result the workflow reads:
    {"ok": bool, "status": "green"|"red"|"grey", "checks": [...]}
"ok" is the decision input: every check green, except sessions that are expected
down by the rule in §4.7 (peer not yet pushed), which are grey and don't block.
"""

from executor.precheck import GREY, check


def verify(client, record, deadline: float) -> dict:
    return {"ok": False, "status": GREY,
            "checks": [check("verification", GREY, "not built yet (part O2): the change is rolled back")]}
