"""Run one change on one router (design doc §4.7). From the repo's top folder:

    uv run python -m orchestrator push <router> [--rehearse] [--timer SECONDS]

    --rehearse   every step, real commit, then always roll back
    --timer      commit-confirm timer; default 300 s, provisional until br1 is measured

Needs: Vault unsealed, Nautobot up, and a clone of the private netops-lab-backups
repo at ~/projects/netops-lab-backups with your Git identity set (run records).
The exit code is 0 only for "confirmed" (or "rehearsed" with --rehearse).
"""

import sys

from orchestrator import intent, runrecord
from orchestrator.executor_client import ExecutorClient
from orchestrator.verify import verify
from orchestrator.workflow import TIMER_S, run_change


class Store:
    ready = staticmethod(runrecord.ready)
    save = staticmethod(runrecord.save)


def main(argv: list[str]) -> int:
    args = list(argv)
    if len(args) < 2 or args[0] != "push":
        print(__doc__)
        return 2
    rehearse = "--rehearse" in args
    timer = TIMER_S
    if "--timer" in args:
        i = args.index("--timer")
        timer = int(args[i + 1])
        del args[i:i + 2]
    names = [a for a in args[1:] if not a.startswith("--")]
    if len(names) != 1:
        print("push: exactly one router per run (waves are separate runs)")
        return 2
    rec = run_change(names[0], ExecutorClient, intent, Store, verify, rehearse=rehearse, timer=timer)
    want = "rehearsed" if rehearse else "confirmed"
    return 0 if rec.data["outcome"] == want else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
