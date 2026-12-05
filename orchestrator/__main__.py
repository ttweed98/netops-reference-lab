"""Run one change on one router (design doc §4.7). From the repo's top folder:

    uv run python -m orchestrator push <router> [--rehearse] [--timer SECONDS]
    uv run python -m orchestrator renew <router> [--early]

    push         one change (design doc §4.7)
      --rehearse   every step, real commit, then always roll back
      --timer      commit-confirm timer; default 120 s, set from br1's measured runs
    renew        renew the router's management certificate, keeping its key (§4.13);
                 due at 10 or fewer days left
      --early      renew a certificate that is not due yet

Needs: Vault unsealed, Nautobot up, and a clone of the private netops-lab-backups
repo at ~/projects/netops-lab-backups with your Git identity set (run records).
The exit code is 0 only for "confirmed" (or "rehearsed" with --rehearse); for renew,
"renewed" or "no change".
"""

import sys

from orchestrator import intent, runrecord
from orchestrator.executor_client import ExecutorClient
from orchestrator.renewal import run_renewal
from orchestrator.verify import verify
from orchestrator.workflow import TIMER_S, run_change


class Store:
    ready = staticmethod(runrecord.ready)
    save = staticmethod(runrecord.save)


def main(argv: list[str]) -> int:
    args = list(argv)
    if len(args) < 2 or args[0] not in ("push", "renew"):
        print(__doc__)
        return 2
    if args[0] == "renew":
        names = [a for a in args[1:] if not a.startswith("--")]
        if len(names) != 1:
            print("renew: exactly one router per run")
            return 2
        rec = run_renewal(names[0], ExecutorClient, Store, early="--early" in args)
        return 0 if rec.data["outcome"] in ("renewed", "no change") else 1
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
