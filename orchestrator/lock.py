"""One run per router at a time (design doc §4.7 step 1).

A lock file per router, created atomically. It is never broken automatically: a
lock left by a run that died is removed by a person after checking the router
(the executor's pre-check also refuses a router with a pending session or commit
timer, so a stale lock can't hide a half-finished change on the router itself).
"""

import os
import time
from contextlib import contextmanager
from pathlib import Path

LOCKS = Path.home() / ".local" / "state" / "netops-lab" / "locks"


class Locked(Exception):
    pass


@contextmanager
def device_lock(device: str, run_id: str, root: Path = LOCKS):
    root.mkdir(parents=True, exist_ok=True)
    path = root / f"{device}.lock"
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        raise Locked(f"{device} is locked by another run: {path.read_text().strip()} "
                     f"(remove {path} only after checking that run is gone)") from None
    with os.fdopen(fd, "w") as f:
        f.write(f"{run_id} pid {os.getpid()} since {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}\n")
    try:
        yield path
    finally:
        path.unlink(missing_ok=True)
