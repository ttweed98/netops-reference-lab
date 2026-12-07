"""Stopping a server turns its checks grey, never green (docs/02 §5.7, §5.5, I8).

Runs the DDI check (collector/ddi.py, read-only) five times:
  1  everything running                      -> green
  2  dns-dc-srv-02 stopped (a data secondary) -> its DNS checks grey, none green; every other
                                                 check green; the run grey
  3  started again                           -> green (waits for it)
  4  kea-dc-srv-02 stopped (the Kea standby) -> its Kea checks grey, none green; the run not
                                                 green (the primary's HA check may turn red:
                                                 its partner is gone, which is drift)
  5  started again                           -> green (waits for HA hot-standby again, ~25 s)
Whatever happens, both containers are started again at the end. Clients are not affected:
the other secondary answers, and the Kea primary serves while the standby is down.

Usage (from the repo's top folder):
    uv run python services/tests/check_ddi_grey.py
Writes /mnt/c/Users/tonyt/Downloads/ddi-grey-proof.txt
"""

import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT))
from collector import ddi  # noqa: E402

DNS = "netops-services-dns-dc-srv-02-1"
KEA = "netops-services-kea-dc-srv-02-1"
MGMT = "10.255.0.11"            # dc-srv-02's management address: its name server and Kea API
WAIT_S = 240
lines, results = [], []


def log(msg=""):
    print(msg)
    lines.append(msg)


def check(name, ok, detail=""):
    results.append(ok)
    log(f"  {'PASS' if ok else 'FAIL'}  {name}{': ' + detail if detail else ''}")


def docker(*args):
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=120)


def ddi_run(label):
    t0 = time.time()
    r = ddi.run()
    log(f"### {label}: {r['status'].upper()} in {time.time() - t0:.0f} s "
        f"({sum(c['status'] == 'green' for c in r['checks'])} green, {sum(c['status'] == 'red' for c in r['checks'])} red, "
        f"{sum(c['status'] == 'grey' for c in r['checks'])} grey of {len(r['checks'])})")
    for c in r["checks"]:
        if c["status"] != "green":
            log(f"      {c['status']:<5} {c['group']}: {c['check']}: {c['detail']}")
    return r


def until_green(label):
    t0 = time.time()
    while True:
        r = ddi_run(label)
        if r["status"] == "green" or time.time() - t0 > WAIT_S:
            return r
        time.sleep(15)


def healthy(container):
    t0 = time.time()
    while time.time() - t0 < WAIT_S:
        h = docker("inspect", "-f", "{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}", container).stdout.strip()
        if h in ("healthy", "running"):
            return h
        time.sleep(5)
    return h


def main():
    try:
        r = ddi_run("1 everything running")
        check("the DDI check is green with everything running", r["status"] == "green")

        docker("stop", DNS)
        r = ddi_run("2 dns-dc-srv-02 stopped")
        dns_on_it = [c for c in r["checks"] if MGMT in c["source"] and "dns" in c["group"]]
        others = [c for c in r["checks"] if c not in dns_on_it]
        check("its DNS checks are all grey", bool(dns_on_it) and all(c["status"] == "grey" for c in dns_on_it),
              f"{len(dns_on_it)} checks")
        check("every other check is green", all(c["status"] == "green" for c in others),
              f"{sum(c['status'] != 'green' for c in others)} not green")
        check("the run is grey, not green", r["status"] == "grey")
        docker("start", DNS)
        log(f"    {DNS}: {healthy(DNS)}")
        r = until_green("3 dns-dc-srv-02 started again")
        check("green again", r["status"] == "green")

        docker("stop", KEA)
        r = ddi_run("4 kea-dc-srv-02 stopped")
        kea_on_it = [c for c in r["checks"] if c["group"] == "kea dc-srv-02"]
        check("its Kea checks are all grey", bool(kea_on_it) and all(c["status"] == "grey" for c in kea_on_it),
              f"{len(kea_on_it)} checks")
        check("none of its checks is green", not any(c["status"] == "green" for c in kea_on_it))
        check("the run is not green", r["status"] != "green", r["status"])
        docker("start", KEA)
        log(f"    {KEA}: {healthy(KEA)}")
        r = until_green("5 kea-dc-srv-02 started again")
        check("green again (HA hot-standby again)", r["status"] == "green")
    finally:
        for c in (DNS, KEA):
            if docker("inspect", "-f", "{{.State.Running}}", c).stdout.strip() != "true":
                docker("start", c)
                log(f"    clean-up: started {c}")
    failed = results.count(False)
    log(f"\n{len(results) - failed} of {len(results)} passed." + (f" {failed} FAILED." if failed else ""))
    out = Path("/mnt/c/Users/tonyt/Downloads/ddi-grey-proof.txt")
    try:
        out.write_text("\n".join(lines) + "\n")
        print(f"Wrote {out}")
    except OSError as err:
        print(f"could not write {out}: {err}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
