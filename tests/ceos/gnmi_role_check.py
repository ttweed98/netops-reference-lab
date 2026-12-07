"""Who may do what over gNMI, on routers that authorize every call (docs/07 M3, step c).

Run after each router's push. For every router named (default: every Active router), it asks
the router's gNMI server, verifying its certificate against the lab root:

  svc-telemetry  Get (BGP session state)                         must be served
  svc-telemetry  Set, a NO-OP (Ethernet1's description to the
                 value it already has)                           must be refused
  svc-collector  Get                                             must be refused (no gNMI)
  svc-backup     Get                                             must be refused (no gNMI)
  svc-executor   Get                                             must be served
  svc-executor   Set, the same no-op                             must be refused (admin denies
                                                                 OpenConfig.Set: nothing writes
                                                                 over gNMI)
and then:
  - the running config hash is the same as before (nothing was written)
  - a TACACS+ accounting record for svc-telemetry's Get from this router exists (accounting
    requests is on)

A router not yet pushed answers svc-collector's Get, so it fails here: that is the point.
Passwords come from services/.env (git-ignored), as in services/tests/check_tacacs.py: only
gnmic's own address may read svc-telemetry from Vault. They reach gnmic through the environment
only, never the command line. Read-only apart from the refused no-op Sets.
Writes gnmi-role-check.txt and .json to Downloads.

Usage (repo top folder):
    uv run python tests/ceos/gnmi_role_check.py [router ...]
"""

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from executor.eapi import LAB_ROOT_CA  # noqa: E402
from executor.inventory import routers  # noqa: E402

spec = importlib.util.spec_from_file_location("bootstrap", ROOT / "topology" / "bootstrap.py")
bootstrap = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bootstrap)

DOWNLOADS = Path("/mnt/c/Users/tonyt/Downloads")
ENV_FILE = ROOT / "services" / ".env"
GNMI_PORT = 6030
TACACS = ["netops-services-tacacs-01-1", "netops-services-tacacs-02-1"]
BGP_STATE = ("/network-instances/network-instance[name=default]/protocols/protocol[identifier=BGP]"
             "[name=BGP]/bgp/neighbors/neighbor/state/session-state")
DESC = "/interfaces/interface[name=Ethernet1]/config/description"
ACCOUNTS = {"svc-telemetry": "TACACS_TELEMETRY_PASSWORD", "svc-collector": "TACACS_COLLECTOR_PASSWORD",
            "svc-backup": "TACACS_BACKUP_PASSWORD", "svc-executor": "TACACS_EXECUTOR_PASSWORD"}

lines: list[str] = []
record: dict = {"routers": {}}


def log(text=""):
    lines.append(str(text))
    print(text, flush=True)


def load_env():
    env = {}
    for line in ENV_FILE.read_text().splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip()
    return env


def error_line(p) -> str:
    text = [ln.strip() for ln in ((p.stderr or "") + "\n" + (p.stdout or "")).splitlines() if ln.strip()]
    reasons = [ln for ln in text if "rpc error" in ln or "desc =" in ln]
    return " | ".join(reasons or text[-1:] or [f"exit {p.returncode}"])[:400]


def one_value(text: str):
    try:
        values = [v for n in json.loads(text) for u in (n.get("updates") or [])
                  for v in (u.get("values") or {}).values()]
    except (ValueError, AttributeError, TypeError):
        return None
    return values[0] if len(values) == 1 else None


def main():
    gnmic = shutil.which("gnmic") or str(Path.home() / ".local/bin/gnmic")
    if not Path(gnmic).exists():
        sys.exit("gnmi_role_check: gnmic not installed; run: sh ops/install-gnmic.sh")
    env = load_env()
    creds = {user: env.get(var, "") for user, var in ACCOUNTS.items()}
    missing = [u for u, pw in creds.items() if not pw or pw == "change-me"]
    if missing:
        sys.exit(f"gnmi_role_check: no password in services/.env for {', '.join(missing)}")
    active = {r.name: r for r in routers() if r.status == "Active"}
    names = sys.argv[1:] or sorted(active)
    unknown = [n for n in names if n not in active]
    if unknown:
        sys.exit(f"gnmi_role_check: not an Active router in Nautobot: {', '.join(unknown)}")

    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 1))
    log(f"gnmi_role_check {started} routers {', '.join(names)}")
    failed = 0

    for name in names:
        x = active[name]
        base = [gnmic, "-a", f"{x.ip}:{GNMI_PORT}", "--tls-ca", str(LAB_ROOT_CA),
                "--tls-server-name", f"{name}.mgmt.netops.internal", "--timeout", "15s"]

        def as_user(user, *args):
            e = {**os.environ, "GNMIC_USERNAME": user, "GNMIC_PASSWORD": creds[user]}
            return subprocess.run([*base, *args], env=e, capture_output=True, text=True, timeout=60)

        log(f"### {name} ({x.ip})")
        rec = record["routers"][name] = {"checks": []}
        fails = [0]

        def check(label, ok, detail=""):
            fails[0] += not ok
            rec["checks"].append({"check": label, "ok": ok, "detail": detail})
            log(f"  {'PASS' if ok else 'FAIL'}  {label}{': ' + detail if detail else ''}")

        before = bootstrap.running_hash(name)
        get = ["get", "--type", "STATE", "--encoding", "json_ietf", "--format", "json", "--path", BGP_STATE]

        p = as_user("svc-telemetry", *get)
        check("svc-telemetry Get served", p.returncode == 0, "" if p.returncode == 0 else error_line(p))
        p = as_user("svc-telemetry", "get", "--type", "CONFIG", "--encoding", "json_ietf", "--format", "json",
                    "--path", DESC)
        current = one_value(p.stdout) if p.returncode == 0 else None
        if not isinstance(current, str) or not current:
            check("Ethernet1 description read for the no-op Set", False,
                  error_line(p) if p.returncode else f"read {current!r}")
        else:
            noop = ["set", "--encoding", "json_ietf", "--update-path", DESC, "--update-value", json.dumps(current)]
            for user in ("svc-telemetry", "svc-executor"):
                p = as_user(user, *noop)
                refused = p.returncode != 0 and "PermissionDenied" in (p.stderr + p.stdout)
                check(f"{user} Set (no-op) refused", refused,
                      error_line(p) if p.returncode else "ACCEPTED: the router does not authorize gNMI calls")
        for user in ("svc-collector", "svc-backup"):
            p = as_user(user, *get)
            refused = p.returncode != 0 and "PermissionDenied" in (p.stderr + p.stdout)
            check(f"{user} Get refused", refused,
                  error_line(p) if p.returncode else "SERVED: the router does not authorize gNMI calls (push it first)")
        p = as_user("svc-executor", *get)
        check("svc-executor Get served", p.returncode == 0, "" if p.returncode == 0 else error_line(p))

        after = bootstrap.running_hash(name)
        check("running config unchanged", after == before, f"{before} -> {after}")
        time.sleep(2)
        acct = []
        for c in TACACS:
            q = subprocess.run(["docker", "logs", "--since", started, c], capture_output=True, text=True, timeout=30)
            acct += [ln.strip() for ln in (q.stdout + q.stderr).splitlines()
                     if x.ip in ln.split() and "svc-telemetry" in ln.split() and "rpc=/gnmi.gNMI/Get" in ln]
            # tac_plus-ng separates its log fields with tabs: match whole fields, not " ip "
        rec["accounting"] = acct[-3:]
        check("TACACS+ accounted svc-telemetry's Get from this router", bool(acct), f"{len(acct)} records")
        failed += fails[0]

    log()
    result = "PASS" if not failed else "FAIL"
    record["result"] = result.lower()
    log(f"Result: {result} ({len(names)} routers, {failed} failed checks)")
    if DOWNLOADS.is_dir():
        (DOWNLOADS / "gnmi-role-check.txt").write_text("\n".join(lines) + "\n")
        (DOWNLOADS / "gnmi-role-check.json").write_text(json.dumps(record, indent=2) + "\n")
        print("Wrote gnmi-role-check.txt and .json to Downloads")
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
