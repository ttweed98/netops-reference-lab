"""Does option 82 reach Kea, and from which feature? (docs/02 §5.8, Phase 5 step g)

§5.8: cEOS 4.34.0F accepts DHCP snooping and the relay's information option, but accepted
is not working. This proves, on one branch router, what each feature does with a real
client, before any template renders it. Option 82 can come from two places on EOS, so
each is tested alone:

  baseline  no change: today's config (relay only, no information option)
  relay     ip dhcp relay information option            (the relay inserts option 82)
  snooping  ip dhcp snooping / vlan <vid> / information option   (snooping inserts it)
  both      the relay line and the snooping lines together

Each case except baseline is an EOS timed commit that is never confirmed:
  configure session <name> -> the lines -> commit timer 00:02:00 -> the test -> abort
If the script dies, EOS's timer removes the lines by itself. Startup config is never
written; intent is never touched.

The test: the host's own DHCP client on eth1.<vid> (docs/02 §5.13) releases (SIGUSR2)
and asks again (SIGUSR1), so a fresh DISCOVER/REQUEST crosses the router's relay. Then:
  Kea      lease4-get on the primary for the host's reservation: the lease is new (cltt
           after the request) and its user-context holds the relay-agent information
           (Kea's store-extended-info, on since step g), decoded into its sub-options
           (1 circuit ID, 2 remote ID, others by number)
  router   show ip dhcp snooping, its counters and bindings, show ip dhcp relay counters
           (text, whatever this EOS release answers; a command it refuses is recorded)
After the abort, the client asks once more, so its lease carries what the router sends
normally, and the script checks the client is bound to its reservation again.

Before: the router Active, no config session pending, the host's client bound, Kea's
primary running with store-extended-info. After: the router's running and startup config
hashes as before, no session pending, the client bound to its reservation.

Logs in as svc-executor over eAPI, TLS verified against the lab root. The Kea API is asked
from inside the primary's container with its own certificate (as check_kea.sh does).

Usage (from the repo's top folder):
    uv run python tests/ceos/snooping_check.py <baseline|relay|snooping|both> [site 1-4, default 4] [vid, default 10]
Writes /mnt/c/Users/tonyt/Downloads/snooping-<case>-br<N>.txt and .json
"""

import hashlib
import importlib.util
import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from executor import eapi                                # noqa: E402
from executor.accounts import EXECUTOR, read_accounts    # noqa: E402
from executor.inventory import routers                   # noqa: E402

spec = importlib.util.spec_from_file_location("bootstrap", ROOT / "topology" / "bootstrap.py")
bootstrap = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bootstrap)

CASES = ("baseline", "relay", "snooping", "both")
TIMER_S = 120
LEASE_S = 30
KEA_P = "netops-services-kea-dc-srv-01-1"
SERVERS = ROOT / "services" / "kea" / "rendered" / "servers.txt"
RUN = "/run/netops-dhcp"
SUBOPT = {1: "circuit-id", 2: "remote-id", 5: "link-selection", 6: "subscriber-id", 9: "vendor", 11: "server-id-override", 151: "vss", 152: "vss-control"}
SHOWS = ["show ip dhcp snooping", "show ip dhcp snooping counters", "show ip dhcp snooping binding",
         "show ip dhcp relay", "show ip dhcp relay counters"]
lines: list[str] = []
record: dict = {"checks": []}


def log(text=""):
    lines.append(str(text))
    print(text)


def check(name, ok, detail=""):
    record["checks"].append({"check": name, "ok": ok, "detail": detail})
    log(f"  {'PASS' if ok else 'FAIL'}  {name}{': ' + detail if detail else ''}")
    return ok


def case_lines(case: str, vid: int) -> list[str]:
    relay = ["ip dhcp relay information option"]
    snoop = ["ip dhcp snooping", f"ip dhcp snooping vlan {vid}", "ip dhcp snooping information option"]
    return {"baseline": [], "relay": relay, "snooping": snoop, "both": relay + snoop}[case]


def decode(hexstr: str) -> dict:
    """Option 82 sub-options (RFC 3046 TLVs) from Kea's hex: {name: text or hex}."""
    raw = bytes.fromhex(hexstr[2:] if hexstr.lower().startswith("0x") else hexstr)
    out, i = {}, 0
    while i + 2 <= len(raw):
        code, n = raw[i], raw[i + 1]
        val = raw[i + 2:i + 2 + n]
        # Arista's snooping writes circuit and remote ID as type 0 + length + value (the
        # "default format" in show ip dhcp snooping): strip that header to show the text
        if len(val) >= 2 and val[0] == 0 and val[1] == len(val) - 2:
            val = val[2:]
        text = val.decode("ascii", "replace")
        shown = text if val and all(32 <= b < 127 for b in val) else "0x" + val.hex()
        out[SUBOPT.get(code, f"sub-option {code}")] = shown
        i += 2 + n
    return out


def option82(lease: dict) -> dict | None:
    """The relay-agent information Kea kept with a lease, decoded; None when there is none."""
    rai = ((lease.get("user-context") or {}).get("ISC") or {}).get("relay-agent-info")
    if not rai:
        return None
    if isinstance(rai, str):            # older form: the option's hex
        return decode(rai)
    out = decode(rai["sub-options"]) if rai.get("sub-options") else {}
    for k in ("circuit-id", "remote-id", "relay-id"):
        if rai.get(k) and k not in out:
            out[k] = rai[k]
    return out


class Kea:
    def __init__(self):
        rows = [l.split() for l in SERVERS.read_text().splitlines() if l.strip()]
        self.api = next(r[3] for r in rows if r[0] == "primary")

    def cmd(self, command: str, args: dict | None = None) -> dict:
        body = json.dumps({"command": command, **({"arguments": args} if args else {})})
        r = subprocess.run(["docker", "exec", KEA_P, "sh", "-c",
                            'T=/run/kea/tls; curl -sS --max-time 5 --cacert $T/kea-ca.pem --cert $T/kea.crt '
                            '--key /var/lib/kea-tls/kea.key -H "Content-Type: application/json" -d "$1" "https://$2:8004/"',
                            "sh", body, self.api], capture_output=True, text=True, timeout=20)
        if r.returncode:
            raise RuntimeError(f"Kea API {command}: {r.stderr.strip() or r.returncode}")
        return json.loads(r.stdout)[0]


class Host:
    def __init__(self, n: int, vid: int):
        self.c, self.iface = f"clab-netops-ref-br{n}-host-01", f"eth1.{vid}"
        self.lease_file, self.pid_file = f"{RUN}/{self.iface}.lease", f"{RUN}/{self.iface}.pid"

    def sh(self, cmd: str) -> tuple[int, str]:
        r = subprocess.run(["docker", "exec", self.c, "sh", "-c", cmd], capture_output=True, text=True, timeout=30)
        return r.returncode, (r.stdout + r.stderr).strip()

    def lease(self) -> list[str]:
        rc, out = self.sh(f"cat {self.lease_file} 2>/dev/null")
        return out.split() if rc == 0 and out else []

    def signal(self, sig: str):
        rc, out = self.sh(f"kill -{sig} $(cat {self.pid_file})")
        if rc:
            raise RuntimeError(f"{self.c}: kill -{sig}: {out}")

    def renew_fresh(self) -> float | None:
        """Release, then ask again; seconds until the new lease, or None."""
        self.signal("USR2")
        for _ in range(10):
            if not self.lease():
                break
            time.sleep(1)
        time.sleep(1)
        t0 = time.monotonic()
        self.signal("USR1")
        while time.monotonic() - t0 < LEASE_S:
            if self.lease():
                return round(time.monotonic() - t0, 1)
            time.sleep(0.5)
        return None


def startup_hash(name):
    body = "\n".join(l for l in bootstrap.cli(name, "show startup-config").splitlines()
                     if not l.startswith(("! Command:", "! Startup-config last modified")))
    return hashlib.sha256(body.encode()).hexdigest()[:16]


def main():
    if len(sys.argv) < 2 or sys.argv[1] not in CASES:
        sys.exit(f"usage: snooping_check.py {'|'.join(CASES)} [site 1-4, default 4] [vid, default 10]")
    case = sys.argv[1]
    n = int(sys.argv[2]) if len(sys.argv) > 2 else 4
    vid = int(sys.argv[3]) if len(sys.argv) > 3 else 10
    if not 1 <= n <= 4:
        sys.exit("site must be 1-4 (br5 is not in service)")
    rtr, res = f"br{n}-rtr-01", f"10.{n}.{vid}.10"
    out = Path(f"/mnt/c/Users/tonyt/Downloads/snooping-{case}-br{n}")
    record.update(case=case, router=rtr, vlan=vid, reservation=res,
                  started=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))

    x = next((r for r in routers() if r.name == rtr), None)
    acct = read_accounts()[EXECUTOR]

    def run(cmds, fmt="json"):
        return eapi.run(x.ip, acct, cmds, x.status, fmt)

    def pending():
        s = run(["show configuration sessions detail"])[0]
        return bool(s.get("commitTimerSessionName")) or any(
            "pending" in str(v.get("state", "")).lower() for v in (s.get("sessions") or {}).values())

    kea, host = Kea(), Host(n, vid)
    log(f"### before: {case} on {rtr} VLAN {vid}, client {host.c} {host.iface} (reservation {res})")
    if x is None or x.status != "Active":
        sys.exit(f"refused: {rtr} is not Active in Nautobot")
    if pending():
        sys.exit(f"refused: {rtr} has a config session pending")
    if host.lease()[:1] != [res]:
        sys.exit(f"refused: {host.c} {host.iface} is not bound to {res} (run executor hosts --check)")
    conf = kea.cmd("config-get")
    if conf.get("arguments", {}).get("Dhcp4", {}).get("store-extended-info") is not True:
        sys.exit("refused: Kea's primary runs without store-extended-info (render, recreate standby then primary)")
    before = (bootstrap.running_hash(rtr), startup_hash(rtr))
    record["hashes_before"] = before

    cfg = case_lines(case, vid)
    session = f"snoop-{case}-{time.strftime('%H%M%S')}"
    committed = False
    try:
        if cfg:
            timer = time.strftime("%H:%M:%S", time.gmtime(TIMER_S))
            log(f"### {rtr}: session {session}, EOS timer {timer}")
            run([f"configure session {session}", *cfg, "end"])
            log(run([f"show session-config named {session} diffs"], "text")[0]["output"].rstrip())
            run([f"configure session {session} commit timer {timer}"])
            committed = True
            log(f"  committed with timer; EOS removes it by itself after {TIMER_S} s")
        else:
            log("### baseline: nothing is configured")

        log("### the client asks again through the relay")
        t_req = time.time()
        took = host.renew_fresh()
        check(f"{host.iface} leased {res} again", took is not None and host.lease()[:1] == [res],
              f"after {took} s" if took is not None else f"no lease within {LEASE_S} s")
        time.sleep(1)
        got = kea.cmd("lease4-get", {"ip-address": res})
        lease = got.get("arguments") or {}
        record["kea_lease"] = lease
        fresh = lease.get("cltt", 0) >= int(t_req) - 1
        check("Kea's lease is the new one", got.get("result") == 0 and fresh,
              f"cltt {lease.get('cltt')} vs request {int(t_req)}")
        o82 = option82(lease)
        record["option82"] = o82
        log(f"  RESULT  option 82 at Kea: {json.dumps(o82) if o82 else 'none'}")
        log(f"          user-context: {json.dumps(lease.get('user-context'))}")
        record["router"] = {}
        for c in SHOWS:
            try:
                text = run([c], "text")[0]["output"].rstrip()
            except Exception as err:
                text = f"(refused: {err})"
            record["router"][c] = text
            log(f"--- {rtr}: {c}")
            log(text or "(empty)")
    except Exception as err:
        check("test ran to the end", False, f"{type(err).__name__}: {err}")
    finally:
        if cfg:
            log("### remove the lines")
            try:
                run([f"configure session {session} abort"])
                log(f"  aborted {session}" + ("" if committed else " (never committed)"))
            except Exception as err:
                log(f"  abort failed ({err}); waiting for EOS's timer instead")
                t0 = time.monotonic()
                while pending() and time.monotonic() - t0 < TIMER_S + 30:
                    time.sleep(5)
        log("### after: the client asks once more, with the router as it was")
        try:
            took = host.renew_fresh()
            check(f"{host.iface} bound to {res} again", took is not None and host.lease()[:1] == [res],
                  f"after {took} s" if took is not None else "no lease")
        except Exception as err:
            check(f"{host.iface} bound to {res} again", False, str(err))
        after = (bootstrap.running_hash(rtr), startup_hash(rtr))
        record["hashes_after"] = after
        check(f"{rtr} running and startup config as before", after == before, f"{before} -> {after}")
        check(f"no config session left pending on {rtr}", not pending())

    ok = all(c["ok"] for c in record["checks"])
    record["result"] = "pass" if ok else "fail"
    out.with_suffix(".txt").write_text("\n".join(lines) + "\n")
    out.with_suffix(".json").write_text(json.dumps(record, indent=2) + "\n")
    print(f"\n{case} on {rtr}: {record['result'].upper()} (option 82 at Kea: "
          f"{'yes' if record.get('option82') else 'none'}). Wrote {out}.txt and .json")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
