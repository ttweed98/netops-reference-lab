"""Which gNMI paths does cEOS 4.34.0F serve, and to whom? Phase 7 step a, part 1 (docs/07 M3, M4).

Read-only. Logs in to one router's gNMI server (port 6030, VRF MGMT, SSL profile LAB-MGMT) as
svc-collector (read with the collector AppRole), with gnmic v0.50.0 (ops/install-gnmic.sh),
verifying the router's certificate against the lab root. Runs only Capabilities, Get and one
Subscribe in ONCE mode: nothing is written to the router.

  T1  Capabilities, lab root trusted                        -> must answer
  T2  Capabilities, system trust store only                 -> must be refused (proves T1 verifies)
  P*  Get for every path docs/07 M4 needs (OpenConfig), plus probes for what OpenConfig may lack
      (origin eos_native, origin cli)                        -> measured: served / empty / refused
  S1  Subscribe ONCE to the BGP session states              -> measured (Get and Subscribe are
                                                               separate RPCs; gnmic streams Subscribe)

The password goes to gnmic through the environment (GNMIC_USERNAME/GNMIC_PASSWORD), never on the
command line; gnmic's debug mode is never used (it prints the password). Only state paths are
read, so no secret can be in an answer. Every answer is saved for review:
gnmi-paths-check-<router>.txt and .json in Downloads.

Usage (repo top folder):
    uv run python tests/ceos/gnmi_paths_check.py [router]      # default br1-rtr-01
"""

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from collector.vault import collector_client  # noqa: E402
from executor.eapi import LAB_ROOT_CA  # noqa: E402

DOWNLOADS = Path("/mnt/c/Users/tonyt/Downloads")
ACCOUNT_PATH = "lab/aaa/accounts/svc-collector"
GNMI_PORT = 6030
BGP = "/network-instances/network-instance[name=default]/protocols/protocol[identifier=BGP][name=BGP]/bgp"

# (id, what docs/07 needs it for, paths, get type, encoding)
PATHS = [
    ("P1", "port state vs intent (M4)",
     ["/interfaces/interface/state/admin-status", "/interfaces/interface/state/oper-status"], "STATE", "json_ietf"),
    ("P2", "interface counters, sampled (M4)",
     ["/interfaces/interface[name=Ethernet1]/state/counters"], "STATE", "json_ietf"),
    ("P3", "BGP session state per neighbour (M4)",
     [f"{BGP}/neighbors/neighbor/state/session-state"], "STATE", "json_ietf"),
    ("P4", "BGP prefixes received (max-routes context, M4)",
     [f"{BGP}/neighbors/neighbor/afi-safis/afi-safi[afi-safi-name=IPV4_UNICAST]/state/prefixes"], "STATE", "json_ietf"),
    ("P5", "BFD session state (BGP up / BFD down, M4)",
     ["/bfd/interfaces/interface/peers/peer/state/session-state"], "STATE", "json_ietf"),
    ("P5b", "BFD, whole state tree (does cEOS serve openconfig-bfd at all?)",
     ["/bfd"], "STATE", "json_ietf"),
    ("P5c", "BFD, one interface by name",
     ["/bfd/interfaces/interface[id=Ethernet1]"], "STATE", "json_ietf"),
    ("P6", "LLDP neighbours vs intended cables (M4)",
     ["/lldp/interfaces/interface/neighbors/neighbor/state"], "STATE", "json_ietf"),
    ("P7", "LLDP on Management0, intent: none (boot drift, M4)",
     ["/lldp/interfaces/interface[name=Management0]/neighbors"], "STATE", "json_ietf"),
    ("P7b", "Loopback0 and an SVI: missing from P1's list",
     ["/interfaces/interface[name=Loopback0]/state/oper-status", "/interfaces/interface[name=Vlan10]/state/oper-status"],
     "STATE", "json_ietf"),
    ("P7c", "SVIs as OpenConfig routed VLANs",
     ["/interfaces/interface[name=Vlan10]/routed-vlan"], "STATE", "json_ietf"),
    ("P8", "CPU (M4)",
     ["/system/cpus/cpu/state/total"], "STATE", "json_ietf"),
    ("P9", "memory (M4)",
     ["/system/memory/state"], "STATE", "json_ietf"),
    ("P10", "probe: origin eos_native (needs 'provider eos-native', not configured)",
     ["eos_native:/Sysdb/dot1x/status"], "ALL", "json"),
    ("P11", "probe: origin cli, a show command (802.1X port state)",
     ["cli:/show dot1x interface Ethernet3 details"], "ALL", "ascii"),
    ("P11b", "probe: origin cli, JSON encoding",
     ["cli:/show version"], "ALL", "json"),
    ("P12", "probe: origin cli, a show command (DHCP snooping counters)",
     ["cli:/show ip dhcp snooping counters"], "ALL", "ascii"),
]


def mgmt_ip(router: str) -> str:
    """Management address by the addressing rule (handover §3): brN = 10.255.N.1, cores .0.1/.0.2."""
    if router.startswith("br"):
        return f"10.255.{int(router[2])}.1"
    if router.startswith("dc-core-0"):
        return f"10.255.0.{int(router[-1])}"
    sys.exit(f"gnmi_paths_check: unknown router {router!r}")


def json_values(text: str) -> list:
    """Every JSON value in gnmic's output: Get prints one array, Subscribe prints one object per
    notification."""
    dec, i, out = json.JSONDecoder(), 0, []
    while True:
        while i < len(text) and text[i].isspace():
            i += 1
        if i >= len(text):
            return out
        value, i = dec.raw_decode(text, i)
        out.append(value)


def leaves(value) -> int:
    if isinstance(value, dict):
        return sum(leaves(v) for v in value.values())
    if isinstance(value, list):
        return sum(leaves(v) for v in value)
    return 1


def flat_values(value, prefix="") -> list:
    """(path, scalar) pairs, for a short sample in the report."""
    if isinstance(value, dict):
        return [p for k, v in value.items() for p in flat_values(v, f"{prefix}/{k}")]
    if isinstance(value, list):
        return [p for i, v in enumerate(value) for p in flat_values(v, f"{prefix}[{i}]")]
    return [(prefix, value)]


def updates_of(notifications) -> list:
    ups = []
    for n in notifications:
        for item in (n if isinstance(n, list) else [n]):
            ups.extend(item.get("updates") or [])
    return ups


def main():
    router = sys.argv[1] if len(sys.argv) > 1 else "br1-rtr-01"
    ip = mgmt_ip(router)
    gnmic = shutil.which("gnmic") or str(Path.home() / ".local/bin/gnmic")
    if not Path(gnmic).exists():
        sys.exit("gnmi_paths_check: gnmic not installed; run: sh ops/install-gnmic.sh")
    with collector_client() as client:
        data = client.secrets.kv.v2.read_secret_version(path=ACCOUNT_PATH, mount_point="secret")["data"]["data"]
    if data["username"] != "svc-collector":
        sys.exit(f"gnmi_paths_check: Vault returned account {data['username']!r}, expected svc-collector")
    env = {**os.environ, "GNMIC_USERNAME": data["username"], "GNMIC_PASSWORD": data["password"]}
    common = ["-a", f"{ip}:{GNMI_PORT}", "--tls-server-name", f"{router}.mgmt.netops.internal",
              "--timeout", "15s"]
    trusted = ["--tls-ca", str(LAB_ROOT_CA)]

    out, saved, unexpected = [], {}, []

    def say(line=""):
        print(line)
        out.append(line)

    def gnmic_run(args):
        t0 = time.monotonic()
        p = subprocess.run([gnmic, *common, *args], env=env, capture_output=True, text=True, timeout=60)
        return p, time.monotonic() - t0

    def error_line(p):
        """gnmic ends with a summary ("one or more requests failed"); the reason (gRPC code and
        text) is on an earlier line. Keep every line that names one."""
        lines = [ln.strip() for ln in ((p.stderr or "") + "\n" + (p.stdout or "")).splitlines() if ln.strip()]
        reasons = [ln for ln in lines if "rpc error" in ln or "desc =" in ln or "x509" in ln or "certificate" in ln]
        picked = reasons or lines[-1:] or [f"exit {p.returncode}"]
        return " | ".join(picked)[:500]

    say(f"gnmi_paths_check {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} router {router} "
        f"({ip}:{GNMI_PORT}) as {data['username']}, gnmic {subprocess.run([gnmic, 'version'], capture_output=True, text=True).stdout.split()[2]}")
    say("Read-only: Capabilities, Get and Subscribe ONCE on state paths; nothing is written to the router.")
    say()

    # T1 / T2: capabilities, verified and with the system store only
    p, dt = gnmic_run([*trusted, "capabilities", "--format", "json"])
    if p.returncode == 0:
        caps = json_values(p.stdout)[0]
        models = sorted(m.get("name", "") for m in caps.get("supported-models", []))
        saved["T1"] = caps
        oc = [m for m in models if m.startswith("openconfig-")]
        say(f"T1  answered  (as expected, {dt:.1f} s)  Capabilities, lab root trusted")
        say(f"     gNMI {caps.get('version') or caps.get('gNMI_version')}, encodings "
            f"{','.join(caps.get('supported-encodings') or caps.get('encodings') or [])}, {len(models)} models ({len(oc)} openconfig-*)")
        for want in ("openconfig-interfaces", "openconfig-bgp", "openconfig-network-instance",
                     "openconfig-bfd", "openconfig-lldp", "openconfig-system"):
            say(f"     {want}: {'listed' if want in models else 'NOT listed'}")
    else:
        unexpected.append("T1")
        say(f"T1  refused  (UNEXPECTED, {dt:.1f} s)  Capabilities, lab root trusted")
        say(f"     {error_line(p)}")
    p, dt = gnmic_run(["capabilities", "--format", "json"])
    ok = p.returncode != 0
    if not ok:
        unexpected.append("T2")
    say(f"T2  {'refused' if ok else 'answered'}  ({'as expected' if ok else 'UNEXPECTED'}, {dt:.1f} s)  "
        "Capabilities, system trust store only (must be refused)")
    say(f"     {error_line(p) if ok else 'the router certificate was accepted without the lab root'}")
    say()
    if "T1" in unexpected:
        say("Stopped: no verified gNMI session, so the path reads would prove nothing.")
        return finish(router, out, saved, unexpected)

    # P*: one Get per path set
    for pid, why, paths, gtype, enc in PATHS:
        args = [*trusted, "get", "--type", gtype, "--encoding", enc, "--format", "json"]
        for path in paths:
            args += ["--path", path]
        p, dt = gnmic_run(args)
        if p.returncode != 0:
            saved[pid] = {"error": error_line(p)}
            say(f"{pid:<4} refused  ({dt:.1f} s)  {why}")
            say(f"     {error_line(p)}")
            continue
        notes = json_values(p.stdout)
        saved[pid] = notes
        ups = updates_of(notes)
        n = sum(leaves(u.get("values")) for u in ups)
        say(f"{pid:<4} {'served' if n else 'empty'}  ({dt:.1f} s, {len(ups)} updates, {n} values)  {why}")
        sample = [pv for u in ups for pv in flat_values(u.get("values"))]
        for path, value in sample[:12]:
            text = str(value).replace("\n", " ")
            say(f"     {path[-90:]} = {text[:80]}")
        if len(sample) > 12:
            say(f"     ... {len(sample) - 12} more in the .json")

    # S1: Subscribe ONCE
    p, dt = gnmic_run([*trusted, "subscribe", "--mode", "once", "--encoding", "json_ietf", "--format", "json",
                       "--path", f"{BGP}/neighbors/neighbor/state/session-state"])
    if p.returncode == 0:
        notes = json_values(p.stdout)
        saved["S1"] = notes
        ups = updates_of(notes)
        say(f"S1   served  ({dt:.1f} s, {len(notes)} notifications, {len(ups)} updates)  Subscribe ONCE, BGP session state")
    else:
        saved["S1"] = {"error": error_line(p)}
        say(f"S1   refused  ({dt:.1f} s)  Subscribe ONCE, BGP session state")
        say(f"     {error_line(p)}")
    return finish(router, out, saved, unexpected)


def finish(router, out, saved, unexpected):
    out.append("")
    out.append(f"Result: {'PASS' if not unexpected else 'FAIL'} (T1 verified session, T2 refusal); "
               "P* and S1 are measurements for docs/07 M4" + (f"; unexpected: {', '.join(unexpected)}" if unexpected else ""))
    print(out[-1])
    if DOWNLOADS.is_dir():
        txt = DOWNLOADS / f"gnmi-paths-check-{router}.txt"
        txt.write_text("\n".join(out) + "\n")
        (DOWNLOADS / f"gnmi-paths-check-{router}.json").write_text(json.dumps(saved, indent=1) + "\n")
        print(f"Wrote {txt} and .json")
    return 0 if not unexpected else 1


if __name__ == "__main__":
    sys.exit(main())
