"""Verification (design doc §4.7 steps 7 and 8): is the router what intent says, and does it work?

Read while the commit is pending, as svc-executor (the AAA now live, §4.8), through
executor read tasks; the orchestrator itself opens no device session. Judged against
intent from Nautobot (the SoTAgg query, the same data the config was rendered from).

Three levels:
  config       the running config equals the pushed config, line for line (secrets masked)
  operational  every cabled, enabled port is up and every disabled port is down;
               BGP sessions by the rule of §4.7: a peer that is Active must be Established,
               a peer not yet pushed is expected down (grey, not blocking, never green)
  service      svc-executor logs in at privilege 15 through TACACS+; NTP synchronised;
               a syslog message sent now arrives at both receivers over TLS (docs/05 §7);
               once the DNS client is on (config context dns.enabled, docs/02 5.14), the
               router resolves its own <hostname>.<dns.domain> to its management address
               through the management name servers (a ping in VRF MGMT names the address
               it resolved; the ping's answer itself is not judged);
  hosts        (docs/02 5.16, h6, P1-P2; orchestrator/hostcheck.py) every DC server and branch
               host cabled to the router holds its data-plane intent and reaches its gateway
               (a branch host: every VLAN, its names on both secondaries); on a router that
               runs 802.1X, each such host's supplicant is AUTHENTICATED and the router's
               port is Authorized. All blocking: a push that strands a host is rolled back

The checks repeat every POLL_S seconds (convergence, step 7) until every blocking check
is green or time runs out, leaving time to confirm before the commit timer ends.
Result: {"ok": bool, "status", "checks", "attempts", "waited_s", "raw"}; "raw" keeps EOS's
replies from the last round (ports, BGP, NTP, privilege; never the config) for the record. "ok" decides confirm or
rollback. Unknown is never green: anything unreadable is grey and blocks.
"""

import re
import time

from executor.accounts import Phase
from executor.candidate import drift
from executor.commit import CONFIRM_MARGIN
from executor.precheck import GREEN, GREY, RED
from orchestrator import hostcheck, intent, receivers

POLL_S = 5.0
HOSTS = hostcheck.Executor     # the executor's host reads; tests put a fake here
READS = ["show interfaces status", "show ip bgp summary", "show ntp status", "show privilege"]


def c(name: str, status: str, detail: str, blocking: bool = True) -> dict:
    return {"check": name, "status": status, "detail": detail, "blocking": blocking}


# ---------- the checks: intent vs what EOS reports ----------

def check_config(pushed: str, running: str) -> dict:
    bad = drift(pushed, running)
    if bad:
        return c("config", RED, f"{len(bad)} line(s) differ from the pushed config: " + " | ".join(bad[:6]))
    return c("config", GREEN, "running config equals the pushed config (secrets masked)")


def check_plan_config(pushed: str, before: str, running: str, feature: str) -> list[dict]:
    """docs/07 M12, J7: a single-feature push. The plan's feature equals intent, and nothing outside
    it differs from the running config before the change (other features keep any drift they had)."""
    from executor import features
    short = features.reaches(running, pushed, feature)
    out = features.scope(running, before, feature)
    return [c("config", RED if short else GREEN,
              f"feature {feature} differs from intent: " + " | ".join(short[:6]) if short else
              f"feature {feature} equals intent (secrets masked)"),
            c("config scope", RED if out else GREEN,
              "; ".join(out) + " since the snapshot before" if out else
              "every other feature as in the snapshot before")]


def check_interfaces(sot_interfaces: list[dict], status: dict) -> list[dict]:
    out, seen = [], status.get("interfaceStatuses", {})
    for i in sot_interfaces:
        name = i["name"]
        if not name.startswith("Ethernet"):
            continue
        s = seen.get(name)
        if s is None:   # Nautobot models Ethernet1-7; a branch container has Ethernet1-3
            out.append(c(f"port {name}", GREY, "not present on this container", blocking=False))
            continue
        up = s.get("linkStatus") == "connected" and s.get("lineProtocolStatus") == "up"
        if i.get("enabled") and i.get("connected_interface"):
            peer = i["connected_interface"]["device"]["name"]
            out.append(c(f"port {name}", GREEN if up else RED,
                         f"to {peer}: {s.get('linkStatus')}/{s.get('lineProtocolStatus')}"))
        elif not i.get("enabled"):
            down = s.get("linkStatus") == "disabled"
            out.append(c(f"port {name}", GREEN if down else RED, f"intended shut: {s.get('linkStatus')}"))
    return out


def check_bgp(sot_bgp: list[dict], peer_status: dict[str, str], summary: dict) -> list[dict]:
    """The expected-down rule (design doc §4.7, decided 2026-12-04)."""
    if not sot_bgp:
        return [c("bgp", GREEN, "no BGP in intent")]
    if summary.get("errors"):
        return [c("bgp", RED, f"BGP not running: {summary['errors']}")]
    peers = ((summary.get("vrfs") or {}).get("default") or {}).get("peers")
    out = []
    for ep in sot_bgp[0]["endpoints"]:
        ip = ep["peer"]["source_ip"]["host"]
        name = ep["peer"]["routing_instance"]["device"]["name"]
        pstat = peer_status.get(name, "unknown")
        state = (peers or {}).get(ip, {}).get("peerState") if peers is not None else None
        label = f"bgp {ip} ({name}, {pstat})"
        if pstat != "Active":
            out.append(c(label, GREEN if state == "Established" else GREY,
                         f"peer not pushed yet: expected down; state {state}", blocking=False))
        elif peers is None:
            out.append(c(label, GREY, f"summary unreadable, keys {sorted(summary)}"))
        else:
            out.append(c(label, GREEN if state == "Established" else RED, f"state {state}"))
    return out


def check_ntp(ntp: dict) -> dict:
    st = str(ntp.get("status", "")).lower()
    synced = st.startswith("synchroni")   # "synchronised"; "unsynchronised" and "disabled" are not
    return c("ntp", GREEN if synced else RED, f"status {ntp.get('status')!r}"
             + (f", server {ntp.get('ntpServer')}" if ntp.get("ntpServer") else ""))


def check_tacacs(priv: dict, username: str) -> dict:
    level = priv.get("privilegeLevel")
    return c("tacacs login", GREEN if level == 15 else RED,
             f"{username} through TACACS+ at privilege {level}, no enable")


def check_syslog(found: dict, sent: bool, error: str = "") -> list[dict]:
    if not sent:
        return [c("syslog", RED, f"could not send the test message: {error}")]
    out = []
    for rx, (ok, detail) in found.items():
        out.append(c(f"syslog {rx}", GREEN if ok else (RED if ok is False else GREY),
                     f"test message {'received' if ok else 'not received'}: {detail}"))
    return out


def dns_command(sot: dict) -> tuple[str, str, str] | None:
    """(command, name, expected address) when the DNS client is on, else None."""
    cc = sot.get("config_context") or {}
    d = cc.get("dns") or {}
    if not d.get("enabled"):
        return None
    vrf = (cc.get("management") or {}).get("vrf", "MGMT")
    name = f"{sot['hostname']}.{d['domain']}"
    return f"ping vrf {vrf} {name} repeat 1 timeout 2", name, sot["primary_ip4"]["host"]


def check_dns(name: str, expected: str, reply: dict) -> dict:
    """The address EOS resolved the name to, from the first line of its ping output
    ("PING <name> (<address>) ..."). Unknown host is red; an unreadable reply is grey."""
    if not reply.get("ok"):
        err = str(reply.get("error", ""))
        if "unknown host" in err.lower() or "name or service not known" in err.lower():
            return c("dns", RED, f"{name}: not resolved ({err[:120]})")
        return c("dns", GREY, f"{name}: could not ask ({err[:120]})")
    text = reply["results"][0].get("output", "") if reply.get("results") else ""
    m = re.search(r"\((\d+\.\d+\.\d+\.\d+)\)", text)
    if not m:
        bad = "unknown host" in text.lower() or "name or service not known" in text.lower()
        return c("dns", RED if bad else GREY, f"{name}: no address in the reply: {text.strip()[:120]!r}")
    got = m.group(1)
    return c("dns", GREEN if got == expected else RED,
             f"{name} resolves to {got}" + ("" if got == expected else f", intent is {expected}"))


# ---------- the loop ----------

def verify(client, record, deadline: float) -> dict:
    device = client.device
    sot = intent.sotagg(device)
    peer_names = {ep["peer"]["routing_instance"]["device"]["name"]
                  for ri in sot.get("bgp_routing_instances") or [] for ep in ri["endpoints"]}
    peer_status = {n: intent.device_status(n) for n in peer_names}
    pushed = client.postprocessed_config()            # held in memory only
    plan = (getattr(record, "data", None) or {}).get("plan")   # docs/07 M12, J7: a single-feature push
    scope = ({"feature": plan["feature"], "before": record.data["snapshot_before"]["config"]}
             if plan else None)
    reader = HOSTS()
    hosts = hostcheck.prepare(sot, reader)
    marker = f"netops-lab-verify-{record.run_id}"
    sent = client.send_log(Phase.PENDING, marker)
    # A fresh message each round until both receivers hold one: EOS sends nothing to a receiver
    # it isn't connected to, so a message sent while a TLS session is (re)opening is lost for
    # good (docs/05 §7 test 4; br4's restart, 2026-12-05).
    markers = [marker] if sent.get("ok") else []
    until = deadline - 2 * CONFIRM_MARGIN
    t0, attempts = time.monotonic(), 0
    raw: dict = {}
    while True:
        attempts += 1
        checks = _round(client, sot, peer_status, pushed, markers, sent, raw, hosts, reader, scope)
        blocking = [x for x in checks if x["blocking"] and x["status"] != GREEN]
        if not blocking or time.monotonic() + POLL_S >= until:
            break
        if any(x["check"].startswith("syslog") and x["status"] != GREEN for x in checks):
            again = client.send_log(Phase.PENDING, f"{marker}-{attempts + 1}")
            if again.get("ok"):
                markers.append(f"{marker}-{attempts + 1}")
                sent = again
        time.sleep(POLL_S)
    ok = not blocking
    worst = RED if any(x["status"] == RED for x in blocking) else GREY
    return {"ok": ok, "status": GREEN if ok else worst, "checks": checks, "attempts": attempts,
            "waited_s": round(time.monotonic() - t0, 1), "raw": raw, "syslog_marker": marker,
            "syslog_messages_sent": len(markers)}


def found_any(ip: str, markers: list[str]) -> dict:
    """Per receiver: (True, file) if it holds any of the messages, else the last answer."""
    out: dict = {}
    for m in markers:
        for name, (ok, detail) in receivers.check_all(ip, m).items():
            if out.get(name, (None,))[0] is not True:
                out[name] = (ok, detail)
    return out


def _round(client, sot, peer_status, pushed, markers, sent, raw, hosts=None, reader=None, scope=None) -> list[dict]:
    run = client.collect(Phase.PENDING, ["show running-config"], "text")
    reads = client.collect(Phase.PENDING, READS)
    if not run.get("ok") or not reads.get("ok"):
        err = run.get("error") or reads.get("error")
        return [c("read", GREY, f"could not read the router: {err}")]
    status, bgp, ntp, priv = reads["results"]
    raw.clear()
    raw.update(zip(READS, reads["results"]))
    running = run["results"][0]["output"]
    checks = (check_plan_config(pushed, scope["before"], running, scope["feature"]) if scope
              else [check_config(pushed, running)])
    checks += check_interfaces(sot["interfaces"], status)
    checks += check_bgp(sot.get("bgp_routing_instances") or [], peer_status, bgp)
    checks.append(check_ntp(ntp))
    checks.append(check_tacacs(priv, reads.get("account", "?")))
    dns = dns_command(sot)
    if dns:
        cmd, name, expected = dns
        checks.append(check_dns(name, expected, client.collect(Phase.PENDING, [cmd], "text")))
    found = found_any(sot["primary_ip4"]["host"], markers) if markers else {}
    checks += check_syslog(found, bool(markers), sent.get("error", ""))
    if hosts is not None:
        checks += hostcheck.checks(client, hosts, reader)
    return checks
