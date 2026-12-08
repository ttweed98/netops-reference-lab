"""The DDI check (docs/02 §5.5, I1-I8): DNS and DHCP as they run, against Nautobot.

    uv run python -m collector ddi

Read-only. Every check is green (matches intent), red (drift) or grey (could not be read);
the run is green only when every check is green, grey when nothing is red but something is
unknown, red when anything is red. Each check carries its source (which server, which query)
and when it was read (UTC). Writes ddi-check-<time>.txt and .json to Downloads.

DNS, both views (mgmt, data), on each of the view's two secondaries:
  records   every Nautobot A and PTR record answers with exactly its intended value
  serials   each zone's SOA serial equals the hidden primary's; a secondary behind is asked
            again after RECHECK_S (NOTIFY brings it up to date in 0.1-1 s, measured), and is
            red only if still behind; the tool keeps no history, so "how long behind" is this
  A server that does not answer its zones' SOA queries is grey for every check on it, asked
  once per zone rather than once per name.
Kea, each server of the HA pair, through its API with a 1-hour kea-collector certificate:
  HA        the server is hot-standby and its partner in touch
  leases    each of Nautobot's reservations is leased to its own client ID; a reserved
            address leased to another client, a lease outside every pool that is not a
            reservation, or a declined lease is red; pool leases are listed; expired-reclaimed
            leases are ignored
  names     every lease's DDNS name: its A and PTR on both data secondaries, and a reserved
            client's name equal to Nautobot's <interface>.<device>
"""

import datetime as dt
import ipaddress
import sys
import time
from pathlib import Path

GREEN, RED, GREY = "green", "red", "grey"
VIEWS = ("mgmt", "data")
RECHECK_S = 15
DOWNLOADS = Path("/mnt/c/Users/tonyt/Downloads")


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def c(group: str, check: str, status: str, detail: str, source: str) -> dict:
    return {"group": group, "check": check, "status": status, "detail": detail, "source": source, "read_at": now()}


def worst(statuses) -> str:
    s = set(statuses)
    return RED if RED in s else (GREY if GREY in s or not s else GREEN)


class Live:
    """The real reads. Tests pass their own object with the same methods."""

    def zones(self, view):
        from executor import dns
        return dns.zones(view)

    def dns_servers(self, zs):
        from executor import dns
        return dns.control_addresses(dns.servers(zs))

    def ask(self, server, owner, rtype):
        from executor import dns
        return dns.answers(server, owner, rtype)

    def kea_intent(self):
        from executor import hosts, kea
        dhcp = kea.dhcp_context()
        pair = kea.servers(dhcp["relay"]["servers"], hosts.hosts(None))
        subs = kea.subnets(dhcp["relay"]["roles"])
        _, domain = kea.dns_options()
        return pair, subs, domain

    def kea_certificate(self):
        from collector import vault
        return vault.kea_client_certificate()

    def kea(self, mgmt_ip, command, files):
        from collector import kea_api
        return kea_api.call(mgmt_ip, command, files)

    def tls_files(self, cert):
        from collector import kea_api
        return kea_api.tls_files(cert)


# --- DNS ---------------------------------------------------------------------------------

def reverse_name(ip: str) -> str:
    return ipaddress.ip_address(ip).reverse_pointer


def dns_checks(src, sleep=time.sleep) -> tuple[list[dict], dict]:
    """(checks, {"data_secondaries": [(name, address)]}) for both views."""
    out, extra = [], {}
    for view in VIEWS:
        try:
            zs = src.zones(view)
            srv = src.dns_servers(zs)
        except Exception as err:
            out.append(c(f"dns {view}", "intent", GREY, f"Nautobot: {type(err).__name__}: {err}", "nautobot"))
            continue
        pname, paddr = srv["primary"]
        secs = srv["secondaries"]
        if view == "data":
            extra["data_secondaries"] = secs
        primary_serial = {z.name: _serial(src, paddr, z.name) for z in zs}
        for sname, saddr in secs:
            label = f"{sname.split('.')[0]} ({saddr})"
            serials = {z.name: _serial(src, saddr, z.name) for z in zs}
            down = all(v is None for v in serials.values())
            if down:
                extra.setdefault("down", set()).add(saddr)
            # serials
            for z in zs:
                p, s = primary_serial[z.name], serials[z.name]
                src_txt = f"SOA {z.name} at {label} and the primary {pname.split('.')[0]} ({paddr})"
                if p is None or s is None:
                    who = "the primary" if p is None else label
                    out.append(c(f"dns {view} serials", f"{z.name} on {sname.split('.')[0]}", GREY,
                                 f"{who} did not answer", src_txt))
                    continue
                if s < p:
                    sleep(RECHECK_S)
                    p, s = _serial(src, paddr, z.name), _serial(src, saddr, z.name)
                st = GREY if p is None or s is None else (GREEN if s == p else RED)
                out.append(c(f"dns {view} serials", f"{z.name} on {sname.split('.')[0]}", st,
                             f"secondary {s}, primary {p}" + (f" (still behind after {RECHECK_S} s)" if st == RED else ""),
                             src_txt))
            # records
            for z in zs:
                want = [(z.fqdn(rel), "A", {ip}) for rel, ip in sorted(z.a.items())]
                want += [(z.fqdn(rel), "PTR", {f"{t}."}) for rel, t in sorted(z.ptr.items())]
                for owner, rtype, value in want:
                    group = f"dns {view} records on {sname.split('.')[0]}"
                    if down:
                        out.append(c(group, f"{owner} {rtype}", GREY, f"{label} answers no SOA query", f"{rtype} {owner} at {label}"))
                        continue
                    got = src.ask(saddr, owner, rtype)
                    st = GREY if got is None else (GREEN if got == value else RED)
                    detail = ("no answer" if got is None else
                              f"{', '.join(sorted(got)) or 'nothing'}" + ("" if st == GREEN else f" (intent {', '.join(sorted(value))})"))
                    out.append(c(group, f"{owner} {rtype}", st, detail, f"{rtype} {owner} at {label}"))
    return out, extra


def _serial(src, server, zone):
    vals = src.ask(server, zone, "SOA")
    if not vals:
        return None
    try:
        return int(next(iter(vals)).split()[2])
    except (IndexError, ValueError):
        return None


# --- Kea ---------------------------------------------------------------------------------

def _cid(value: str | None) -> str:
    return (value or "").replace(":", "").lower()


def kea_checks(src, data_secondaries, sleep=time.sleep, down=frozenset()) -> list[dict]:
    from executor.kea import host_name
    out = []
    try:
        pair, subs, domain = src.kea_intent()
    except Exception as err:
        return [c("kea", "intent", GREY, f"Nautobot: {type(err).__name__}: {err}", "nautobot")]
    reserved = {}       # ip -> (client id, intended name, "device iface")
    pools = []
    for s in subs:
        pools += [ipaddress.ip_network(p) for p in s.pools]
        for r in s.reservations:
            dev, iface = r["user-context"]["nautobot"].split(" ", 1)
            reserved[r["ip-address"]] = (_cid(r["client-id"]), f"{host_name(dev, iface)}.{domain}.", f"{dev} {iface}")
    try:
        cert = src.kea_certificate()
    except Exception as err:
        return [c("kea", "client certificate", GREY,
                  f"no kea-collector certificate from Vault: {type(err).__name__}: {err}", "vault pki_kea/issue/kea-collector")]
    names_from = None
    with src.tls_files(cert) as files:
        for srv in pair:
            label = f"{srv.name} ({srv.role}, {srv.mgmt_ip}:8004)"
            group = f"kea {srv.name}"
            try:
                st = src.kea(srv.mgmt_ip, "status-get", files)
                ha = st[0]["arguments"]["high-availability"][0]["ha-servers"]
                state, touch = ha["local"]["state"], ha["remote"].get("in-touch")
                out.append(c(group, "HA", GREEN if state == "hot-standby" and touch else RED,
                             f"{state}, partner in touch: {touch}", f"status-get at {label}"))
                resp = src.kea(srv.mgmt_ip, "lease4-get-all", files)
                if resp[0].get("result") not in (0, 3):
                    raise RuntimeError(f"lease4-get-all result {resp[0].get('result')}: {resp[0].get('text')}")
                leases = (resp[0].get("arguments") or {}).get("leases") or []
            except Exception as err:
                out.append(c(group, "API", GREY, f"no answer: {type(err).__name__}: {str(err)[:160]}", f"status-get at {label}"))
                out += [c(group, f"reservation {ip}", GREY, "server not read", f"lease4-get-all at {label}")
                        for ip in sorted(reserved, key=ipaddress.ip_address)]
                continue
            live = {l["ip-address"]: l for l in leases if l.get("state", 0) != 2}
            for ip in sorted(reserved, key=ipaddress.ip_address):
                cid, _, who = reserved[ip]
                l = live.get(ip)
                if l is None:
                    out.append(c(group, f"reservation {ip}", RED, f"{who}: not leased", f"lease4-get-all at {label}"))
                elif _cid(l.get("client-id")) != cid:
                    out.append(c(group, f"reservation {ip}", RED, f"{who}: leased to client {l.get('client-id')}",
                                 f"lease4-get-all at {label}"))
                elif l.get("state", 0) == 1:
                    out.append(c(group, f"reservation {ip}", RED, f"{who}: declined", f"lease4-get-all at {label}"))
                else:
                    out.append(c(group, f"reservation {ip}", GREEN, f"{who}, {l.get('hostname', '')}", f"lease4-get-all at {label}"))
            for ip, l in sorted(live.items(), key=lambda kv: ipaddress.ip_address(kv[0])):
                if ip in reserved:
                    continue
                in_pool = any(ipaddress.ip_address(ip) in p for p in pools)
                bad = (not in_pool) or l.get("state", 0) == 1
                out.append(c(group, f"lease {ip}", RED if bad else GREEN,
                             ("outside every Nautobot pool and not a reservation" if not in_pool else
                              "declined" if bad else f"pool lease, {l.get('hostname', '')}"),
                             f"lease4-get-all at {label}"))
            if names_from is None:
                names_from = live
    if names_from:
        for ip, l in sorted(names_from.items(), key=lambda kv: ipaddress.ip_address(kv[0])):
            # Kea's API gives the lease's hostname without the final dot (seen live, 2026-12-07):
            # compare fully qualified names, ending in a dot, as DNS answers and intent are
            name = (l.get("hostname") or "").rstrip(".")
            name = f"{name}." if name else ""
            if ip in reserved and name != reserved[ip][1]:
                out.append(c("kea names", f"{ip} name", RED, f"lease names {name or 'nothing'}, intent {reserved[ip][1]}",
                             "lease4-get-all"))
            if not name:
                continue
            for sname, saddr in data_secondaries or []:
                short = f"{sname.split('.')[0]} ({saddr})"
                if saddr in down:     # answered no SOA query above: grey, without a timeout per name
                    a = p = None
                else:
                    a = src.ask(saddr, name.rstrip("."), "A")
                    p = src.ask(saddr, reverse_name(ip), "PTR")
                for rtype, got, want in (("A", a, {ip}), ("PTR", p, {name})):
                    st = GREY if got is None else (GREEN if got == want else RED)
                    out.append(c(f"ddns names on {sname.split('.')[0]}", f"{name} {rtype}", st,
                                 "no answer" if got is None else ", ".join(sorted(got)) or "nothing",
                                 f"{rtype} at {short}"))
    return out


# --- the run -------------------------------------------------------------------------------

def run(src=None, sleep=time.sleep) -> dict:
    src = src or Live()
    started = now()
    checks, extra = dns_checks(src, sleep)
    checks += kea_checks(src, extra.get("data_secondaries"), sleep, extra.get("down", frozenset()))
    groups = {}
    for ch in checks:
        groups.setdefault(ch["group"], []).append(ch["status"])
    return {"started": started, "finished": now(), "status": worst(ch["status"] for ch in checks),
            "groups": {g: {"status": worst(s), "green": s.count(GREEN), "red": s.count(RED), "grey": s.count(GREY)}
                       for g, s in groups.items()},
            "checks": checks}


def report(result: dict) -> list[str]:
    lines = [f"DDI check {result['started']} -> {result['finished']}: {result['status'].upper()}", ""]
    for g, s in result["groups"].items():
        lines.append(f"{s['status']:<5}  {g:<34} {s['green']} green, {s['red']} red, {s['grey']} grey")
    bad = [ch for ch in result["checks"] if ch["status"] != GREEN]
    if bad:
        lines += ["", "Not green:"]
        lines += [f"  {ch['status']:<5} {ch['group']}: {ch['check']}: {ch['detail']}  [{ch['source']}, {ch['read_at']}]"
                  for ch in bad]
    n = len(result["checks"])
    lines += ["", f"{n} checks: {sum(ch['status'] == GREEN for ch in result['checks'])} green, "
                  f"{sum(ch['status'] == RED for ch in result['checks'])} red, "
                  f"{sum(ch['status'] == GREY for ch in result['checks'])} grey"]
    return lines


def main(downloads: Path = DOWNLOADS, timer: bool = False) -> int:
    """By hand: print and write to Downloads. With --timer (systemd, docs/07 M6): print, and write
    to Downloads only when the status changes to red or grey. Both store the result for the
    exporter (collector/evidence.py)."""
    from collector import evidence
    result = run()
    lines = report(result)
    print("\n".join(lines))
    evidence.finish("ddi", "ddi", result, lines, downloads, timer)
    # A timer run that completes exits 0 whatever it found: the verdict is in the stored result.
    # Only a crash fails the systemd unit then. By hand, the exit code is the verdict as before.
    return 0 if timer or result["status"] == GREEN else 1

if __name__ == "__main__":
    sys.exit(main())
