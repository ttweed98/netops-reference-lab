"""The branch hosts' 802.1X supplicants and their certificates (docs/02 §5.16, step h4, S1-S2).

    uv run python -m executor supplicants --check [host ...]      (read-only)
    uv run python -m orchestrator supplicants [host ...]          (changes, through this module)

Each branch host (Nautobot role "host") has a sidecar, supplicant-<host> (services/compose.yaml),
that shares the host's network namespace and runs wpa_supplicant on its eth1. The sidecar makes
the host's key and keeps it; it has no Vault access. This module, the only writer:

  reads    the sidecar's certificate and the PUBLIC half of its key (never the key), and
           wpa_supplicant's status; every certificate check runs here, in Python:
             names the host     CN = <host>.netops.internal (the EAP identity, R4)
             issued by          the 802.1X CA (pki_8021x), checked by signature
             days left          more than RENEW_DAYS
             matches the key    the certificate's public key is the sidecar's key's
  installs a certificate: a CSR made from the key inside the sidecar, its name checked, signed by
           Vault (pki_8021x role host-8021x, through the executor AppRole), written beside the
           previous one (kept for the undo), then "wpa_cli reconfigure" if wpa_supplicant runs
           (the entrypoint starts it once a certificate is there)
  undoes   exactly that: the previous certificate back, or none

The 802.1X state (E5, step h7): where the host's router enforces 802.1X (its config context
has dot1x.enabled, its role is in dot1x.roles, the host's role in dot1x.port_peer_roles, and it
is Active, so it runs the pushed lines), the supplicant's PAE state must be AUTHENTICATED and
the router's own "Port status" on the cabled port Authorized: both block, as in a push's
verification (P2). Where the router does not enforce it, nothing answers EAPOL and the state is
only shown. Unknown is grey and blocks. Nothing here touches the host's addresses or DHCP clients.
"""

import datetime as dt
import re
import subprocess
from dataclasses import dataclass

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import NameOID

from executor import hosts as host_intent
from executor.precheck import GREEN, GREY, RED

PROJECT = "netops-services"       # Compose names the containers <project>-<service>-1
DIR = "/var/lib/supplicant"
HOST_DOMAIN = "netops.internal"
HOST_ROLE = "host"
RENEW_DAYS = 10                   # the same threshold the routers' certificates use (§4.13)
CTRL = "wpa_cli -p /run/wpa_supplicant -i eth1"
PORT_STATUS = re.compile(r"^\s*Port status:\s*(\S+)", re.M | re.I)   # cEOS 4.34.0F wording (h5)


def port_status(text: str) -> str:
    """'authorized', 'unauthorized', ... from `show dot1x interface <port> details`, or 'none'.
    The text also holds a setting line "Unauthorized access VLAN egress": read only this line."""
    m = PORT_STATUS.search(text or "")
    return m.group(1).lower() if m else "none"


class IntentError(Exception):
    pass


@dataclass(frozen=True)
class Supplicant:
    name: str

    @property
    def identity(self) -> str:
        return f"{self.name}.{HOST_DOMAIN}"

    @property
    def container(self) -> str:
        return f"{PROJECT}-supplicant-{self.name}-1"


def intents(names: list[str] | None = None, nodes_fn=host_intent.linux_nodes) -> list[Supplicant]:
    hosts = sorted(n for n, role in nodes_fn() if role == HOST_ROLE)
    if names:
        unknown = sorted(set(names) - set(hosts))
        if unknown:
            raise IntentError(f"not a branch host (role {HOST_ROLE!r}) in Nautobot: {', '.join(unknown)}")
        hosts = [h for h in hosts if h in names]
    return [Supplicant(h) for h in hosts]


def docker(s: Supplicant, script: str, run=subprocess.run, input: str | None = None, timeout: int = 30):
    """One shell command in the sidecar; input (if any) goes to its stdin."""
    return run(["docker", "exec", "-i", s.container, "sh", "-c", script],
               capture_output=True, text=True, input=input, timeout=timeout)


# Each section starts on its own line: a leading `echo` ends whatever the previous command left
# open (Vault's PEM has no final newline, so `cat host.crt` does; found live in run
# R20261206T201252Z-supplicants-fe7f, where "@wpa" was glued to the END line). Blank lines are
# skipped. Running = the process exists (@pid); wpa_cli's answer, or its error, is only shown.
MARKS = ("@key", "@cert", "@pid", "@wpa")
READ = (f'echo "@key"; [ -s {DIR}/host.key ] && openssl pkey -in {DIR}/host.key -pubout; '
        f'echo; echo "@cert"; [ -s {DIR}/host.crt ] && cat {DIR}/host.crt; '
        f'echo; echo "@pid"; pidof wpa_supplicant; '
        f'echo; echo "@wpa"; pidof wpa_supplicant >/dev/null && {CTRL} status 2>&1; true')


def read_state(s: Supplicant, run=subprocess.run) -> dict:
    insp = run(["docker", "inspect", "-f", "{{.State.Running}}", s.container], capture_output=True, text=True)
    if insp.returncode != 0 or insp.stdout.strip() != "true":
        return {"ok": False, "running": False, "error": f"{s.container} is not running"}
    r = docker(s, READ, run=run)
    if r.returncode != 0:
        return {"ok": False, "running": True, "error": (r.stderr or r.stdout).strip()[:200]}
    parts, cur = {m[1:]: [] for m in MARKS}, None
    for line in r.stdout.splitlines():
        if line.strip() in MARKS:
            cur = line.strip()[1:]
        elif cur and line.strip():
            parts[cur].append(line)
    wpa = dict(l.split("=", 1) for l in parts["wpa"] if "=" in l)
    return {"ok": True, "running": True, "public_key": "\n".join(parts["key"]).strip() or None,
            "cert": "\n".join(parts["cert"]).strip() or None, "wpa_running": bool(parts["pid"]),
            "wpa": wpa, "wpa_said": " ".join(l for l in parts["wpa"] if "=" not in l)[:200]}


def cert_checks(s: Supplicant, st: dict, ca_pem: str, now: dt.datetime | None = None) -> list[dict]:
    """The certificate against intent: name, issuer, days left, key. All blocking."""
    now = now or dt.datetime.now(dt.timezone.utc)
    if not st.get("cert"):
        return [{"check": "certificate", "status": RED, "detail": "none installed"}]
    cert = x509.load_pem_x509_certificate(st["cert"].encode())
    ca = x509.load_pem_x509_certificate(ca_pem.encode())
    out = []
    cn = [a.value for a in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
    out.append({"check": "certificate names the host", "status": GREEN if cn == [s.identity] else RED,
                "detail": f"CN {cn}, intent {s.identity}"})
    try:
        cert.verify_directly_issued_by(ca)
        issued = True
    except Exception:   # wrong issuer name or a signature that does not verify
        issued = False
    out.append({"check": "issued by the 802.1X CA", "status": GREEN if issued else RED,
                "detail": f"issuer {cert.issuer.rfc4514_string()}"})
    left = (cert.not_valid_after_utc - now).total_seconds() / 86400
    out.append({"check": "days left", "status": GREEN if left > RENEW_DAYS else RED,
                "detail": f"{left:.1f} days (renewed at {RENEW_DAYS} or fewer)"})
    if st.get("public_key"):
        key = serialization.load_pem_public_key(st["public_key"].encode())
        same = key.public_numbers() == cert.public_key().public_numbers()
        out.append({"check": "certificate matches the host's key", "status": GREEN if same else RED,
                    "detail": "same public key" if same else "a different key"})
    else:
        out.append({"check": "certificate matches the host's key", "status": RED, "detail": "no key in the sidecar"})
    return out


def plan(s: Supplicant, st: dict, ca_pem: str, now=None, early: bool = False) -> tuple[list[dict], list[str]]:
    """-> (actions, problems). A problem stops the run: nothing can be installed until a person
    (or Compose) fixes it. early: renew a certificate that passes every check (a person's
    proof run; never the scheduled one). Each action says which checks failed ("only_due":
    the days left were the one problem, what the standing approval covers)."""
    if not st.get("ok"):
        return [], [st.get("error", "unreadable")]
    if not st.get("public_key"):
        return [], [f"{s.container} has no key yet (its entrypoint makes one at start)"]
    bad = [c for c in cert_checks(s, st, ca_pem, now) if c["status"] != GREEN]
    if bad:
        why = "; ".join(f"{c['check']}: {c['detail']}" for c in bad)
        return [{"what": f"install a certificate for {s.identity} ({why})", "kind": "certificate",
                 "only_due": [c["check"] for c in bad] == ["days left"]}], []
    if early:
        left = [c["detail"] for c in cert_checks(s, st, ca_pem, now) if c["check"] == "days left"][0]
        return [{"what": f"renew the certificate for {s.identity} early, same key ({left})",
                 "kind": "certificate", "only_due": False, "early": True}], []
    return [], []


def serial(st: dict) -> str | None:
    """The installed certificate's serial (upper-case hex), or None: proof a certificate is new."""
    if not st.get("cert"):
        return None
    try:
        return format(x509.load_pem_x509_certificate(st["cert"].encode()).serial_number, "X")
    except Exception:
        return None


def days_left(st: dict, now: dt.datetime | None = None) -> float | None:
    if not st.get("cert"):
        return None
    try:
        cert = x509.load_pem_x509_certificate(st["cert"].encode())
    except Exception:
        return None
    return round((cert.not_valid_after_utc - (now or dt.datetime.now(dt.timezone.utc))).total_seconds() / 86400, 1)


def apply(s: Supplicant, actions: list[dict], sign, run=subprocess.run) -> dict:
    applied = []
    try:
        for a in actions:
            csr = docker(s, f"openssl req -new -key {DIR}/host.key -subj /CN={s.identity}", run=run)
            if csr.returncode != 0 or "BEGIN CERTIFICATE REQUEST" not in csr.stdout:
                raise RuntimeError(f"no CSR from {s.container}: {(csr.stderr or csr.stdout).strip()[:160]}")
            req = x509.load_pem_x509_csr(csr.stdout.encode())
            cn = [x.value for x in req.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
            if cn != [s.identity]:
                raise RuntimeError(f"the CSR names {cn}, not {s.identity}")
            cert, _ = sign(csr.stdout, s.identity)
            had = docker(s, f"[ -s {DIR}/host.crt ] && echo yes || echo no", run=run).stdout.strip() == "yes"
            w = docker(s, f"umask 077; [ -s {DIR}/host.crt ] && cp {DIR}/host.crt {DIR}/host.crt.prev; "
                          f"cat > {DIR}/host.crt.new && mv {DIR}/host.crt.new {DIR}/host.crt", run=run,
                       input=cert.strip() + "\n")     # a PEM file ends with a newline; Vault's has none
            if w.returncode != 0:
                raise RuntimeError(f"could not write the certificate: {w.stderr.strip()[:160]}")
            applied.append({**a, "had_previous": had})
            _reconfigure(s, run)
        return {"ok": True, "applied": applied}
    except Exception as err:
        return {"ok": False, "applied": applied, "error": f"{type(err).__name__}: {err}"}


def undo(s: Supplicant, applied: list[dict], run=subprocess.run) -> dict:
    errors = []
    for a in reversed(applied):
        cmd = (f"mv {DIR}/host.crt.prev {DIR}/host.crt" if a.get("had_previous")
               else f"rm -f {DIR}/host.crt")
        r = docker(s, cmd, run=run)
        if r.returncode != 0:
            errors.append(f"{cmd}: {r.stderr.strip()[:120]}")
    _reconfigure(s, run)
    return {"errors": errors}


def _reconfigure(s: Supplicant, run) -> None:
    """Have a running wpa_supplicant read its certificate again (renewal, undo), then
    authenticate with it at once (EAPOL-Start), so verification sees the new certificate in
    use instead of waiting up to the router's re-authentication period (3600 s, R11)."""
    docker(s, f"pidof wpa_supplicant >/dev/null && {CTRL} reconfigure >/dev/null "
              f"&& {CTRL} reauthenticate >/dev/null; true", run=run)


def conformance(s: Supplicant, st: dict, ca_pem: str, now=None, dot1x: dict | None = None) -> list[dict]:
    """dot1x: dot1x_state(s) (where the router enforces 802.1X and its port status); None is
    unknown, so the 802.1X state can't be judged and is grey (blocking)."""
    if not st.get("ok"):
        return [{"check": "sidecar", "status": GREY, "detail": st.get("error", "unreadable")}]
    checks = [{"check": "sidecar running", "status": GREEN, "detail": s.container},
              {"check": "host key", "status": GREEN if st.get("public_key") else RED,
               "detail": "present (never read here)" if st.get("public_key") else "missing"}]
    checks += cert_checks(s, st, ca_pem, now)
    checks.append({"check": "wpa_supplicant running", "status": GREEN if st.get("wpa_running") else RED,
                   "detail": "on eth1" if st.get("wpa_running") else "not running (waiting for a certificate?)"})
    w = st.get("wpa") or {}
    pae = w.get("Supplicant PAE state")
    detail = f"PAE {pae}, EAP {w.get('EAP state')}, port {w.get('suppPortStatus')}"
    if st.get("wpa_running") and not w:
        detail = f"wpa_cli did not answer: {st.get('wpa_said') or 'no output'}"
    if dot1x is None or dot1x.get("enforced") is None:
        why = (dot1x or {}).get("error") or "not read"
        checks.append({"check": "802.1X state", "status": GREY,
                       "detail": f"{detail}; whether the router enforces 802.1X is unknown ({why})"})
        return checks
    if not dot1x["enforced"]:
        # Nothing answers EAPOL on a router that does not enforce 802.1X: shown, not judged.
        checks.append({"check": "802.1X state", "status": GREEN if pae == "AUTHENTICATED" else GREY,
                       "detail": f"{detail}; {dot1x.get('why', 'the router does not enforce 802.1X')}",
                       "blocking": False})
        return checks
    checks.append({"check": "802.1X state", "status": GREEN if pae == "AUTHENTICATED" else RED,
                   "detail": f"{detail} ({dot1x['router']} enforces 802.1X)"})
    ps = dot1x.get("port_status")
    checks.append({"check": f"{dot1x['router']} {dot1x['port']} 802.1X port",
                   "status": GREY if ps is None else (GREEN if ps == "authorized" else RED),
                   "detail": f"could not read: {dot1x.get('port_error')}" if ps is None else f"Port status {ps}"})
    return checks


def enforcement(s: Supplicant, get=None) -> dict:
    """Whether the host's router enforces 802.1X on the host's port, from Nautobot: {"enforced",
    "router", "port", "why"}. Raises when Nautobot can't tell (the caller reports unknown)."""
    from executor import dhcp_hosts
    get = get or host_intent.nautobot_get
    h = dhcp_hosts.derive(s.name, HOST_ROLE, get)
    rows = get("/api/dcim/devices/", {"name": h.router, "depth": 1, "include": "config_context"})["results"]
    if len(rows) != 1:
        raise IntentError(f"router {h.router} found {len(rows)} times in Nautobot")
    r = rows[0]
    d = (r.get("config_context") or {}).get("dot1x") or {}
    role, status = (r.get("role") or {}).get("name"), (r.get("status") or {}).get("name")
    out = {"router": h.router, "port": h.router_port, "enforced": False}
    if not d.get("enabled"):
        out["why"] = "dot1x.enabled is off"
    elif role not in (d.get("roles") or []):
        out["why"] = f"{h.router}'s role {role} is not in dot1x.roles"
    elif HOST_ROLE not in (d.get("port_peer_roles") or []):
        out["why"] = f"role {HOST_ROLE} is not in dot1x.port_peer_roles"
    elif status != "Active":
        out["why"] = f"{h.router} is {status}: its pushed config is not in force yet"
    else:
        out["enforced"] = True
    return out


def router_port(router: str, port: str) -> tuple[str | None, str | None]:
    """(port status, error) from the router itself, through the executor's read task."""
    from executor import inventory
    from executor.accounts import Phase, read_accounts
    from executor.reads import collect
    nr = inventory.nornir_for(inventory.routers([router]))
    res = nr.run(task=collect, accounts=read_accounts(), phase=Phase.CONFIRMED, on_failed=True,
                 commands=[f"show dot1x interface {port} details"], fmt="text")[router]
    if res.exception is not None:
        return None, f"{type(res.exception).__name__}: {res.exception}"
    out = res[0].result
    if not out.get("ok"):
        return None, out.get("error", "unreadable")
    return port_status(out["results"][0].get("output", "")), None


def dot1x_state(s: Supplicant, get=None, port_fn=router_port) -> dict:
    """enforcement() plus, where enforced, the router's port status. Never raises: what can't
    be read is reported (enforced None = unknown)."""
    try:
        d = enforcement(s, get)
    except Exception as err:
        return {"enforced": None, "error": f"{type(err).__name__}: {err}"}
    if d["enforced"]:
        try:
            d["port_status"], d["port_error"] = port_fn(d["router"], d["port"])
        except Exception as err:
            d["port_status"], d["port_error"] = None, f"{type(err).__name__}: {err}"
    return d


def check(s: Supplicant, ca_pem: str, run=subprocess.run, dot1x_fn=dot1x_state) -> dict:
    st = read_state(s, run)
    checks = conformance(s, st, ca_pem, dot1x=dot1x_fn(s))
    blocking = [c for c in checks if c.get("blocking", True) and c["status"] != GREEN]
    status = GREEN if not blocking else (RED if any(c["status"] == RED for c in blocking) else GREY)
    return {"device": s.name, "status": status, "account": "docker exec", "checks": checks}


def dataplane_problems(name: str) -> list[str]:
    """The host's own data-plane checks that are not green (executor hosts --check). The
    supplicant must leave them as they were: this run changes no address and no DHCP client."""
    h = host_intent.hosts([name])[0]
    st = host_intent.read_state(h)
    return sorted(f"{c['check']}: {c['status']}" for c in host_intent.conformance(h, st) if c["status"] != GREEN)


def radius_health(run=subprocess.run) -> dict:
    """{server: docker health} for both RADIUS servers: a renewal needs both able to answer."""
    from executor import radius
    return {sv: radius.health(sv, run) for sv in radius.SERVERS}


def logins_since(identity: str, since: dt.datetime, run=subprocess.run) -> list[str]:
    """The RADIUS servers that logged "Login OK" for this identity since then."""
    from executor import radius
    return radius.logins_since(identity, since, run)
