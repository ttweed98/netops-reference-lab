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

Before the routers enforce 802.1X (step h6) nothing answers the supplicant's EAPOL, so its PAE
state is reported but does not block. Nothing here touches the host's addresses or DHCP clients.
"""

import datetime as dt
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


def plan(s: Supplicant, st: dict, ca_pem: str, now=None) -> tuple[list[dict], list[str]]:
    """-> (actions, problems). A problem stops the run: nothing can be installed until a person
    (or Compose) fixes it."""
    if not st.get("ok"):
        return [], [st.get("error", "unreadable")]
    if not st.get("public_key"):
        return [], [f"{s.container} has no key yet (its entrypoint makes one at start)"]
    bad = [c for c in cert_checks(s, st, ca_pem, now) if c["status"] != GREEN]
    if bad:
        why = "; ".join(f"{c['check']}: {c['detail']}" for c in bad)
        return [{"what": f"install a certificate for {s.identity} ({why})", "kind": "certificate"}], []
    return [], []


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
    """Have a running wpa_supplicant read its certificate again (renewal, undo)."""
    docker(s, f"pidof wpa_supplicant >/dev/null && {CTRL} reconfigure >/dev/null; true", run=run)


def conformance(s: Supplicant, st: dict, ca_pem: str, now=None) -> list[dict]:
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
    # Not blocking until the routers enforce 802.1X (step h6): until then nothing answers EAPOL.
    detail = f"PAE {pae}, EAP {w.get('EAP state')}, port {w.get('suppPortStatus')}"
    if st.get("wpa_running") and not w:
        detail = f"wpa_cli did not answer: {st.get('wpa_said') or 'no output'}"
    checks.append({"check": "802.1X state", "status": GREEN if pae == "AUTHENTICATED" else GREY,
                   "detail": detail, "blocking": False})
    return checks


def check(s: Supplicant, ca_pem: str, run=subprocess.run) -> dict:
    st = read_state(s, run)
    checks = conformance(s, st, ca_pem)
    blocking = [c for c in checks if c.get("blocking", True) and c["status"] != GREEN]
    status = GREEN if not blocking else (RED if any(c["status"] == RED for c in blocking) else GREY)
    return {"device": s.name, "status": status, "account": "docker exec", "checks": checks}


def dataplane_problems(name: str) -> list[str]:
    """The host's own data-plane checks that are not green (executor hosts --check). The
    supplicant must leave them as they were: this run changes no address and no DHCP client."""
    h = host_intent.hosts([name])[0]
    st = host_intent.read_state(h)
    return sorted(f"{c['check']}: {c['status']}" for c in host_intent.conformance(h, st) if c["status"] != GREEN)
