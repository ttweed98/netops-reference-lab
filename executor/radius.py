"""The RADIUS servers' intent from Nautobot (docs/02 §5.16, R3 and R4).

    uv run python -m executor radius render

Writes two files to services/radius/rendered/ (git-ignored), read by both servers at start
(services/radius/radiusd.conf includes them):

  clients.conf   RADIUS/TLS clients: every router (platform arista_eos) at its management
                 address, short name = the device name. radiusd.conf's check_radsec_client
                 then requires the router's certificate to name <shortname>.mgmt.netops.internal,
                 so a router certificate is good only from that router's own address.
  hosts.conf     policy known_host: the EAP identities allowed, one per Nautobot device with
                 role "host" (<name>.netops.internal, the name in its 802.1X certificate);
                 any other identity is rejected before the TLS exchange starts.

Nautobot is the only source; nothing is typed. Every name and address is checked before it
is written, so a bad value in Nautobot cannot become FreeRADIUS configuration.
"""

import ipaddress
import re
from pathlib import Path

from executor import hosts as host_intent
from executor import inventory

ROOT = Path(__file__).resolve().parent.parent
RENDERED = ROOT / "services" / "radius" / "rendered"
HOST_DOMAIN = "netops.internal"     # the hosts' 802.1X certificate names (pki_8021x role host-8021x)
HOST_ROLE = "host"
NAME = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")   # one DNS label


class RadiusIntentError(Exception):
    pass


def _name(value: str, what: str) -> str:
    if not NAME.match(value or ""):
        raise RadiusIntentError(f"{what} {value!r} is not a plain lower-case DNS label")
    return value


def clients_conf(routers) -> str:
    if not routers:
        raise RadiusIntentError("no routers in Nautobot: the servers would accept no client")
    seen = {}
    lines = ["# Rendered from Nautobot by 'python -m executor radius render' (docs/02 §5.16). Do not edit.",
             "# RADIUS/TLS clients: every router at its management address. Secret 'radsec' (RFC 6614).",
             "clients radsec {"]
    for r in sorted(routers, key=lambda r: r.name):
        name = _name(r.name, "router name")
        ip = str(ipaddress.IPv4Address(r.ip))
        if ip in seen:
            raise RadiusIntentError(f"{name} and {seen[ip]} share the management address {ip}")
        seen[ip] = name
        lines += [f"\tclient {name} {{", f"\t\tipaddr = {ip}", "\t\tproto = tls", "\t\tsecret = radsec",
                  f"\t\tshortname = {name}", "\t}"]
    lines.append("}")
    return "\n".join(lines) + "\n"


def hosts_conf(names: list[str]) -> str:
    if not names:
        raise RadiusIntentError(f"no devices with role {HOST_ROLE!r} in Nautobot: no host could pass 802.1X")
    lines = ["# Rendered from Nautobot by 'python -m executor radius render' (docs/02 §5.16). Do not edit.",
             f"# The EAP identities allowed: every device with role {HOST_ROLE!r}, as <name>.{HOST_DOMAIN}.",
             "known_host {", "\tswitch &User-Name {"]
    for n in sorted(names):
        ident = f"{_name(n, 'host name')}.{HOST_DOMAIN}"
        lines += [f'\t\tcase "{ident}" {{', "\t\t\tok", "\t\t}"]
    lines += ["\t\tcase {", "\t\t\tupdate reply {", '\t\t\t\t&Reply-Message := "not a host in Nautobot"',
              "\t\t\t}", "\t\t\treject", "\t\t}", "\t}", "}"]
    return "\n".join(lines) + "\n"


def render(routers_fn=inventory.routers, nodes_fn=host_intent.linux_nodes, out: Path = RENDERED) -> dict:
    """Write both files. Returns the evidence record."""
    routers = routers_fn()
    hosts = [name for name, role in nodes_fn() if role == HOST_ROLE]
    files = {"clients.conf": clients_conf(routers), "hosts.conf": hosts_conf(hosts)}
    out.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        (out / name).write_text(text)
    return {"device": "radius", "status": "green", "account": "nautobot read",
            "checks": [{"check": "clients", "status": "green",
                        "detail": f"{len(routers)} routers: " + ", ".join(f"{r.name} {r.ip}" for r in sorted(routers, key=lambda r: r.name))},
                       {"check": "hosts", "status": "green",
                        "detail": f"{len(hosts)} hosts: " + ", ".join(f"{h}.{HOST_DOMAIN}" for h in sorted(hosts))}],
            "actions": [f"wrote {out / n}" for n in files]}


# --- the running servers (read-only; docs/02 §5.16 h7) ----------------------------------------
#
# Used by the scheduled renewal and the 802.1X host renewal. Nothing here changes a server:
# the probe puts throwaway files in the container's /tmp and removes them.

import datetime as _dt                      # noqa: E402
import subprocess                           # noqa: E402

PROJECT = "netops-services"
SERVERS = ("radius-01", "radius-02")
LEAF = "/run/radius-tls/leaf.pem"           # the entrypoint's new certificate at every start;
                                            # server-chain.pem (served) = this + the intermediate
PROBE_DIR = "/tmp/renew-probe"


def container(server: str) -> str:
    return f"{PROJECT}-{server}-1"


def health(server: str, run=subprocess.run) -> str:
    r = run(["docker", "inspect", "-f", "{{.State.Health.Status}}", container(server)],
            capture_output=True, text=True)
    return r.stdout.strip() or "unknown"


def serial_of_pem(pem: str, cn: str | None = None) -> str | None:
    """A certificate's serial as upper-case hex without separators, or None. With cn: the
    certificate in the PEM text that names cn (a chain file may hold others, in any order)."""
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    try:
        certs = x509.load_pem_x509_certificates(pem.encode())
    except Exception:
        return None
    if cn is not None:
        certs = [c for c in certs
                 if [a.value for a in c.subject.get_attributes_for_oid(NameOID.COMMON_NAME)] == [cn]]
    return format(certs[0].serial_number, "X") if certs else None


def leaf_serial(server: str, run=subprocess.run) -> str | None:
    r = run(["docker", "exec", container(server), "cat", LEAF], capture_output=True, text=True)
    return serial_of_pem(r.stdout) if r.returncode == 0 else None


def _probe_conf(server: str, identity: str) -> str:
    return ("network={\n\tkey_mgmt=IEEE8021X\n\teap=TLS\n"
            f'\tidentity="{identity}"\n\tca_cert="/etc/radius-tls/lab-root.pem"\n'
            f'\tdomain_match="{server}.mgmt.netops.internal"\n\teapol_flags=0\n'
            f'\tclient_cert="{PROBE_DIR}/probe.crt"\n\tprivate_key="{PROBE_DIR}/probe.key"\n}}\n')


def eap_probe(server: str, identity: str, run=subprocess.run, sign=None) -> dict:
    """One EAP-TLS login against this server alone (its 127.0.0.1 test listener, as
    check_radius.py's "good" case), with a throwaway 1-hour certificate for a Nautobot host's
    identity. eapol_test -o saves the certificate the server presented, so the result proves
    which certificate the RUNNING radiusd serves (FreeRADIUS drops a non-router's RADIUS/TLS
    connection before TLS, so port 2083 can't show it from here; the file in server-chain.pem
    serves both). Returns {"ok", "served_serial", "detail"}."""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    if sign is None:
        from executor.vault import sign_host_csr as sign
    c = container(server)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    csr = (x509.CertificateSigningRequestBuilder()
           .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, identity)]))
           .sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode())
    try:
        cert, _ = sign(csr, identity, ttl="1h")
    except Exception as err:
        return {"ok": False, "served_serial": None, "detail": f"no probe certificate from Vault: {type(err).__name__}: {err}"}
    key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption()).decode()

    def sh(script, input=None):
        return run(["docker", "exec", "-i", c, "sh", "-c", script], capture_output=True, text=True,
                   input=input, timeout=60)
    try:
        sh(f"rm -rf {PROBE_DIR}; mkdir -m 700 {PROBE_DIR}")
        for name, text in (("probe.key", key_pem), ("probe.crt", cert.strip() + "\n"),
                           ("probe.conf", _probe_conf(server, identity))):
            w = sh(f"umask 077; cat > {PROBE_DIR}/{name}", input=text)
            if w.returncode != 0:
                return {"ok": False, "served_serial": None, "detail": f"could not write {name}: {w.stderr.strip()[:120]}"}
        r = sh(f'eapol_test -c {PROBE_DIR}/probe.conf -a 127.0.0.1 -p 1812 -t 10 '
               f'-s "$(cat /run/radius-tls/local-secret)" -o {PROBE_DIR}/server.pem 2>&1 '
               f'| grep -E "^(SUCCESS|FAILURE)" | head -1; echo "@served"; cat {PROBE_DIR}/server.pem 2>/dev/null; true')
        result, _, served = r.stdout.partition("@served")
        result = result.strip() or "no result"
        serial = serial_of_pem(served.strip(), f"{server}.mgmt.netops.internal")
        return {"ok": result == "SUCCESS", "served_serial": serial,
                "detail": f"EAP-TLS {identity.split('.')[0]}: {result}; served certificate serial {serial}"}
    finally:
        sh(f"rm -rf {PROBE_DIR}")


def logins_since(identity: str, since: _dt.datetime, run=subprocess.run) -> list[str]:
    """The servers that logged "Login OK" for this identity since then (UTC)."""
    stamp = since.astimezone(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")  # Z: docker reads a bare time as local
    found = []
    for server in SERVERS:
        r = run(["docker", "logs", "--since", stamp, container(server)], capture_output=True, text=True)
        if any("Login OK" in line and identity in line for line in (r.stdout + r.stderr).splitlines()):
            found.append(server)
    return found
