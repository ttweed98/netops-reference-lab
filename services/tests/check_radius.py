"""Prove the two RADIUS servers (docs/02 §5.16, step h3), from the lab host.

For each server (radius-01 10.255.100.81, radius-02 10.255.100.82):
  - the container is healthy (listening on 2083, certificate > 7 days left)
  - its certificate (the file radiusd serves, read inside the container) chains to the lab root
    and names radius-0N.mgmt.netops.internal and its address
  - RADIUS/TLS: a connection from an address that is not a router (this host) is closed before
    TLS starts (R3: only the routers in clients.conf, rendered from Nautobot; seen 2026-12-06:
    FreeRADIUS drops an unknown client's TCP connection at once, so this host never sees the
    certificate on the wire. The routers do, in step h5)
  - EAP-TLS (R4), with eapol_test inside the container against its 127.0.0.1 listener, so each
    server is proven on its own:
      good       br1-host-01's identity and an 802.1X certificate naming it       -> accepted
      lab CA     the same identity, a lab-CA client certificate (router-mgmt, as every
                 router holds) instead                                            -> refused
      unknown    br9-host-01 (a valid 802.1X certificate, but not a host in Nautobot) -> refused
      mismatch   br1-host-01's identity with br9-host-01's certificate             -> refused
      no cert    br1-host-01's identity and no client certificate                  -> refused
    and the server logs each result under the identity.

The RADIUS/TLS acceptance itself needs a router's own certificate and address: it is proven
live from br3 in step h5. Test keys and certificates are made in a temporary folder here
(1-hour certificates from Vault, signed through the executor AppRole), copied into each
container's /tmp/check-radius and removed at the end. Prints no secret.

Usage (from the repo's top folder):
    uv run --with hvac==1.0.2 python services/tests/check_radius.py
"""

import hashlib
import hmac
import os
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT))
from executor.vault import executor_client, sign_host_csr  # noqa: E402

CA = ROOT / "services" / "vault" / "tls" / "ca.pem"
SERVERS = {"radius-01": "10.255.100.81", "radius-02": "10.255.100.82"}
PROJECT = "netops-services"
IN = "/tmp/check-radius"
LAB_CN = "chk-radius-client.mgmt.netops.internal"
checks = []


def check(name, ok, detail=""):
    checks.append(ok)
    print(f"  {'PASS' if ok else 'FAIL'}  {name}{': ' + detail if detail else ''}")


def sh(*cmd, input=None):
    return subprocess.run(cmd, capture_output=True, text=True, input=input)


def container(name):
    return f"{PROJECT}-{name}-1"


def radsec_probe(ip):
    """One Access-Request over TLS without a client certificate. Returns (server cert, outcome)."""
    ident = b"check-radius"
    eap = struct.pack("!BBHB", 2, 0, 5 + len(ident), 1) + ident
    attrs = struct.pack("!BB", 1, 2 + len(ident)) + ident + struct.pack("!BB", 79, 2 + len(eap)) + eap \
        + struct.pack("!BB", 80, 18) + b"\0" * 16
    pkt = bytearray(struct.pack("!BBH", 1, 1, 20 + len(attrs)) + os.urandom(16) + attrs)
    pkt[-16:] = hmac.new(b"radsec", bytes(pkt), hashlib.md5).digest()
    ctx = ssl.create_default_context(cafile=str(CA))
    ctx.check_hostname = False
    try:
        with socket.create_connection((ip, 2083), timeout=5) as raw, ctx.wrap_socket(raw) as s:
            cert = s.getpeercert()
            try:
                s.sendall(pkt)
                data = s.recv(4096)
                outcome = f"RADIUS reply code {data[0]}" if data else "closed, no reply"
            except (ssl.SSLError, ConnectionError, socket.timeout, OSError) as e:
                outcome = f"closed, no reply ({type(e).__name__})"
            return cert, outcome
    except ssl.SSLCertVerificationError as e:
        return None, f"server certificate refused: {e.verify_message}"
    except (OSError, ssl.SSLError) as e:
        return None, f"no TLS session: {type(e).__name__}: {e}"



def make_certs(tmp: Path):
    """Keys here; br1 and br9 802.1X certificates from Vault (1 hour); a lab-CA client certificate."""
    for n in ("br1", "br9", "labca"):
        subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
                        "-out", str(tmp / f"{n}.key")], check=True, capture_output=True)
    for n in ("br1", "br9"):
        cn = f"{n}-host-01.netops.internal"
        csr = subprocess.run(["openssl", "req", "-new", "-key", str(tmp / f"{n}.key"), "-subj", f"/CN={cn}"],
                             check=True, capture_output=True, text=True).stdout
        cert, _ = sign_host_csr(csr, cn, ttl="1h")
        (tmp / f"{n}.crt").write_text(cert)
    # A genuine lab-CA client certificate, the kind every router holds (pki_int role router-mgmt,
    # as check_syslog.py gets one): the case R4 exists for. EAP-TLS must refuse it for its issuer.
    csr = subprocess.run(["openssl", "req", "-new", "-key", str(tmp / "labca.key"), "-subj", f"/CN={LAB_CN}"],
                         check=True, capture_output=True, text=True).stdout
    with executor_client() as v:
        data = v.secrets.pki.sign_certificate(name="router-mgmt", csr=csr, common_name=LAB_CN,
                                              extra_params={"ip_sans": "10.255.255.254", "ttl": "1h"},
                                              mount_point="pki_int")["data"]
    (tmp / "labca.crt").write_text(data["certificate"])


CASES = {   # case: (identity, cert, expect success)
    "good": ("br1-host-01.netops.internal", "br1", True),
    "lab CA": ("br1-host-01.netops.internal", "labca", False),
    "unknown": ("br9-host-01.netops.internal", "br9", False),
    "mismatch": ("br1-host-01.netops.internal", "br9", False),
    "no cert": ("br1-host-01.netops.internal", None, False),
}


def conf(server, ident, cert):
    lines = ["network={", "\tkey_mgmt=IEEE8021X", "\teap=TLS", f'\tidentity="{ident}"',
             '\tca_cert="/etc/radius-tls/lab-root.pem"', f'\tdomain_match="{server}.mgmt.netops.internal"',
             "\teapol_flags=0"]
    if cert:
        lines += [f'\tclient_cert="{IN}/{cert}.crt"', f'\tprivate_key="{IN}/{cert}.key"']
    return "\n".join(lines + ["}"]) + "\n"


def main():
    with tempfile.TemporaryDirectory() as t:
        tmp = Path(t)
        make_certs(tmp)
        for server, ip in SERVERS.items():
            c = container(server)
            print(f"{server} ({ip})")
            health = sh("docker", "inspect", "-f", "{{.State.Health.Status}}", c).stdout.strip()
            check("container healthy", health == "healthy", health or "not running")

            want = f"{server}.mgmt.netops.internal"
            verify = sh("docker", "exec", c, "sh", "-c",
                        "openssl verify -CAfile /etc/radius-tls/lab-root.pem -untrusted /run/radius-tls/intermediate.pem "
                        "/run/radius-tls/leaf.pem && openssl x509 -noout -subject -ext subjectAltName -in /run/radius-tls/leaf.pem")
            text = verify.stdout
            check("its certificate chains to the lab root and names this server and address",
                  verify.returncode == 0 and f"CN=" in text and want in text and f"IP Address:{ip}" in text,
                  " ".join(text.split())[:160] or verify.stderr.strip()[:160])
            cert, outcome = radsec_probe(ip)
            refused = cert is None and ("EOF" in outcome or "reset" in outcome.lower() or "closed" in outcome.lower())
            check("RADIUS/TLS from an address that is not a router is refused",
                  refused or outcome.startswith("closed"), outcome)

            sh("docker", "exec", c, "rm", "-rf", IN)
            sh("docker", "exec", c, "mkdir", "-p", "-m", "700", IN)
            for f in tmp.iterdir():
                sh("docker", "cp", str(f), f"{c}:{IN}/{f.name}")
            # With a Z: docker reads a time without a zone as the client's local time (2026-12-06).
            since = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 2))
            for case, (ident, crt, ok) in CASES.items():
                name = case.replace(" ", "-")
                sh("docker", "exec", "-i", c, "sh", "-c", f"cat > {IN}/{name}.conf", input=conf(server, ident, crt))
                r = sh("docker", "exec", c, "sh", "-c",
                       f'eapol_test -c {IN}/{name}.conf -a 127.0.0.1 -p 1812 -t 10 '
                       f'-s "$(cat /run/radius-tls/local-secret)" 2>&1 | grep -E "^(SUCCESS|FAILURE)" | head -1')
                got = r.stdout.strip() or "no result"
                want = "SUCCESS" if ok else "FAILURE"
                check(f"EAP-TLS {case}: {ident.split('.')[0]}" + (f" with {crt} certificate" if crt else " without a certificate"),
                      got == want, got)
            time.sleep(1)
            log = sh("docker", "logs", "--since", since, c).stdout + sh("docker", "logs", "--since", since, c).stderr
            ok_lines = [l for l in log.splitlines() if "Login OK" in l]
            bad_lines = [l for l in log.splitlines() if "Login incorrect" in l]
            check("server logs the accepted login under its identity",
                  any("br1-host-01.netops.internal" in l for l in ok_lines), f"{len(ok_lines)} Login OK")
            check("server logs every refused login", len(bad_lines) >= 4, f"{len(bad_lines)} Login incorrect")
            check("the lab-CA certificate is refused for its issuer",
                  any("unable to get local issuer" in l for l in bad_lines), "")
            sh("docker", "exec", c, "rm", "-rf", IN)
    failed = checks.count(False)
    print(f"\n{len(checks) - failed} of {len(checks)} passed." + ("" if not failed else f" {failed} FAILED."))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
