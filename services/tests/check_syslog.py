"""Prove the two syslog receivers (docs/05-syslog-design.md §7, tests 1, 2 and 4).

For each receiver (syslog-01 10.255.100.71, syslog-02 10.255.100.72):
  - the container is healthy (listening on 6514, certificate > 7 days left)
  - its certificate chains to the lab root and matches syslog-0N.mgmt.netops.internal
  - a client with a lab certificate (signed here by Vault's router-mgmt role through
    the executor AppRole, so it carries client auth) is accepted, and its RFC 5425
    message is stored in RFC 5424 form under the client's source address
  - a client with NO certificate is refused: its message is never stored
  - a client with a certificate from ANOTHER CA (made here, self-signed) is refused
  - the 90-day cleanup job is scheduled
Then failover (test 4): with syslog-01 stopped, syslog-02 still stores messages;
syslog-01 is started again and must store messages again.

Test keys and certificates are generated in a temporary folder and discarded.
The live test from a router (test 3) and the login/config-change test (test 5)
come after br1's certificate install.

Usage (from the repo's top folder):
    uv run --with hvac==1.0.2 python services/tests/check_syslog.py
"""

import socket
import ssl
import subprocess
import sys
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import re

import hvac

ROOT = Path(__file__).resolve().parent.parent.parent
CA = ROOT / "services" / "vault" / "tls" / "ca.pem"
RECEIVERS = {"syslog-01": "10.255.100.71", "syslog-02": "10.255.100.72"}
PROJECT = "netops-services"  # Compose names the containers <project>-<service>-1
CLIENT_CN = "chk-syslog-client.mgmt.netops.internal"
HOST_IP = "10.255.255.254"  # the NUC on netops-mgmt: the source address the receivers see
failed = 0


def report(name, ok, detail=""):
    global failed
    failed += not ok
    print(f"  {'PASS' if ok else 'FAIL'}  {name}{f' ({detail})' if detail and not ok else ''}")


def env():
    out = {}
    for line in (ROOT / "vault-clients.env").read_text().splitlines():
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def cname(name):
    return f"{PROJECT}-{name}-1"


def run(*cmd):
    return subprocess.run(cmd, capture_output=True, text=True)


def lab_client_cert(tmp):
    """Key + CSR here; the executor AppRole has Vault sign it with router-mgmt."""
    e = env()
    key, csr = Path(tmp, "lab.key"), Path(tmp, "lab.csr")
    run("openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(csr),
        "-subj", f"/CN={CLIENT_CN}", "-addext", f"subjectAltName=DNS:{CLIENT_CN},IP:{HOST_IP}")
    v = hvac.Client(url=e["VAULT_ADDR"], verify=str(ROOT / e["VAULT_CACERT"]), timeout=10)
    v.auth.approle.login(role_id=e["EXECUTOR_ROLE_ID"], secret_id=e["EXECUTOR_SECRET_ID"])
    data = v.secrets.pki.sign_certificate(name="router-mgmt", csr=csr.read_text(), common_name=CLIENT_CN,
                                          extra_params={"ip_sans": HOST_IP, "ttl": "1h"},
                                          mount_point="pki_int")["data"]
    v.logout()
    chain = Path(tmp, "lab-chain.pem")
    chain.write_text(data["certificate"] + "\n" + data["issuing_ca"] + "\n")
    return chain, key


def other_ca_cert(tmp):
    """A self-signed certificate with a lab-looking name, from no lab CA."""
    key, crt = Path(tmp, "evil.key"), Path(tmp, "evil.pem")
    run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-keyout", str(key),
        "-out", str(crt), "-subj", "/CN=chk-evil.mgmt.netops.internal",
        "-addext", "subjectAltName=DNS:chk-evil.mgmt.netops.internal")
    return crt, key


def send(name, ip, cert=None, key=None):
    """Send one RFC 5424 message over RFC 5425 (octet-counted). Returns (marker, peer cert or error)."""
    marker = f"chk-{uuid.uuid4().hex[:12]}"
    ts = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    msg = f"<134>1 {ts} chk-client check_syslog - - - {marker}"
    frame = f"{len(msg.encode())} {msg}".encode()
    ctx = ssl.create_default_context(cafile=str(CA))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if cert:
        ctx.load_cert_chain(str(cert), str(key))
    try:
        with socket.create_connection((ip, 6514), timeout=5) as raw:
            with ctx.wrap_socket(raw, server_hostname=f"{name}.mgmt.netops.internal") as tls:
                peer = tls.getpeercert()
                tls.sendall(frame)
                time.sleep(0.5)
        return marker, peer
    except (ssl.SSLError, OSError) as err:
        return marker, err


def stored(name, marker, wait=6):
    """Is the marker in a file under /var/log/remote/<HOST_IP>/ on that receiver? Returns the line."""
    for _ in range(wait):
        r = run("docker", "exec", cname(name), "sh", "-c", f"grep -h {marker} /var/log/remote/{HOST_IP}/*.log 2>/dev/null")
        if r.stdout.strip():
            return r.stdout.strip().splitlines()[0]
        time.sleep(1)
    return ""


def health(name):
    return run("docker", "inspect", "-f", "{{.State.Health.Status}}", cname(name)).stdout.strip()


def main():
    with tempfile.TemporaryDirectory() as tmp:
        lab_cert, lab_key = lab_client_cert(tmp)
        evil_cert, evil_key = other_ca_cert(tmp)

        for name, ip in RECEIVERS.items():
            print(f"{name} ({ip})")
            report("container healthy", health(name) == "healthy", health(name))

            marker, peer = send(name, ip, lab_cert, lab_key)
            ok = isinstance(peer, dict)
            report("its certificate chains to the lab root and matches its name", ok, str(peer))
            line = stored(name, marker) if ok else ""
            report("lab client accepted; message stored under its source address", bool(line))
            report("stored in RFC 5424 form", bool(re.match(r"<\d{1,3}>1 \d{4}-\d\d-\d\dT", line)), line[:60])

            marker, _ = send(name, ip)
            report("client without a certificate refused (nothing stored)", not stored(name, marker, wait=3))

            marker, _ = send(name, ip, evil_cert, evil_key)
            report("client with another CA's certificate refused (nothing stored)", not stored(name, marker, wait=3))

            cron = run("docker", "exec", cname(name), "cat", "/etc/crontabs/root").stdout
            report("90-day cleanup scheduled", "SYSLOG_RETENTION_DAYS=90" in cron and "cleanup.sh" in cron, cron.strip())

        print("failover")
        run("docker", "stop", cname("syslog-01"))
        marker, peer = send("syslog-02", RECEIVERS["syslog-02"], lab_cert, lab_key)
        report("syslog-01 stopped: syslog-02 still stores", isinstance(peer, dict) and bool(stored("syslog-02", marker)))
        run("docker", "start", cname("syslog-01"))
        for _ in range(30):
            if health("syslog-01") == "healthy":
                break
            time.sleep(2)
        marker, peer = send("syslog-01", RECEIVERS["syslog-01"], lab_cert, lab_key)
        report("syslog-01 restarted (new certificate, same key) and stores again",
               isinstance(peer, dict) and bool(stored("syslog-01", marker)))

    print(f"\n{'All checks passed.' if not failed else f'{failed} check(s) FAILED.'}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
