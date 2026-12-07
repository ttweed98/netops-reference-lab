"""Can the read path take a backup? Phase 6 proof, read-only (handover section X).

Golden Config's backup job (nautobot-golden-config 3.1.0) runs in the Nautobot worker with
the device's Secrets Group, through NAPALM 5.2.0's EOS driver over eAPI. Read from source:
  - nautobot-plugin-nornir 3.4.0 puts the device secret in optional_args "secret"; the EOS
    driver reads only "enable_password", so pyeapi 1.0.4 sends a bare "enable" before every
    command (Node.run_commands, send_enable=True).
  - svc-collector's TACACS+ profile permits only "show" and "terminal" commands.
  - NAPALM's EOS driver has "force_no_enable"; pyeapi has "enforce_verification" (else it
    uses an unverified TLS context).

This script logs in to one router as svc-collector (read with the collector AppRole) and
runs only reads:
  A  eAPI, lab certificate verified, "show running-config", no enable
  B  eAPI, lab certificate verified, "enable" then "show running-config" (what pyeapi sends)
  C  NAPALM get_config(running) set up as Golden Config sets it up (transport https, secret)
  D  C plus force_no_enable and enforce_verification, with the lab root as the trust store
  E  D with the system trust store only: must be refused (proves D really checks the router)

It never prints or saves configuration text (EOS shows keys as type 7): only line counts,
SHA-256 and whether the hostname line is there. Every case that reads the config must give
the same SHA-256. Writes collector-read-check-<router>.txt to Downloads.

Usage (repo top folder):
    uv run python tests/ceos/collector_read_check.py [router]      # default br1-rtr-01
"""

import hashlib
import logging
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from collector.vault import collector_client  # noqa: E402
from executor.accounts import Account  # noqa: E402
from executor.eapi import LAB_ROOT_CA, EapiError, run  # noqa: E402

DOWNLOADS = Path("/mnt/c/Users/tonyt/Downloads")
ACCOUNT_PATH = "lab/aaa/accounts/svc-collector"


def mgmt_ip(router: str) -> str:
    """Management address by the addressing rule (handover §3): brN = 10.255.N.1, cores .0.1/.0.2."""
    if router.startswith("br"):
        return f"10.255.{int(router[2])}.1"
    if router.startswith("dc-core-0"):
        return f"10.255.0.{int(router[-1])}"
    sys.exit(f"collector_read_check: unknown router {router!r}")


def summary(text: str, router: str) -> str:
    lines = text.splitlines()
    has_host = any(line.strip() == f"hostname {router}" for line in lines)
    return f"{len(lines)} lines, sha256 {hashlib.sha256(text.encode()).hexdigest()[:16]}, hostname line {'present' if has_host else 'MISSING'}"


def napalm_get(ip, account, optional_args):
    from napalm import get_network_driver  # imported here so the eAPI cases run even without it
    driver = get_network_driver("eos")(ip, account.username, account.password, timeout=30,
                                       optional_args=dict(optional_args))
    driver.open()
    try:
        return driver.get_config(retrieve="running")["running"]
    finally:
        driver.close()


def main():
    logging.getLogger("pyeapi").setLevel(logging.CRITICAL)  # its traceback for case E is noise; the case reports it
    router = sys.argv[1] if len(sys.argv) > 1 else "br1-rtr-01"
    ip = mgmt_ip(router)
    with collector_client() as client:
        data = client.secrets.kv.v2.read_secret_version(path=ACCOUNT_PATH, mount_point="secret")["data"]["data"]
    account = Account(data["username"], data["password"])
    if account.username != "svc-collector":
        sys.exit(f"collector_read_check: Vault returned account {account.username!r}, expected svc-collector")

    out, results, digests = [], {}, {}

    def say(line=""):
        print(line)
        out.append(line)

    say(f"collector_read_check {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} router {router} ({ip}) as {account.username}")
    say("Read-only: show commands only; no configuration text is printed or saved.")
    say()

    def case(name, label, fn, expect_ok=True):
        t0 = time.monotonic()
        try:
            text = fn()
            ok, detail = True, summary(text, router)
            digests[name] = hashlib.sha256(text.encode()).hexdigest()
        except Exception as err:  # noqa: BLE001 - every failure is evidence here
            ok, detail = False, f"{type(err).__name__}: {str(err)[:300]}"
        verdict = "measured" if expect_ok is None else ("as expected" if ok == expect_ok else "UNEXPECTED")
        results[name] = (ok, expect_ok)
        say(f"{name}  {'read' if ok else 'refused'}  ({verdict}, {time.monotonic() - t0:.1f} s)  {label}")
        say(f"     {detail}")

    case("A", "eAPI, verified TLS, show running-config, no enable",
         lambda: run(ip, account, ["show running-config"], "Active", fmt="text")[0]["output"])
    case("B", "eAPI, verified TLS, enable + show running-config (pyeapi's default)",
         lambda: run(ip, account, ["enable", "show running-config"], "Active", fmt="text")[1]["output"],
         expect_ok=None)
    gc_args = {"transport": "https", "secret": account.password}
    case("C", "NAPALM get_config as Golden Config sets it up (sends enable, TLS unverified)",
         lambda: napalm_get(ip, account, gc_args), expect_ok=None)

    saved = os.environ.get("SSL_CERT_FILE")
    try:
        os.environ["SSL_CERT_FILE"] = str(LAB_ROOT_CA)
        case("D", "NAPALM + force_no_enable + enforce_verification, lab root trusted",
             lambda: napalm_get(ip, account, {**gc_args, "force_no_enable": True, "enforce_verification": True}))
        os.environ.pop("SSL_CERT_FILE")
        case("E", "as D with the system trust store only (must be refused)",
             lambda: napalm_get(ip, account, {**gc_args, "force_no_enable": True, "enforce_verification": True}),
             expect_ok=False)
    finally:
        if saved is None:
            os.environ.pop("SSL_CERT_FILE", None)
        else:
            os.environ["SSL_CERT_FILE"] = saved

    say()
    same = len(set(digests.values())) <= 1
    say(f"Configs read: {', '.join(sorted(digests)) or 'none'}; identical: {'yes' if same else 'NO'}")
    unexpected = [n for n, (ok, exp) in results.items() if exp is not None and ok != exp]
    say(f"B (enable via eAPI): {'allowed' if results['B'][0] else 'refused'}; "
        f"C (Golden Config as installed): {'works' if results['C'][0] else 'fails'}")
    say(f"Result: {'PASS' if not unexpected and same else 'FAIL'}"
        + (f" (unexpected: {', '.join(unexpected)})" if unexpected else ""))

    if DOWNLOADS.is_dir():
        path = DOWNLOADS / f"collector-read-check-{router}.txt"
        path.write_text("\n".join(out) + "\n")
        print(f"Wrote {path}")
    return 0 if not unexpected and same else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except EapiError as err:
        sys.exit(f"collector_read_check: {err}")
