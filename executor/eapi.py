"""A small eAPI client for read commands (design doc §4.7 transport).

Changes go through NAPALM (config sessions, commit confirm); reads that need
exact control of the account and the TLS check use this.

TLS (design doc §4.13, DV-8 in docs/04): a Planned or Staged router still
presents EOS's self-signed certificate, so it can't be verified; every other
router presents its lab certificate, checked against the lab root.
"""

from pathlib import Path

import requests
import urllib3

from executor.accounts import Account

ROOT = Path(__file__).resolve().parent.parent
LAB_ROOT_CA = ROOT / "services" / "vault" / "tls" / "ca.pem"  # "NetOps Reference Lab CA" (make-certs.sh)
TIMEOUT = 15  # seconds; provisional until measured runs set it (design doc §4.7)
# While EOS restarts eAPI (its SSL profile changed), the web server can answer before
# /command-api is served again: HTTP 404 (seen on br1 right after a rollback, 2026-12-04,
# rehearsal R20261204T163403Z). That means "not serving yet", like a refused connection.
NOT_SERVING = (404, 502, 503)


class EapiError(Exception):
    """eAPI answered with an error, or could not be reached."""


class EapiUnreachable(EapiError):
    """No answer: connection refused, timed out, or TLS failed. The state is unknown."""


class EapiAuthError(EapiError):
    """The router refused the login (HTTP 401)."""


def tls_verify(status: str):
    """What requests should check for a router with this Nautobot status."""
    if status in ("Planned", "Staged"):
        return False  # DV-8: self-signed until the lab certificate is installed at the first push
    return str(LAB_ROOT_CA)


def run(ip: str, account: Account, commands: list, status: str, fmt: str = "json", verify=None) -> list:
    """Run commands in one eAPI request; return EOS's result list (one entry per command).
    verify overrides the TLS check chosen by status (used to require the lab certificate)."""
    verify = tls_verify(status) if verify is None else verify
    if verify is False:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    try:
        r = requests.post(
            f"https://{ip}/command-api", auth=(account.username, account.password), verify=verify,
            timeout=TIMEOUT,
            json={"jsonrpc": "2.0", "method": "runCmds", "id": 1,
                  "params": {"version": 1, "cmds": commands, "format": fmt}})
    except requests.exceptions.RequestException as err:
        raise EapiUnreachable(f"{type(err).__name__}: {err}") from None
    if r.status_code == 401:
        raise EapiAuthError(f"login refused for {account.username}")
    if r.status_code in NOT_SERVING:
        raise EapiUnreachable(f"eAPI not serving yet (HTTP {r.status_code})")
    if r.status_code != 200:
        raise EapiError(f"HTTP {r.status_code}")
    body = r.json()
    if "error" in body:
        raise EapiError(body["error"].get("message", "eAPI error"))
    return body["result"]
