"""Read the syslog receivers' files (docs/05 §6, §7). Not the network: the receivers are
lab services on the NUC, read with docker exec.

Each receiver files messages per source address: /var/log/remote/<ip>/<date>.log.
"""

import subprocess

RECEIVERS = {"syslog-01": "netops-services-syslog-01-1", "syslog-02": "netops-services-syslog-02-1"}


def holds(container: str, ip: str, text: str) -> tuple[bool | None, str]:
    """(True if a file from this source holds the text, False if not, None if unreadable; detail)."""
    r = subprocess.run(["docker", "exec", container, "grep", "-rl", "--", text, f"/var/log/remote/{ip}/"],
                       capture_output=True, text=True)
    if r.returncode == 0:
        return True, r.stdout.strip().splitlines()[0]
    if r.returncode == 1:
        return False, "not received yet"
    return None, (r.stderr.strip() or f"grep exit {r.returncode}")[:200]


def check_all(ip: str, text: str) -> dict[str, tuple[bool | None, str]]:
    return {name: holds(c, ip, text) for name, c in RECEIVERS.items()}
