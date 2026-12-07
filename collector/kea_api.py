"""Read-only access to the Kea servers' API (docs/02 §5.5, I1, I4).

Kea has no read-only API role (ISC's role-based access hook is a premium hook), and a client
certificate the servers trust may send any command. So read-only is enforced here: this client
sends only the commands in READ_ONLY and refuses any other before anything is sent.
"""

import os
import tempfile
from contextlib import contextmanager

READ_ONLY = frozenset({"status-get", "lease4-get-all"})
API_PORT = 8004          # each server's API listener on its management address (executor.kea)


class NotReadOnly(Exception):
    pass


@contextmanager
def tls_files(cert: dict):
    """The certificate, key and Kea CA as files for requests, in a private temporary folder
    that is removed afterwards."""
    with tempfile.TemporaryDirectory(prefix="collector-kea-") as d:
        os.chmod(d, 0o700)
        paths = {}
        for name, key in (("client.crt", "certificate"), ("client.key", "private_key"), ("ca.pem", "issuing_ca")):
            p = os.path.join(d, name)
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(cert[key].strip() + "\n")
            paths[key] = p
        yield paths


def call(mgmt_ip: str, command: str, files: dict, post=None, timeout: float = 5) -> list:
    """One command to one server. Raises NotReadOnly for anything but a read, and whatever the
    transport raises when the server can't be reached (the caller reports grey)."""
    if command not in READ_ONLY:
        raise NotReadOnly(f"{command!r} is not a read; the collector sends only {sorted(READ_ONLY)}")
    if post is None:
        import requests
        post = requests.post
    r = post(f"https://{mgmt_ip}:{API_PORT}/", json={"command": command}, timeout=timeout,
             verify=files["issuing_ca"], cert=(files["certificate"], files["private_key"]))
    r.raise_for_status()
    return r.json()
