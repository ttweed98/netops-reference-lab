"""Bootstrap the routers with the one local account instead of admin/admin (design doc §4.8).

  render   Log in to Vault as the executor (vault-clients.env), read the local
           account (secret/lab/aaa/local), hash its password with SHA-512 crypt
           (openssl passwd -6, as services/vault/load-secrets.sh does), and write
           topology/startup/ceos-bootstrap.cfg from topology/ceos-bootstrap.cfg.
           The output is git-ignored and mode 600: it holds the hash. Every "$" in
           the hash is written as "$$", because containerlab substitutes environment
           variables before it renders the file; the script checks that what
           containerlab will write to flash carries the hash exactly.
           The executor's policy reads the cleartext (the bootstrap credential) and
           not secret/lab/aaa/local-hash, so the hash is made here rather than read.
           Its salt differs from Vault's hash; the first push replaces that line.

  check    Before any redeploy, prove the rendered bootstrap loads on EOS without
           changing anything: for every cEOS node, fill containerlab's fields as
           containerlab will (node name, management IP, gateway), load the result
           into a configuration session emptied with "rollback clean-config" (what
           the router gets at boot), list any line EOS rejects, then ABORT. The
           running config is hashed before and after; the two must match.

  verify   For every cEOS node in topology/lab.clab.yml, log in over eAPI (HTTPS in
           VRF MGMT) as the local account and check: login works, the hostname is
           the node name, the session starts at privilege 15 (no "enable"), the local
           account exists and "admin" does not.
           Read-only: only "show" commands. The routers still present EOS's
           self-signed certificate (the lab CA certificate is installed by the
           executor in step 2.6), so this one check does not verify TLS.
           With --set-staged, and only if every router passed, it then sets each
           router that exists in Nautobot to status Staged: on bootstrap config the
           executor must log in with the local account (credential selection by status).

It never prints the password or the hash.

Usage (from the repo's top folder):
    uv run --with hvac==1.0.2 python topology/bootstrap.py render
    uv run --with hvac==1.0.2 python topology/bootstrap.py check
    sudo containerlab deploy -t topology/lab.clab.yml --reconfigure
    uv run --with hvac==1.0.2 python topology/bootstrap.py verify [--set-staged]
"""

import os
import re
import subprocess
import sys
from pathlib import Path

import hashlib

import hvac
import pynautobot
import requests
import urllib3
import yaml

ROOT = Path(__file__).resolve().parent.parent
TEMPLATE = ROOT / "topology" / "ceos-bootstrap.cfg"
OUTPUT = ROOT / "topology" / "startup" / "ceos-bootstrap.cfg"
TOPOLOGY = ROOT / "topology" / "lab.clab.yml"
CONTEXT = ROOT / "config_contexts" / "lab-services.yml"
NAUTOBOT = "http://localhost:8080"


def vault_local_account():
    """(username, password) of the local account, read with the executor's AppRole."""
    env = {}
    for line in (ROOT / "vault-clients.env").read_text().splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip()
    client = hvac.Client(url=env["VAULT_ADDR"], verify=str(ROOT / env["VAULT_CACERT"]))
    client.auth.approle.login(role_id=env["EXECUTOR_ROLE_ID"], secret_id=env["EXECUTOR_SECRET_ID"])
    data = client.secrets.kv.v2.read_secret_version(path="lab/aaa/local", mount_point="secret")["data"]["data"]
    client.logout()
    return data["username"], data["password"]


def intended_username():
    return yaml.safe_load(CONTEXT.read_text())["aaa"]["local_account"]["username"]


def containerlab_envsubst(text):
    """What containerlab's restricted envsubst does to text whose only "$" are doubled."""
    return text.replace("$$", "$")


def render():
    user, password = vault_local_account()
    if user != intended_username():
        sys.exit(f"render: Vault's local account is '{user}', config context lab-services says "
                 f"'{intended_username()}'. Fix one of them first.")
    run = subprocess.run(["openssl", "passwd", "-6", "-stdin"], input=password,
                         capture_output=True, text=True, check=True)
    hashed = run.stdout.strip()
    if not re.fullmatch(r"\$6\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}", hashed):
        sys.exit("render: openssl did not return a SHA-512 crypt hash")

    template = TEMPLATE.read_text()
    if "$" in template:
        sys.exit("render: the template itself must not contain '$' (containerlab would substitute it)")
    text = (template.replace("__LOCAL_USER__", user)
                    .replace("__LOCAL_SHA512__", hashed.replace("$", "$$")))
    if "__LOCAL_" in text:
        sys.exit("render: a placeholder was left unfilled")

    # Self-check: the line containerlab writes to flash must carry the hash exactly.
    flash = containerlab_envsubst(text)
    line = next(l for l in flash.splitlines() if l.startswith(f"username {user} "))
    if not line.endswith(f"secret sha512 {hashed}"):
        sys.exit("render: the hash would not survive containerlab's substitution")
    if re.search(r"(?<!\$)\$(?!\$)[A-Za-z_{]", text):
        sys.exit("render: an unescaped '$' would be substituted by containerlab")

    OUTPUT.parent.mkdir(mode=0o700, exist_ok=True)
    old = os.umask(0o077)
    try:
        OUTPUT.write_text(text)
    finally:
        os.umask(old)
    OUTPUT.chmod(0o600)
    print(f"wrote {OUTPUT.relative_to(ROOT)} (mode 600, git-ignored)")
    print(f"  local account: {user}; hash: SHA-512 crypt, {len(hashed)} characters, "
          f"every '$' doubled for containerlab ({hashed.count('$')} of them)")
    print("  checked: after containerlab's substitution the account line carries the hash exactly")
    return 0


def ceos_nodes():
    topo = yaml.safe_load(TOPOLOGY.read_text())["topology"]
    return {name: node["mgmt-ipv4"] for name, node in topo["nodes"].items()
            if node.get("kind") == "arista_ceos"}


def lab_gateway():
    return yaml.safe_load(TOPOLOGY.read_text())["mgmt"]["ipv4-gw"]


def as_booted(name, ip):
    """The rendered file as containerlab writes it to this node's flash (v0.83.0)."""
    text = containerlab_envsubst(OUTPUT.read_text())
    fields = {".ShortName": name, ".MgmtIPv4Address": ip, ".MgmtIPv4PrefixLength": "16",
              ".MgmtIPv4Gateway": lab_gateway()}
    for key, value in fields.items():
        text = re.sub(r"\{\{\s*" + re.escape(key) + r"\s*\}\}", value, text)
    if "{{" in text:
        sys.exit("check: a containerlab field in the template is not handled here")
    return text


def cli(name, commands):
    run = subprocess.run(["docker", "exec", f"clab-netops-ref-{name}", "Cli", "-p", "15", "-c", commands],
                         capture_output=True, text=True, check=False)
    return run.stdout + run.stderr


def running_hash(name):
    body = "\n".join(l for l in cli(name, "show running-config").splitlines() if not l.startswith("! Command:"))
    return hashlib.sha256(body.encode()).hexdigest()[:16]


def check():
    if not OUTPUT.exists():
        sys.exit(f"check: {OUTPUT.relative_to(ROOT)} not found; run render first")
    failed = 0
    for name, ip in sorted(ceos_nodes().items()):
        config = [l for l in as_booted(name, ip).splitlines() if l.strip() and not l.startswith("!") and l != "end"]
        before = running_hash(name)
        out = cli(name, "\n".join([f"configure session boot-{name}", "rollback clean-config", *config,
                                     "show session-config diffs", "abort"]))
        after = running_hash(name)
        errors = [l for l in out.splitlines() if l.startswith("% ")]
        state = "UNCHANGED" if before == after else "WARNING: running config CHANGED"
        if errors or before != after:
            failed += 1
            print(f"  FAIL  {name:<12} {len(errors)} rejected line(s); {state}")
            for e in errors:
                print(f"          {e}")
        else:
            print(f"  ok    {name:<12} {len(config)} lines accepted; {state} ({before})")
    print(f"\n{len(ceos_nodes()) - failed} of {len(ceos_nodes())} routers accept the bootstrap config.")
    return 1 if failed else 0


def eapi(ip, user, password, commands, fmt="json"):
    r = requests.post(f"https://{ip}/command-api", auth=(user, password), verify=False, timeout=15,
                      json={"jsonrpc": "2.0", "method": "runCmds", "id": 1,
                            "params": {"version": 1, "cmds": commands, "format": fmt}})
    if r.status_code != 200:
        raise RuntimeError(f"HTTP {r.status_code}")
    body = r.json()
    if "error" in body:
        raise RuntimeError(body["error"].get("message", "eAPI error"))
    return body["result"]


def verify(set_staged):
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)  # bootstrap only; see above
    user, password = vault_local_account()
    failed = 0
    for name, ip in sorted(ceos_nodes().items()):
        problems = []
        try:
            hostname = eapi(ip, user, password, ["show hostname"])[0]["hostname"]
        except (requests.RequestException, RuntimeError) as err:
            failed += 1
            print(f"  FAIL  {name:<12} {ip:<12} eAPI login as {user} failed: {err}")
            continue
        try:
            # No "enable": "aaa authorization exec default local" must give the account
            # its privilege 15 at login, as the intended config does through TACACS+.
            # Without that line EOS starts the session unprivileged and refuses
            # "show running-config" as an invalid command. eAPI refuses CLI output
            # filters such as "section", so the username lines are picked out here.
            running = eapi(ip, user, password, ["show running-config"], "text")[0]["output"]
            users = "\n".join(l for l in running.splitlines() if l.startswith("username "))
            if hostname != name:
                problems.append(f"hostname is '{hostname}'")
            if not re.search(rf"^username {re.escape(user)} .*secret sha512 ", users, re.M):
                problems.append(f"no '{user}' account with a sha512 secret")
            if re.search(r"^username admin ", users, re.M):
                problems.append("the admin account still exists")
        except (requests.RequestException, RuntimeError) as err:
            problems.append(f"logged in, but not at privilege 15 (reading the running config failed: {err})")
        if problems:
            failed += 1
            print(f"  FAIL  {name:<12} {ip:<12} " + "; ".join(problems))
        else:
            print(f"  ok    {name:<12} {ip:<12} {user} logs in over eAPI at privilege 15; admin absent")
    print(f"\n{len(ceos_nodes()) - failed} of {len(ceos_nodes())} routers on the bootstrap config.")
    if failed:
        return 1
    if set_staged:
        mark_staged()
    return 0


def mark_staged():
    token = next(l.split("=", 1)[1].strip() for l in (ROOT / "nautobot" / ".env").read_text().splitlines()
                 if l.startswith("NAUTOBOT_SUPERUSER_API_TOKEN="))
    nb = pynautobot.api(NAUTOBOT, token=token)
    staged = nb.extras.statuses.get(name="Staged")
    print("\nNautobot status (bootstrap config means the executor logs in with the local account):")
    for name in sorted(ceos_nodes()):
        dev = nb.dcim.devices.get(name=name)
        if dev is None:
            print(f"  skip       {name} (not in Nautobot yet)")
        elif dev.status.id == staged.id:  # nested objects come back as id/url at the default depth
            print(f"  unchanged  {name} (Staged)")
        else:
            was = nb.extras.statuses.get(id=dev.status.id).name
            dev.update({"status": staged.id})
            print(f"  updated    {name}: {was} -> Staged")


def main():
    if len(sys.argv) < 2 or sys.argv[1] not in ("render", "check", "verify"):
        sys.exit(__doc__)
    if sys.argv[1] == "render":
        return render()
    if sys.argv[1] == "check":
        return check()
    return verify("--set-staged" in sys.argv[2:])


if __name__ == "__main__":
    sys.exit(main())
