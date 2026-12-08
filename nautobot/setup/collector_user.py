"""The collector's own Nautobot login: view only, read only (docs/07 E5).

The collector is the read path (docs/02 §1). Until now it read Nautobot with the superuser
token, the same one the orchestrator uses. From step e it runs as a service around the clock
(the exporter), so it gets its own:

  user        svc-collector: active, not staff, not superuser, no password (API token only)
  permission  collector-read: action "view" only, on every model of dcim, ipam, the DNS
              Models, BGP Models and Golden Config apps, and extras config contexts, their
              schemas, statuses, roles and tags. NOT Secrets, and Secrets Groups only as below.
              Golden Config's postprocessing endpoint answers anyone who can view Golden
              Config and the device, and resolves each secret only for a caller who can view
              that secret's Secrets Group (nautobot-golden-config 3.1.0,
              get_secret_by_secret_group_name); otherwise the value becomes "You have no
              permission to read this secret <group>".
  permission  collector-read-backup-group: "view" on Secrets Groups, constrained to the one
              named lab-backup (Tony, session 25, option A). Nautobot hides a linked object the
              caller can't view, so without it every router's Secrets Group reads as empty and
              collector backups' login check is red. No template refers to lab-backup, and
              Nautobot's API never returns secret values.
  token       write_enabled = False, so even a permission added later by mistake can't make
              it write. Written to collector.env at the repo top (git-ignored by *.env,
              mode 600) as NAUTOBOT_COLLECTOR_TOKEN; never printed.

Changes only what differs; a rerun with collector.env present keeps the token. --new-token
deletes svc-collector's tokens and writes a new one (rotation).

Then proves it with the new token, over the API:
  reads      devices (with config context and each router's Secrets Group name), interfaces,
             cables, BGP peerings, DNS zones, Golden Config records: all answer
  limited    the Secrets Groups list shows lab-backup and nothing else
  refused    Secrets; a write (PATCH of a router's comments to its own value, so nothing
             changes even if it were accepted)
  hidden     one router's postprocessed config: every secret is replaced by Golden Config's
             "You have no permission ..." text and none is left unresolved. The reply stays
             in memory; only the counts are reported, never the text
  distinct   the token is not the superuser token

Writes collector-user-<time>.txt to Downloads.

Usage (repo top folder, Nautobot running):
    uv run python nautobot/setup/collector_user.py               # create or check
    uv run python nautobot/setup/collector_user.py --new-token   # rotate the token
"""

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT))

from executor import inventory  # noqa: E402

URL = "http://localhost:8080"
CONTAINER = "netops-nautobot-nautobot-1"
ENV = inventory.COLLECTOR_ENV
KEY = "NAUTOBOT_COLLECTOR_TOKEN"
DOWNLOADS = Path("/mnt/c/Users/tonyt/Downloads")
USERNAME = "svc-collector"
PERMISSION = "collector-read"
GROUP_PERMISSION = "collector-read-backup-group"
BACKUP_GROUP = "lab-backup"
NO_PERMISSION = "You have no permission to read this secret"
APPS = ["dcim", "ipam", "nautobot_dns_models", "nautobot_bgp_models", "nautobot_golden_config"]
EXTRAS = ["configcontext", "configcontextschema", "status", "role", "tag"]
PROBE_ROUTER = "br1-rtr-01"

# Runs inside Nautobot (nautobot-server shell). Prints one line "RESULT {json}"; the token key
# appears in it only when a new token is made, and this script never prints that line.
SHELL = r'''
import json
from django.contrib.auth import get_user_model
from django.contrib.contenttypes.models import ContentType
from nautobot.users.models import ObjectPermission, Token
NEW = __NEW__
U = get_user_model()
out = {}
u, created = U.objects.get_or_create(username=__USER__)
fix = created or u.is_staff or u.is_superuser or not u.is_active or u.has_usable_password()
if fix:
    u.is_staff = False; u.is_superuser = False; u.is_active = True
    u.set_unusable_password(); u.save()
out["user"] = "created" if created else ("corrected" if fix else "unchanged")
want = set(ContentType.objects.filter(app_label__in=__APPS__)) | set(
    ContentType.objects.filter(app_label="extras", model__in=__EXTRAS__))
p, pc = ObjectPermission.objects.get_or_create(name=__PERM__, defaults={
    "actions": ["view"], "enabled": True, "description": "collector read path, docs/07 E5"})
changed = pc
if p.actions != ["view"] or not p.enabled or p.constraints:
    p.actions = ["view"]; p.enabled = True; p.constraints = None; p.save(); changed = True
if set(p.object_types.all()) != want:
    p.object_types.set(want); changed = True
if set(p.users.all()) != {u}:
    p.users.set([u]); changed = True
if p.groups.exists():
    p.groups.clear(); changed = True
out["permission"] = "created" if pc else ("updated" if changed else "unchanged")
out["object_types"] = len(want)
out["apps"] = sorted({ct.app_label for ct in want})
out["secret_types"] = sorted(ct.model for ct in want if ct.model in ("secret", "secretsgroup", "secretsgroupassociation"))
g, gc = ObjectPermission.objects.get_or_create(name=__GPERM__, defaults={
    "actions": ["view"], "enabled": True, "constraints": {"name": __GROUP__},
    "description": "collector: the backup Secrets Group's name only, docs/07 E5 option A"})
gchanged = gc
if g.actions != ["view"] or not g.enabled or g.constraints != {"name": __GROUP__}:
    g.actions = ["view"]; g.enabled = True; g.constraints = {"name": __GROUP__}; g.save(); gchanged = True
gwant = set(ContentType.objects.filter(app_label="extras", model="secretsgroup"))
if set(g.object_types.all()) != gwant:
    g.object_types.set(gwant); gchanged = True
if set(g.users.all()) != {u}:
    g.users.set([u]); gchanged = True
if g.groups.exists():
    g.groups.clear(); gchanged = True
out["group_permission"] = "created" if gc else ("updated" if gchanged else "unchanged")
out["group_permission_types"] = sorted(ct.model for ct in g.object_types.all())
out["group_permission_constraints"] = g.constraints
others = ObjectPermission.objects.filter(users=u).exclude(pk__in=[p.pk, g.pk]).count()
out["other_permissions"] = others
tokens = Token.objects.filter(user=u)
if NEW or not tokens.exists():
    tokens.delete()
    t = Token.objects.create(user=u, write_enabled=False, description="collector read path (docs/07 E5)")
    out["token"] = t.key
out["tokens"] = Token.objects.filter(user=u).count()
out["write_enabled"] = sorted({t.write_enabled for t in Token.objects.filter(user=u)})
print("RESULT " + json.dumps(out))
'''


def shell(new: bool) -> dict:
    code = (SHELL.replace("__NEW__", "True" if new else "False")
            .replace("__USER__", repr(USERNAME)).replace("__PERM__", repr(PERMISSION))
            .replace("__GPERM__", repr(GROUP_PERMISSION)).replace("__GROUP__", repr(BACKUP_GROUP))
            .replace("__APPS__", repr(APPS)).replace("__EXTRAS__", repr(EXTRAS)))
    r = subprocess.run(["docker", "exec", CONTAINER, "nautobot-server", "shell", "-c", code],
                       capture_output=True, text=True, timeout=180)
    for line in r.stdout.splitlines():
        if line.startswith("RESULT "):
            return json.loads(line[len("RESULT "):])
    # stderr can hold Django's traceback (no secret); stdout is never shown.
    sys.exit(f"collector_user: no result from nautobot-server shell (exit {r.returncode}):\n{r.stderr[-1500:]}")


def write_env(token: str) -> None:
    """collector.env, mode 600 from the start (never world-readable, even for a moment)."""
    if ENV.exists():
        ENV.unlink()
    fd = os.open(ENV, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(f"# Nautobot token of user svc-collector (view only, write disabled), docs/07 E5.\n"
                f"# Written by nautobot/setup/collector_user.py. Never commit (*.env is git-ignored).\n"
                f"{KEY}={token}\n")


def proofs(token: str) -> list[tuple[bool, str]]:
    s = requests.Session()
    s.headers.update({"Authorization": f"Token {token}", "Accept": "application/json"})
    out = []

    def get(path, params=None):
        return s.get(f"{URL}{path}", params=params or {}, timeout=30)

    def reads(label, path, params=None, minimum=1):
        r = get(path, params)
        n = r.json().get("count", 0) if r.status_code == 200 else 0
        out.append((r.status_code == 200 and n >= minimum, f"reads    {label}: HTTP {r.status_code}, {n} objects"))
        return r

    r = reads("routers with config context", "/api/dcim/devices/",
              {"name": PROBE_ROUTER, "include": "config_context", "depth": 1})
    dev = r.json()["results"][0] if r.status_code == 200 and r.json().get("results") else None
    ctx_ok = bool(dev and dev.get("config_context"))
    out.append((ctx_ok, f"reads    {PROBE_ROUTER} config context: {'present' if ctx_ok else 'MISSING'}"))
    sg = (dev or {}).get("secrets_group") or {}
    out.append((sg.get("name") == BACKUP_GROUP,
                f"reads    {PROBE_ROUTER} Secrets Group name (nested, for collector backups): {sg.get('name')!r}"))
    reads("devices", "/api/dcim/devices/", {"limit": 1}, minimum=13)
    reads("interfaces", "/api/dcim/interfaces/", {"limit": 1}, minimum=100)
    reads("cables", "/api/dcim/cables/", {"limit": 1}, minimum=14)
    reads("BGP peerings", "/api/plugins/bgp/peerings/", {"limit": 1}, minimum=9)
    reads("DNS zones", "/api/plugins/dns/dns-zones/", {"limit": 1}, minimum=8)
    reads("Golden Config records", "/api/plugins/golden-config/golden-config/", {"limit": 1}, minimum=6)

    r = get("/api/extras/secrets-groups/", {"limit": 100, "depth": 0})
    names = sorted(x.get("name", "?") for x in r.json().get("results", [])) if r.status_code == 200 else []
    out.append((r.status_code == 200 and names == [BACKUP_GROUP],
                f"limited  Secrets Groups visible: HTTP {r.status_code}, {names or 'none'} (want only {BACKUP_GROUP})"))
    r = get("/api/extras/secrets/", {"limit": 1})
    n = r.json().get("count", 0) if r.status_code == 200 else 0
    out.append((r.status_code == 403 or (r.status_code == 200 and n == 0),
                f"refused  Secrets: HTTP {r.status_code}, {n} visible"))
    if dev:
        # The reply is held in memory only and never printed or saved: only counts are reported.
        r = s.get(f"{URL}/api/plugins/golden-config/config-postprocessing/{dev['id']}/", timeout=60)
        config = (r.json().get("config") or "") if r.status_code == 200 else ""
        hidden = config.count(NO_PERMISSION)
        left = config.count("get_secret_by_secret_group_name")
        del config
        ok = r.status_code == 403 or (r.status_code == 200 and hidden >= 1 and left == 0)
        out.append((ok, f"hidden   secrets in {PROBE_ROUTER}'s postprocessed config: HTTP {r.status_code}, "
                        f"{hidden} replaced by \"{NO_PERMISSION} ...\", {left} unresolved"))
        same = dev.get("comments", "")
        r = s.patch(f"{URL}/api/dcim/devices/{dev['id']}/", json={"comments": same}, timeout=30)
        out.append((r.status_code == 403, f"refused  write (PATCH comments to its own value): HTTP {r.status_code}"))
    else:
        out.append((False, "refused  postprocessing and write: not tested (router not read)"))
    try:
        su = inventory._env_value(ROOT / "nautobot" / ".env", "NAUTOBOT_SUPERUSER_API_TOKEN")
    except OSError:
        su = None
    out.append((su is not None and su != token, "distinct not the superuser token" if su and su != token
                else "distinct SAME AS the superuser token, or nautobot/.env unreadable"))
    return out


def main(argv: list[str]) -> int:
    new = "--new-token" in argv
    have = inventory._env_value(ENV, KEY)
    lines = [f"collector_user {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}"
             f" ({'new token' if new else 'create or check'})"]
    res = shell(new or not have)
    token = res.pop("token", None)
    if token:
        write_env(token)
        lines.append(f"token    new, written to {ENV.name} (mode {oct(ENV.stat().st_mode & 0o777)}), not shown")
    else:
        lines.append(f"token    kept ({ENV.name}, mode {oct(ENV.stat().st_mode & 0o777)})")
    lines.append(f"user     {USERNAME}: {res['user']}")
    lines.append(f"perm     {PERMISSION}: {res['permission']}; view on {res['object_types']} models in "
                 f"{', '.join(res['apps'])}; other permissions for the user: {res['other_permissions']}")
    lines.append(f"tokens   {res['tokens']} for {USERNAME}; write_enabled {res['write_enabled']}")
    results = [(res["secret_types"] == [], f"setup    no Secrets model in the permission: {res['secret_types'] or 'none'}"),
               (res["group_permission_types"] == ["secretsgroup"]
                and res["group_permission_constraints"] == {"name": BACKUP_GROUP},
                f"setup    {GROUP_PERMISSION}: {res['group_permission']}; view on "
                f"{res['group_permission_types']} where {res['group_permission_constraints']}"),
               (res["other_permissions"] == 0, "setup    the user has no other permission"),
               (res["tokens"] == 1 and res["write_enabled"] == [False], "setup    one token, write disabled")]
    results += proofs(inventory._env_value(ENV, KEY))
    lines += [f"  {'ok  ' if ok else 'FAIL'}  {text}" for ok, text in results]
    passed = all(ok for ok, _ in results)
    lines.append(f"Result: {'PASS' if passed else 'FAIL'} ({sum(ok for ok, _ in results)} of {len(results)})")
    print("\n".join(lines))
    if DOWNLOADS.is_dir():
        path = DOWNLOADS / f"collector-user-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}.txt"
        path.write_text("\n".join(lines) + "\n")
        print(f"Wrote {path}")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
