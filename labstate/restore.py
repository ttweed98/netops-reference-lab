"""Restore test of the lab's own state, from the copy in R2 (docs/06 §6, CP-9(1), step h6).

    uv run python -m labstate restore-test        (by hand; Tony at the keyboard)

Nothing touches the live services: both restores go into throwaway containers with no
network (--network none), removed at the end whatever happens.

  1  AppRole snapshot logs in and reads the R2 token; the newest manifest in R2 and the two
     files it names are downloaded (still encrypted) and checked against its SHA-256
  2  the age private key is pasted at a hidden prompt; it lives only in this process and is
     handed to age through a pipe, never written to a file
  3  Vault: a throwaway Vault (the live image, pinned) is initialised with its own one-time
     key, the snapshot is streamed in (decrypted straight into the container) and restored
     with -force. The throwaway is set up with the live Vault's seal shape (3 shares, threshold
     2, read from its status), so the lab's shares fit. It is then sealed under the lab's own keys: Tony types 2 of the 3 unseal
     keys and the admin password at Vault's own hidden prompts. Pass: unsealed; the known
     secret paths are present (metadata only, never a value); and the CA certificates of
     pki_int, pki_kea and pki_8021x are identical to the live ones (their private keys came
     back with them: a restore that lost them would have to re-issue every certificate)
  4  Nautobot: a throwaway PostgreSQL (the live image, pinned); the dump is streamed
     (decrypted) into pg_restore --exit-on-error. Pass: the same tables as the live database,
     and the same row counts in the intent tables (sites, devices, interfaces, IP addresses,
     prefixes, VLANs, secrets, secrets groups, config contexts, Git repositories)

Always writes restore-test-<time>-<STATUS>.txt to Downloads: the CP-9(1) evidence.
Exit code 0 only when green. Prints no secret.
"""

import datetime
import getpass
import hashlib
import json
import os
import re
import secrets
import shutil
import ssl
import subprocess
import tempfile
import time
import urllib.request
from pathlib import Path

from executor.precheck import GREEN, GREY, RED
from labstate.backup import (
    AGE,
    DOWNLOADS,
    ENV_FILE,
    POSTGRES,
    ROOT,
    Vault,
    parse_env,
    rclone_env,
    sha256,
    stamp,
    worst,
)

VAULT_IMAGE_FILE = ROOT / "services" / "vault" / "compose.yaml"
PG_IMAGE_FILE = ROOT / "nautobot" / "compose.yaml"
TV, TP = "netops-restore-vault", "netops-restore-pg"
LIVE_VAULT = "https://10.255.100.51:8200"
KNOWN_PATHS = ("lab/aaa/accounts/svc-backup", "lab/aaa/accounts/svc-executor", "lab/aaa/tacacs",
               "lab/ntp", "lab/bgp/as65000", "lab/backup/r2")
PKI = ("pki_int", "pki_kea", "pki_8021x")
INTENT_TABLES = ("dcim_location", "dcim_device", "dcim_interface", "ipam_ipaddress", "ipam_prefix", "ipam_vlan",
                 "extras_secret", "extras_secretsgroup", "extras_configcontext", "extras_gitrepository")
RCLONE = Path.home() / ".local" / "bin" / "rclone"


# --- pure helpers -------------------------------------------------------------------------

def pinned_image(compose_text: str, name: str) -> str:
    """The pinned image (name:tag@sha256:...) for `name` from a compose file."""
    m = re.search(rf"image:\s*({re.escape(name)}:\S+@sha256:[0-9a-f]{{64}})", compose_text)
    if not m:
        raise ValueError(f"no pinned {name} image found")
    return m.group(1)


def newest_manifest(names: list[str]) -> str | None:
    ok = sorted(n for n in names if re.fullmatch(r"manifest-\d{8}T\d{6}Z\.json", n))
    return ok[-1] if ok else None


def check_downloads(manifest: dict, folder: Path) -> tuple[str, str]:
    bad = []
    for kind in ("vault", "nautobot"):
        f = manifest.get("files", {}).get(kind)
        if not f:
            bad.append(f"{kind}: not in the manifest")
            continue
        p = folder / f["name"]
        if not p.exists():
            bad.append(f"{kind}: not downloaded")
        elif sha256(p) != f["sha256"]:
            bad.append(f"{kind}: SHA-256 differs from the manifest")
    return (RED, "; ".join(bad)) if bad else (GREEN, "both files match the manifest's SHA-256")


def valid_age_key(key: str) -> bool:
    return bool(re.fullmatch(r"AGE-SECRET-KEY-1[0-9A-Z]{58}", key))


def compare_counts(restored: dict, live: dict, tables=INTENT_TABLES) -> tuple[str, list[str]]:
    lines, status = [], GREEN
    for t in tables:
        r, lv = restored.get(t), live.get(t)
        if r is None or lv is None:
            lines.append(f"{t}: missing ({'restored' if r is None else 'live'})")
            status = RED
        elif r != lv:
            lines.append(f"{t}: restored {r}, live {lv}")
            status = RED
        else:
            lines.append(f"{t}: {r}")
    return status, lines


def parse_counts(text: str) -> dict:
    out = {}
    for line in text.strip().splitlines():
        name, _, n = line.partition("|")
        if n.strip().isdigit():
            out[name.strip()] = int(n)
    return out


def count_sql(tables) -> str:
    return " union all ".join(f"select '{t}', count(*) from {t}" for t in tables) + ";"


# --- the outside world ------------------------------------------------------------------

def sh(*cmd, **kw) -> subprocess.CompletedProcess:
    kw.setdefault("capture_output", True)
    kw.setdefault("text", True)
    kw.setdefault("timeout", 300)
    return subprocess.run(list(cmd), **kw)


def decrypt_into(key: str, enc: Path, dest_cmd: list[str]) -> tuple[bool, str]:
    """age -d (identity through a pipe, never a file) | dest_cmd. Returns (ok, error)."""
    r, w = os.pipe()
    os.write(w, (key + "\n").encode())
    os.close(w)
    age = subprocess.Popen([AGE, "-d", "-i", f"/dev/fd/{r}", str(enc)], stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, pass_fds=(r,))
    os.close(r)
    dst = subprocess.Popen(dest_cmd, stdin=age.stdout, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    age.stdout.close()
    _, derr = dst.communicate(timeout=1800)
    aerr = age.stderr.read().decode(errors="replace").strip()
    if age.wait():
        return False, f"age: {aerr[:200] or 'failed'} (wrong key?)"
    if dst.returncode:
        return False, derr.decode(errors="replace").strip()[-300:]
    return True, ""


def ca_pem_live(mount: str) -> str:
    ctx = ssl.create_default_context(cafile=str(ROOT / "services" / "vault" / "tls" / "ca.pem"))
    with urllib.request.urlopen(f"{LIVE_VAULT}/v1/{mount}/ca/pem", context=ctx, timeout=30) as r:
        return r.read().decode()


def fingerprint(pem: str) -> str:
    return hashlib.sha256(pem.strip().encode()).hexdigest()[:16]


def remove_throwaways() -> None:
    for c in (TV, TP):
        sh("docker", "rm", "-f", c)


def wait_for(check, seconds: int = 60, step: float = 1) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if check():
            return True
        time.sleep(step)
    return False


# --- the two restores --------------------------------------------------------------------

def restore_vault(key: str, enc: Path) -> tuple[str, list[str]]:
    image = pinned_image(VAULT_IMAGE_FILE.read_text(), "hashicorp/vault")
    # node_id as the live node's (services/vault/config/vault.hcl): the snapshot carries a Raft
    # configuration whose only voter is vault-01, and a node with another ID would never lead it.
    cfg = ('storage "raft" { path = "/tmp/raft" node_id = "vault-01" }\n'
           'listener "tcp" { address = "127.0.0.1:8200" tls_disable = true }\n'
           'api_addr = "http://127.0.0.1:8200"\ncluster_addr = "http://127.0.0.1:8201"\n'
           'disable_mlock = true\nui = false\n')
    r = sh("docker", "run", "-d", "--name", TV, "--network", "none", "-e", "VAULT_ADDR=http://127.0.0.1:8200",
           "-e", "SKIP_SETCAP=true", "--entrypoint", "sh", image, "-c",
           f"mkdir -p /tmp/raft && printf '%s' '{cfg}' > /tmp/v.hcl && exec vault server -config=/tmp/v.hcl")
    if r.returncode:
        return RED, [f"throwaway Vault did not start: {r.stderr.strip()[:200]}"]

    def status():
        s = sh("docker", "exec", TV, "vault", "status", "-format=json")
        try:
            return json.loads(s.stdout)
        except ValueError:
            return None
    if not wait_for(lambda: status() is not None, 30):
        return RED, ["throwaway Vault did not answer"]
    # The throwaway's seal must have the lab's shape (shares, threshold): after the restore it
    # keeps its own seal setting, and a 1-of-1 seal wants the 32-byte key itself, so the lab's
    # 33-byte shares are refused ("invalid key size 33", found on the first live run).
    live = json.loads(sh("docker", "exec", "netops-vault-vault-1", "vault", "status", "-format=json").stdout or "{}")
    n, t = live.get("n"), live.get("t")
    if not (isinstance(n, int) and isinstance(t, int) and 1 <= t <= n):
        return RED, [f"could not read the live Vault's seal shape (shares {n}, threshold {t})"]
    init = json.loads(sh("docker", "exec", TV, "vault", "operator", "init", f"-key-shares={n}", f"-key-threshold={t}",
                         "-format=json").stdout)
    tmp_keys, tmp_root = init["unseal_keys_b64"][:t], init["root_token"]
    for k in tmp_keys:
        sh("docker", "exec", TV, "vault", "operator", "unseal", k)
    tmp_key = None
    ok, err = decrypt_into(key, enc, ["docker", "exec", "-i", TV, "sh", "-c", "cat > /tmp/restore.snap"])
    if not ok:
        return RED, [f"snapshot not decrypted into the throwaway Vault: {err}"]
    r = sh("docker", "exec", "-e", "VAULT_TOKEN", TV, "vault", "operator", "raft", "snapshot", "restore", "-force",
           "/tmp/restore.snap", env={**os.environ, "VAULT_TOKEN": tmp_root})
    del tmp_key, tmp_keys, tmp_root
    if r.returncode:
        return RED, [f"snapshot restore refused: {r.stderr.strip()[-200:]}"]
    lines = ["snapshot restored with -force into the throwaway Vault"]
    wait_for(lambda: (status() or {}).get("sealed") is not None, 30)
    if (status() or {}).get("sealed"):
        print(f"\nThe restored Vault is sealed under the lab's own keys: {t} of your {n} unseal keys.")
        # Vault's own CLI prompt, exactly as when unsealing the live Vault: the key never passes
        # through this script, and a refusal shows Vault's own reason. Not captured: with -t,
        # docker sends the prompt down stdout. Up to 3 tries; stops once unsealed.
        for n in (1, 2, 3):
            print(f"\nUnseal key {n}:")
            subprocess.run(["docker", "exec", "-it", TV, "vault", "operator", "unseal"])
            st = status() or {}
            print(f"  -> progress {st.get('progress')}/{st.get('t')}, sealed {st.get('sealed')}")
            if st.get("sealed") is False:
                break
    st = status() or {}
    if st.get("sealed") is not False:
        return RED, [*lines, "still sealed after the unseal keys (see the lines above the summary for what Vault said)"]
    lines.append("unsealed with the lab's own unseal keys")
    print("\nNow the Vault admin password (user netops), at Vault's hidden prompt:")
    r = subprocess.run(["docker", "exec", "-it", TV, "vault", "login", "-no-print", "-method=userpass",
                        "username=netops"])
    if r.returncode:
        return RED, [*lines, "admin login to the restored Vault failed"]
    status_out = GREEN
    for p in KNOWN_PATHS:
        m = sh("docker", "exec", TV, "vault", "kv", "metadata", "get", "-mount=secret", "-format=json", p)
        try:
            v = json.loads(m.stdout)["data"]["current_version"]
            lines.append(f"secret/{p}: present (version {v})")
        except (ValueError, KeyError, TypeError):
            lines.append(f"secret/{p}: MISSING")
            status_out = RED
    for mount in PKI:
        restored = sh("docker", "exec", TV, "wget", "-qO-", f"http://127.0.0.1:8200/v1/{mount}/ca/pem").stdout
        try:
            live = ca_pem_live(mount)
        except OSError as e:
            lines.append(f"{mount} CA: live CA unreadable ({e})")
            status_out = worst([status_out, GREY])
            continue
        if restored.strip() and fingerprint(restored) == fingerprint(live):
            lines.append(f"{mount} CA: identical to live ({fingerprint(live)})")
        else:
            lines.append(f"{mount} CA: DIFFERENT from live or missing")
            status_out = RED
    return status_out, lines


def restore_nautobot(key: str, enc: Path) -> tuple[str, list[str]]:
    image = pinned_image(PG_IMAGE_FILE.read_text(), "postgres")
    r = sh("docker", "run", "-d", "--name", TP, "--network", "none", "-e", f"POSTGRES_PASSWORD={secrets.token_hex(16)}",
           "-e", "POSTGRES_DB=restoretest", image)
    if r.returncode:
        return RED, [f"throwaway PostgreSQL did not start: {r.stderr.strip()[:200]}"]
    def logs():
        r = sh("docker", "logs", TP)
        return r.stdout + r.stderr
    ready = wait_for(lambda: "PostgreSQL init process complete" in logs()
                     and sh("docker", "exec", TP, "pg_isready", "-U", "postgres").returncode == 0, 90)
    if not ready:
        return RED, ["throwaway PostgreSQL not ready in 90 s"]
    ok, err = decrypt_into(key, enc, ["docker", "exec", "-i", TP, "pg_restore", "-U", "postgres", "-d", "restoretest",
                                      "--no-owner", "--no-privileges", "--exit-on-error"])
    if not ok:
        return RED, [f"pg_restore failed: {err}"]
    lines = ["dump restored with pg_restore --exit-on-error"]
    tables_sql = "select tablename, 0 from pg_tables where schemaname='public';"

    def q(container, sql, live=False):
        if live:
            return sh("docker", "exec", container, "sh", "-c",
                      f'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -At -F "|" -c "{sql}"').stdout
        return sh("docker", "exec", container, "psql", "-U", "postgres", "-d", "restoretest", "-At", "-F", "|",
                  "-c", sql).stdout
    rt, lt = set(parse_counts(q(TP, tables_sql))), set(parse_counts(q(POSTGRES, tables_sql, live=True)))
    status_out = GREEN
    if rt == lt and rt:
        lines.append(f"tables: {len(rt)}, the same as live")
    else:
        lines.append(f"tables: restored {len(rt)}, live {len(lt)}; only restored {sorted(rt - lt)[:5]}, "
                     f"only live {sorted(lt - rt)[:5]}")
        status_out = RED
    want = [t for t in INTENT_TABLES if t in rt and t in lt]
    s, more = compare_counts(parse_counts(q(TP, count_sql(want))), parse_counts(q(POSTGRES, count_sql(want), live=True)))
    lines += [f"rows {m}" for m in more]
    missing = [t for t in INTENT_TABLES if t not in want]
    if missing:
        lines.append(f"intent tables not found: {missing}")
        s = RED
    return worst([status_out, s]), lines


# --- the run --------------------------------------------------------------------------------

def main(downloads: Path = DOWNLOADS) -> int:
    now = datetime.datetime.now(datetime.UTC)
    parts: list[tuple[str, str, list[str]]] = []
    work = Path(tempfile.mkdtemp(prefix="restore-test-", dir="/dev/shm"))
    try:
        v = Vault(parse_env(ENV_FILE.read_text()))
        v.login()
        r2 = v.r2()
        v.revoke()
        env = rclone_env(r2)
        names = sh(str(RCLONE), "lsf", f"r2:{r2['bucket']}/manifests/", env=env).stdout.split()
        name = newest_manifest(names)
        if not name:
            raise RuntimeError("no manifest in R2")
        sh(str(RCLONE), "copyto", f"r2:{r2['bucket']}/manifests/{name}", str(work / name), env=env, check=True)
        manifest = json.loads((work / name).read_text())
        for kind, prefix in (("vault", "vault"), ("nautobot", "nautobot")):
            f = manifest["files"][kind]["name"]
            sh(str(RCLONE), "copyto", f"r2:{r2['bucket']}/{prefix}/{f}", str(work / f), env=env, timeout=1800, check=True)
        s, d = check_downloads(manifest, work)
        parts.append((s, f"downloaded from R2: {name}", [d]))
        if s != GREEN:
            raise RuntimeError(d)

        print(f"Restore test of {name} (taken {manifest['taken']}), from R2.")
        key = getpass.getpass("Paste the AGE-SECRET-KEY line (hidden): ").strip()
        if not valid_age_key(key):
            raise RuntimeError("that is not an age secret key line (AGE-SECRET-KEY-1...)")
        remove_throwaways()
        try:
            s, lines = restore_vault(key, work / manifest["files"]["vault"]["name"])
            parts.append((s, "Vault snapshot restore", lines))
            s, lines = restore_nautobot(key, work / manifest["files"]["nautobot"]["name"])
            parts.append((s, "Nautobot dump restore", lines))
        finally:
            del key
            remove_throwaways()
            left = sh("docker", "ps", "-a", "--format", "{{.Names}}").stdout.split()
            gone = not any(c in left for c in (TV, TP))
            parts.append((GREEN if gone else RED, "throwaway containers removed" if gone else "throwaway containers LEFT",
                          [f"{TV}, {TP}"]))
    except Exception as e:
        parts.append((RED, "restore test stopped", [f"{type(e).__name__}: {str(e)[:300]}"]))
    finally:
        shutil.rmtree(work, ignore_errors=True)

    status = worst(p[0] for p in parts)
    out = [f"NetOps lab state RESTORE TEST from R2 (docs/06 §6, CP-9(1)), {stamp(now)} (UTC): {status.upper()}"]
    for s, title, lines in parts:
        out.append(f"  {s:5}  {title}")
        out += [f"           {ln}" for ln in lines]
    text = "\n".join(out)
    print("\n" + text)
    try:
        (downloads / f"restore-test-{stamp(now)}-{status.upper()}.txt").write_text(text + "\n")
    except OSError as e:
        print(f"could not write to {downloads}: {e}")
    return 0 if status == GREEN else 1
