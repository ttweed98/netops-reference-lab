"""Daily backup of the lab's own state (docs/06 §6, B10, step h4).

    uv run python -m labstate backup

In order, every part independent of the others (a sealed Vault still lets the Nautobot dump
run and upload):

  1  host clock against the public pool (B13): shown and counted, never blocking, as in the
     renewal run; a backup with a wrong clock is still better than none
  2  Vault unsealed (`vault status` in the container)
  3  AppRole snapshot (vault-snapshot.env) logs in from the lab host: reads the R2 token
  4  Vault Raft snapshot (GET sys/storage/raft/snapshot) streamed straight into `age`
  5  Nautobot dump (`pg_dump -Fc` inside the PostgreSQL container) streamed straight into `age`
     Plain text never touches the disk. Each stream is checked by its first bytes (a snapshot
     is gzip, a custom-format dump starts PGDMP) and its size, without decrypting anything:
     the NUC holds only the public key (services/lab-backup/age-recipient.txt)
  6  kept in ~/backups/lab-state/<UTC date>/ (mode 700/600); days older than 14 are removed
  7  uploaded to R2 under vault/, nautobot/ and manifests/ with unique UTC names (the bucket
     lock refuses overwrites), each listed back and its size compared

green: every part done; red: a part failed; grey: something could not be known (clock pool
unreachable). Unknown is never green. One summary goes to the journal (journalctl -u
netops-lab-backup); anything not green also leaves lab-state-backup-<time>-<STATUS>.txt in
Downloads. Exit code 0 only when green. Prints no secret and no token.
"""

import datetime
import hashlib
import json
import os
import shutil
import ssl
import subprocess
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

from executor.precheck import GREEN, GREY, RED

ROOT = Path(__file__).resolve().parent.parent
DOWNLOADS = Path("/mnt/c/Users/tonyt/Downloads")
BASE = Path.home() / "backups" / "lab-state"
ENV_FILE = ROOT / "vault-snapshot.env"
RECIPIENT = ROOT / "services" / "lab-backup" / "age-recipient.txt"
RCLONE = Path.home() / ".local" / "bin" / "rclone"
AGE = "age"
VAULT = "netops-vault-vault-1"
POSTGRES = "netops-nautobot-postgres-1"
KEEP_DAYS = 14
CHUNK = 1 << 16
# Smallest plausible plain sizes: the first snapshot was 227,544 bytes (step h2) and a full
# Nautobot dump about 1.4 MB (2026-12-03). Far below these is a broken stream, not a backup.
MIN_BYTES = {"vault": 50_000, "nautobot": 200_000}
MAGIC = {"vault": b"\x1f\x8b", "nautobot": b"PGDMP"}
SUFFIX = {"vault": "snap.age", "nautobot": "dump.age"}
RANK = {GREEN: 0, GREY: 1, RED: 2}


@dataclass
class Part:
    name: str
    status: str = GREY
    detail: str = "not run"
    data: dict = field(default_factory=dict)


def worst(statuses) -> str:
    statuses = list(statuses)
    return max(statuses, key=RANK.__getitem__) if statuses else GREY


# --- small pure helpers ----------------------------------------------------------------

def parse_env(text: str) -> dict:
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def stamp(now: datetime.datetime) -> str:
    return now.strftime("%Y%m%dT%H%M%SZ")


def remote_name(kind: str, now: datetime.datetime) -> str:
    return f"{kind}/{kind}-{stamp(now)}.{SUFFIX[kind]}"


def prune(base: Path, today: datetime.date, keep: int = KEEP_DAYS) -> list[str]:
    """Remove day folders (YYYY-MM-DD) older than `keep` days. Anything else is left alone."""
    removed = []
    if not base.is_dir():
        return removed
    for d in sorted(base.iterdir()):
        try:
            day = datetime.date.fromisoformat(d.name)
        except ValueError:
            continue
        if d.is_dir() and (today - day).days >= keep:
            shutil.rmtree(d)
            removed.append(d.name)
    return removed


def check_stream(kind: str, head: bytes, size: int) -> tuple[str, str]:
    if not head.startswith(MAGIC[kind]):
        return RED, f"stream does not start like a {kind} backup ({head[:5]!r}): not uploaded"
    if size < MIN_BYTES[kind]:
        return RED, f"only {size} bytes (expected at least {MIN_BYTES[kind]}): not uploaded"
    return GREEN, f"{size} bytes"


def stream_encrypt(chunks, recipient: str, out: Path, popen=subprocess.Popen) -> tuple[int, bytes, str]:
    """Write `chunks` (plain bytes) through `age -r recipient` into `out`. Returns
    (plain bytes, first 8 plain bytes, age's error or ''). Plain text never touches the disk."""
    size, head = 0, b""
    p = popen([AGE, "-r", recipient, "-o", str(out)], stdin=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        for c in chunks:
            if len(head) < 8:
                head += c[: 8 - len(head)]
            size += len(c)
            p.stdin.write(c)
    except BaseException:
        p.stdin.close()
        p.wait()
        raise
    p.stdin.close()
    err = p.stderr.read().decode(errors="replace").strip() if p.stderr else ""
    rc = p.wait()
    return size, head, (err or f"age exit {rc}") if rc else ""


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for c in iter(lambda: f.read(CHUNK), b""):
            h.update(c)
    return h.hexdigest()


# --- the outside world (replaced in tests) -------------------------------------------------

def docker(*args: str, timeout: int = 60) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)


class Vault:
    """The snapshot AppRole over HTTPS, from the lab host (the AppRole is bound to it)."""

    def __init__(self, env: dict):
        self.addr = env["VAULT_ADDR"].rstrip("/")
        self.ctx = ssl.create_default_context(cafile=str(ROOT / env["VAULT_CACERT"]))
        self.role_id, self.secret_id = env["SNAPSHOT_ROLE_ID"], env["SNAPSHOT_SECRET_ID"]
        self.token = None

    def _req(self, method: str, path: str, body: dict | None = None):
        req = urllib.request.Request(f"{self.addr}/v1/{path}", method=method,
                                     data=json.dumps(body).encode() if body is not None else None)
        if self.token:
            req.add_header("X-Vault-Token", self.token)
        return urllib.request.urlopen(req, context=self.ctx, timeout=120)

    def login(self) -> None:
        with self._req("POST", "auth/approle/login", {"role_id": self.role_id, "secret_id": self.secret_id}) as r:
            self.token = json.load(r)["auth"]["client_token"]

    def r2(self) -> dict:
        with self._req("GET", "secret/data/lab/backup/r2") as r:
            return json.load(r)["data"]["data"]

    def snapshot_chunks(self):
        with self._req("GET", "sys/storage/raft/snapshot") as r:
            yield from iter(lambda: r.read(CHUNK), b"")

    def revoke(self) -> None:
        if self.token:
            try:
                self._req("POST", "auth/token/revoke-self", {}).close()
            finally:
                self.token = None


def pg_dump_chunks(popen=subprocess.Popen):
    """`pg_dump -Fc` inside the PostgreSQL container (local socket, the image's own user)."""
    p = popen(["docker", "exec", POSTGRES, "sh", "-c", 'exec pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc'],
              stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    yield from iter(lambda: p.stdout.read(CHUNK), b"")
    err = p.stderr.read().decode(errors="replace").strip()
    if p.wait():
        raise RuntimeError(f"pg_dump failed: {err[:200]}")


def rclone_env(r2: dict) -> dict:
    env = dict(os.environ)
    env.update({
        "RCLONE_CONFIG": "/dev/null",
        "RCLONE_CONFIG_R2_TYPE": "s3",
        "RCLONE_CONFIG_R2_PROVIDER": "Cloudflare",
        "RCLONE_CONFIG_R2_NO_CHECK_BUCKET": "true",
        "RCLONE_CONFIG_R2_ACCESS_KEY_ID": r2["access_key_id"],
        "RCLONE_CONFIG_R2_SECRET_ACCESS_KEY": r2["secret_access_key"],
        "RCLONE_CONFIG_R2_ENDPOINT": r2["endpoint"],
    })
    return env


def rclone(args: list[str], env: dict, run=subprocess.run) -> subprocess.CompletedProcess:
    return run([str(RCLONE), *args], env=env, capture_output=True, text=True, timeout=1800)


def upload(local: Path, bucket: str, key: str, env: dict, run=subprocess.run) -> tuple[str, str]:
    r = rclone(["copyto", str(local), f"r2:{bucket}/{key}"], env, run)
    if r.returncode:
        return RED, f"upload refused: {(r.stderr.strip().splitlines() or ['no error text'])[-1][:200]}"
    r = rclone(["lsjson", f"r2:{bucket}/{key}"], env, run)
    try:
        listed = json.loads(r.stdout)
    except ValueError:
        listed = []
    size = local.stat().st_size
    if len(listed) != 1 or listed[0].get("Size") != size:
        return RED, f"uploaded, but listing shows {[e.get('Size') for e in listed]} not {size} bytes"
    return GREEN, f"r2:{bucket}/{key} ({size} bytes, listed back)"


# --- the run -----------------------------------------------------------------------------

@dataclass
class World:
    """Everything the run touches. Tests replace these."""
    clock: object = None            # () -> (status, line)
    vault_unsealed: object = None   # () -> (bool | None, detail)
    vault: object = None            # () -> Vault-like (login, r2, snapshot_chunks, revoke)
    pg_chunks: object = pg_dump_chunks
    encrypt: object = stream_encrypt
    upload: object = upload
    now: object = None              # () -> aware UTC datetime
    base: Path = BASE
    recipient: Path = RECIPIENT


def default_world() -> World:
    from orchestrator.scheduled import host_clock, vault_unsealed
    return World(
        clock=host_clock,
        vault_unsealed=vault_unsealed,
        vault=lambda: Vault(parse_env(ENV_FILE.read_text())),
        now=lambda: datetime.datetime.now(datetime.UTC),
    )


def _encrypt_part(part: Part, kind: str, chunks, recipient: str, folder: Path, now, w: World) -> Path | None:
    out = folder / Path(remote_name(kind, now)).name
    partial = out.with_name(out.name + ".partial")
    try:
        size, head, err = w.encrypt(chunks, recipient, partial)
    except Exception as e:  # the stream broke part-way (Vault or pg_dump)
        partial.unlink(missing_ok=True)
        part.status, part.detail = RED, f"{type(e).__name__}: {str(e)[:200]}"
        return None
    if err:
        partial.unlink(missing_ok=True)
        part.status, part.detail = RED, f"age: {err[:200]}"
        return None
    part.status, part.detail = check_stream(kind, head, size)
    part.data.update(plain_bytes=size)
    if part.status != GREEN:
        partial.unlink(missing_ok=True)
        return None
    partial.rename(out)
    out.chmod(0o600)
    part.data.update(file=str(out), encrypted_bytes=out.stat().st_size, sha256=sha256(out))
    return out


def run(w: World) -> tuple[str, list[Part], datetime.datetime]:
    now = w.now()
    clock, vstat, login, snap, dump, keep, up = (Part(n) for n in (
        "host clock", "Vault unsealed", "Vault login (AppRole snapshot)", "Vault snapshot",
        "Nautobot dump", "kept on the NUC", "uploaded to R2"))
    parts = [clock, vstat, login, snap, dump, keep, up]

    clock.status, clock.detail = w.clock()

    recipient = w.recipient.read_text().strip()
    folder = w.base / now.date().isoformat()
    folder.mkdir(parents=True, exist_ok=True)
    os.chmod(w.base, 0o700)
    os.chmod(folder, 0o700)
    files: dict[str, Path] = {}

    ok, detail = w.vault_unsealed()
    vstat.status = GREEN if ok else (RED if ok is False else GREY)
    vstat.detail = detail
    r2, vault = None, None
    try:
        vault = w.vault()
        vault.login()
        r2 = vault.r2()
        login.status, login.detail = GREEN, f"read the R2 token for bucket {r2['bucket']} (expires {r2.get('expires')})"
    except Exception as e:
        login.status, login.detail = RED, f"{type(e).__name__}: {str(e)[:200]}"
    if vstat.status == GREEN and login.status == GREEN:
        f = _encrypt_part(snap, "vault", vault.snapshot_chunks(), recipient, folder, now, w)
        if f:
            files["vault"] = f
    else:
        snap.status, snap.detail = RED, "not taken: Vault sealed or the AppRole login failed"
    if vault is not None:
        try:
            vault.revoke()
        except Exception:
            pass  # the token lapses in 15 minutes anyway

    f = _encrypt_part(dump, "nautobot", w.pg_chunks(), recipient, folder, now, w)
    if f:
        files["nautobot"] = f

    manifest = folder / f"manifest-{stamp(now)}.json"
    manifest.write_text(json.dumps({
        "taken": now.isoformat(), "recipient": recipient,
        "files": {k: {"name": p.name, "bytes": p.stat().st_size, "sha256": sha256(p)} for k, p in files.items()},
        "parts": {p.name: {"status": p.status, "detail": p.detail} for p in parts[:5]},
    }, indent=2) + "\n")
    manifest.chmod(0o600)
    removed = prune(w.base, now.date())
    keep.status = GREEN if files else RED
    keep.detail = f"{folder} ({len(files)} of 2 files)" + (f"; removed {', '.join(removed)}" if removed else "")

    if r2 is None:
        up.status, up.detail = RED, "no R2 token (Vault login failed): nothing left the NUC"
    elif not files:
        up.status, up.detail = RED, "nothing to upload"
    else:
        env = rclone_env(r2)
        results = [w.upload(p, r2["bucket"], remote_name(k, now), env) for k, p in files.items()]
        results.append(w.upload(manifest, r2["bucket"], f"manifests/{manifest.name}", env))
        up.status = worst(s for s, _ in results)
        up.detail = "; ".join(d for _, d in results)
    return worst(p.status for p in parts), parts, now


def report(status: str, parts: list[Part], now: datetime.datetime) -> str:
    lines = [f"NetOps lab state backup (docs/06 §6), {stamp(now)} (UTC): {status.upper()}"]
    lines += [f"  {p.status:5}  {p.name}: {p.detail}" for p in parts]
    if status != GREEN:
        lines += ["", "Nothing in R2 is lost: the bucket keeps every upload 7 days (locked) and 30 days in all.",
                  "Rerun by hand once fixed:  uv run python -m labstate backup",
                  "Journal: journalctl -u netops-lab-backup -n 40 --no-pager"]
    return "\n".join(lines)


def main(downloads: Path = DOWNLOADS, world: World | None = None) -> int:
    w = world or default_world()
    status, parts, now = run(w)
    text = report(status, parts, now)
    print(text)
    if status != GREEN:
        try:
            (downloads / f"lab-state-backup-{stamp(now)}-{status.upper()}.txt").write_text(text + "\n")
        except OSError as e:
            print(f"could not write to {downloads}: {e}")
    return 0 if status == GREEN else 1
