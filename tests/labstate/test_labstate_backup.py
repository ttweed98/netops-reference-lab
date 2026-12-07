"""Lab-state backup (labstate/backup.py) with everything simulated: no Vault, Docker, age or R2.

What must hold: plain text never reaches the disk (only age's output is kept); a stream that
doesn't look like a snapshot or a dump, or is too small, is never kept or uploaded; every part
runs on its own (a sealed Vault still lets the dump run); only day folders older than 14 days
are pruned; an upload is green only when listed back at the same size; unknown is never
green; nothing printed or written holds the R2 secret; anything not green leaves a file.
"""

import datetime
import json
import os
import subprocess
from pathlib import Path

import pytest

from executor.precheck import GREEN, GREY, RED
from labstate import backup as b

NOW = datetime.datetime(2026, 12, 8, 6, 43, 5, tzinfo=datetime.UTC)
R2 = {"access_key_id": "a" * 32, "secret_access_key": "s3cr3t" * 10 + "abcd", "endpoint": "https://x.r2.cloudflarestorage.com",
      "bucket": "netops-lab-state", "expires": "2027-12-07"}
SNAP = b"\x1f\x8b" + b"v" * 60_000
DUMP = b"PGDMP" + b"d" * 250_000


def fake_encrypt(chunks, recipient, out):
    data = b"".join(chunks)
    assert recipient.startswith("age1")
    out.write_bytes(b"age-encryption.org/v1 " + data[::-1])   # anything but the plain text
    return len(data), data[:8], ""


class FakeVault:
    def __init__(self, snap=SNAP, login_error=None, snap_error=None):
        self.snap, self.login_error, self.snap_error = snap, login_error, snap_error
        self.revoked = False

    def login(self):
        if self.login_error:
            raise self.login_error

    def r2(self):
        return dict(R2)

    def snapshot_chunks(self):
        yield self.snap[:10]
        if self.snap_error:
            raise self.snap_error
        yield self.snap[10:]

    def revoke(self):
        self.revoked = True


class Uploads:
    def __init__(self, status=GREEN):
        self.calls, self.status = [], status

    def __call__(self, local, bucket, key, env):
        assert env["RCLONE_CONFIG_R2_SECRET_ACCESS_KEY"] == R2["secret_access_key"]
        self.calls.append((Path(local).name, bucket, key))
        return self.status, f"r2:{bucket}/{key}"


def world(tmp_path, vault=None, dump=DUMP, unsealed=(True, "unsealed"), clock=(GREEN, "PASS"), uploads=None):
    rec = tmp_path / "age-recipient.txt"
    rec.write_text("age1examplepublickey\n")
    v = vault or FakeVault()
    w = b.World(clock=lambda: clock, vault_unsealed=lambda: unsealed, vault=lambda: v,
                pg_chunks=lambda: iter([dump[:7], dump[7:]]), encrypt=fake_encrypt,
                upload=uploads or Uploads(), now=lambda: NOW, base=tmp_path / "lab-state", recipient=rec)
    return w, v


def all_text(base: Path) -> bytes:
    return b"".join(p.read_bytes() for p in base.rglob("*") if p.is_file())


# --- pure helpers ---------------------------------------------------------------------

def test_parse_env_ignores_comments_and_blank_lines():
    assert b.parse_env("# c\n\nA=1\nB = x=y\n") == {"A": "1", "B": "x=y"}


def test_remote_names_are_unique_per_run_and_kind():
    assert b.remote_name("vault", NOW) == "vault/vault-20261208T064305Z.snap.age"
    assert b.remote_name("nautobot", NOW) == "nautobot/nautobot-20261208T064305Z.dump.age"


def test_prune_removes_only_day_folders_14_or_more_days_old(tmp_path):
    for name in ("2026-11-23", "2026-11-24", "2026-11-25", "2026-12-08", "notes", "2026-13-01"):
        (tmp_path / name).mkdir()
    (tmp_path / "2026-11-01").write_text("a file, not a folder")
    removed = b.prune(tmp_path, NOW.date())
    assert removed == ["2026-11-23", "2026-11-24"]
    assert sorted(p.name for p in tmp_path.iterdir()) == ["2026-11-01", "2026-11-25", "2026-12-08", "2026-13-01", "notes"]


def test_prune_without_a_folder_does_nothing(tmp_path):
    assert b.prune(tmp_path / "missing", NOW.date()) == []


@pytest.mark.parametrize("kind,head,size,want", [
    ("vault", SNAP[:8], len(SNAP), GREEN),
    ("nautobot", DUMP[:8], len(DUMP), GREEN),
    ("vault", b"<html>", len(SNAP), RED),          # an error page is not a snapshot
    ("nautobot", b"\x1f\x8b", len(DUMP), RED),     # kinds never swap
    ("vault", SNAP[:8], 100, RED),                 # far too small
])
def test_check_stream(kind, head, size, want):
    assert b.check_stream(kind, head, size)[0] == want


class FakeAge:
    def __init__(self, args, stdin, stderr, rc=0, err=b""):
        self.args, self.rc = args, rc
        self.written = bytearray()
        self.waited = False
        outer = self

        class In:
            closed = False

            def write(self, c):
                outer.written += c

            def close(self):
                In.closed = True
        self.stdin = In()
        self.stderr = type("E", (), {"read": lambda _s: err})()

    def wait(self):
        self.waited = True
        return self.rc


def test_stream_encrypt_pipes_every_byte_into_age_and_keeps_the_head(tmp_path):
    made = []
    size, head, err = b.stream_encrypt(iter([b"PGD", b"MP" + b"x" * 10]), "age1k", tmp_path / "o",
                                       popen=lambda *a, **k: made.append(FakeAge(*a, **k)) or made[-1])
    assert (size, head, err) == (15, b"PGDMPxxx", "")
    assert made[0].args == ["age", "-r", "age1k", "-o", str(tmp_path / "o")]
    assert bytes(made[0].written) == b"PGDMP" + b"x" * 10 and made[0].waited


def test_stream_encrypt_reports_age_failure(tmp_path):
    p = lambda *a, **k: FakeAge(*a, **k, rc=1, err=b"bad recipient")
    assert b.stream_encrypt(iter([b"x"]), "nope", tmp_path / "o", popen=p)[2] == "bad recipient"


def test_stream_encrypt_waits_for_age_when_the_source_breaks(tmp_path):
    made = []

    def chunks():
        yield b"\x1f\x8b"
        raise OSError("connection reset")
    with pytest.raises(OSError):
        b.stream_encrypt(chunks(), "age1k", tmp_path / "o", popen=lambda *a, **k: made.append(FakeAge(*a, **k)) or made[-1])
    assert made[0].waited


def test_rclone_env_is_built_from_vault_only_and_leaves_the_process_alone():
    env = b.rclone_env(R2)
    assert env["RCLONE_CONFIG"] == "/dev/null" and env["RCLONE_CONFIG_R2_NO_CHECK_BUCKET"] == "true"
    assert env["RCLONE_CONFIG_R2_PROVIDER"] == "Cloudflare"
    assert "RCLONE_CONFIG_R2_SECRET_ACCESS_KEY" not in os.environ


def _rclone_run(copy_rc=0, listed_size=None):
    calls = []

    def run(cmd, env, capture_output, text, timeout):
        calls.append(cmd[1])
        if cmd[1] == "copyto":
            return subprocess.CompletedProcess(cmd, copy_rc, "", "AccessDenied" if copy_rc else "")
        return subprocess.CompletedProcess(cmd, 0, json.dumps([{"Size": listed_size}] if listed_size is not None else []), "")
    return run, calls


def test_upload_green_only_when_listed_back_at_the_same_size(tmp_path):
    f = tmp_path / "x.age"
    f.write_bytes(b"12345")
    run, calls = _rclone_run(listed_size=5)
    assert b.upload(f, "bkt", "vault/x.age", {}, run)[0] == GREEN and calls == ["copyto", "lsjson"]
    assert b.upload(f, "bkt", "vault/x.age", {}, _rclone_run(listed_size=4)[0])[0] == RED
    assert b.upload(f, "bkt", "vault/x.age", {}, _rclone_run(listed_size=None)[0])[0] == RED
    status, detail = b.upload(f, "bkt", "vault/x.age", {}, _rclone_run(copy_rc=1)[0])
    assert status == RED and "AccessDenied" in detail


def test_worst_and_unknown_is_never_green():
    assert b.worst([GREEN, GREY]) == GREY and b.worst([GREY, RED, GREEN]) == RED and b.worst([]) == GREY


# --- the run ----------------------------------------------------------------------------

def test_all_green_keeps_two_encrypted_files_and_uploads_them_with_the_manifest(tmp_path):
    w, v = world(tmp_path)
    status, parts, _ = b.run(w)
    assert status == GREEN, [(p.name, p.status, p.detail) for p in parts]
    day = w.base / "2026-12-08"
    names = sorted(p.name for p in day.iterdir())
    assert names == ["manifest-20261208T064305Z.json", "nautobot-20261208T064305Z.dump.age", "vault-20261208T064305Z.snap.age"]
    assert oct(day.stat().st_mode & 0o777) == "0o700" and oct(w.base.stat().st_mode & 0o777) == "0o700"
    assert all(oct(p.stat().st_mode & 0o777) == "0o600" for p in day.iterdir())
    assert [c[2] for c in w.upload.calls] == ["vault/vault-20261208T064305Z.snap.age",
                                             "nautobot/nautobot-20261208T064305Z.dump.age",
                                             "manifests/manifest-20261208T064305Z.json"]
    assert v.revoked


def test_plain_text_and_secrets_never_reach_the_disk(tmp_path):
    w, _ = world(tmp_path)
    b.run(w)
    disk = all_text(w.base)
    assert SNAP not in disk and DUMP not in disk and b"PGDMP" not in disk
    assert R2["secret_access_key"].encode() not in disk and R2["access_key_id"].encode() not in disk
    assert not list(w.base.rglob("*.partial"))


def test_manifest_records_hashes_and_sizes(tmp_path):
    w, _ = world(tmp_path)
    b.run(w)
    m = json.loads((w.base / "2026-12-08" / "manifest-20261208T064305Z.json").read_text())
    f = w.base / "2026-12-08" / m["files"]["vault"]["name"]
    assert m["files"]["vault"]["sha256"] == b.sha256(f) and m["files"]["vault"]["bytes"] == f.stat().st_size
    assert m["recipient"] == "age1examplepublickey"


def test_sealed_vault_still_dumps_and_uploads_nautobot(tmp_path):
    w, _ = world(tmp_path, unsealed=(False, "SEALED"))
    status, parts, _ = b.run(w)
    by = {p.name: p for p in parts}
    assert status == RED and by["Vault snapshot"].status == RED and by["Nautobot dump"].status == GREEN
    assert [c[2].split("/")[0] for c in w.upload.calls] == ["nautobot", "manifests"]


def test_vault_status_unknown_is_grey_not_green(tmp_path):
    w, _ = world(tmp_path, unsealed=(None, "no answer"))
    by = {p.name: p for p in b.run(w)[1]}
    assert by["Vault unsealed"].status == GREY and by["Vault snapshot"].status == RED


def test_failed_login_keeps_the_dump_on_the_nuc_but_uploads_nothing(tmp_path):
    w, _ = world(tmp_path, vault=FakeVault(login_error=OSError("403 permission denied")))
    status, parts, _ = b.run(w)
    by = {p.name: p for p in parts}
    assert status == RED and by["uploaded to R2"].status == RED and not w.upload.calls
    assert by["kept on the NUC"].status == GREEN and "1 of 2" in by["kept on the NUC"].detail


def test_snapshot_breaking_mid_stream_leaves_no_partial_file(tmp_path):
    w, v = world(tmp_path, vault=FakeVault(snap_error=OSError("connection reset")))
    by = {p.name: p for p in b.run(w)[1]}
    assert by["Vault snapshot"].status == RED and "connection reset" in by["Vault snapshot"].detail
    assert not list(w.base.rglob("vault-*")) and v.revoked


def test_a_dump_that_is_not_a_dump_is_neither_kept_nor_uploaded(tmp_path):
    w, _ = world(tmp_path, dump=b"pg_dump: error: connection failed" + b"x" * 300_000)
    by = {p.name: p for p in b.run(w)[1]}
    assert by["Nautobot dump"].status == RED
    assert not list(w.base.rglob("nautobot-*"))
    assert "nautobot" not in [c[2].split("/")[0] for c in w.upload.calls]


def test_pg_dump_failure_after_streaming_is_red(tmp_path):
    w, _ = world(tmp_path)

    def broken():
        yield DUMP
        raise RuntimeError("pg_dump failed: FATAL")
    w.pg_chunks = broken
    by = {p.name: p for p in b.run(w)[1]}
    assert by["Nautobot dump"].status == RED and not list(w.base.rglob("nautobot-*"))


def test_unknown_clock_makes_the_run_grey_but_the_backup_is_still_taken(tmp_path):
    w, _ = world(tmp_path, clock=(GREY, "no answer within 60 s"))
    status = b.run(w)[0]
    assert status == GREY and len(w.upload.calls) == 3


def test_upload_failure_is_red(tmp_path):
    w, _ = world(tmp_path, uploads=Uploads(status=RED))
    assert b.run(w)[0] == RED


def test_old_days_are_pruned_during_a_run(tmp_path):
    w, _ = world(tmp_path)
    (w.base / "2026-11-20").mkdir(parents=True)
    by = {p.name: p for p in b.run(w)[1]}
    assert not (w.base / "2026-11-20").exists() and "removed 2026-11-20" in by["kept on the NUC"].detail


# --- main ---------------------------------------------------------------------------------

def test_main_green_leaves_no_file_and_exits_0(tmp_path, capsys):
    w, _ = world(tmp_path)
    dl = tmp_path / "dl"
    dl.mkdir()
    assert b.main(downloads=dl, world=w) == 0 and not list(dl.iterdir())
    out = capsys.readouterr().out
    assert "GREEN" in out and R2["secret_access_key"] not in out


def test_main_not_green_leaves_a_file_and_exits_1(tmp_path, capsys):
    w, _ = world(tmp_path, unsealed=(False, "SEALED"))
    dl = tmp_path / "dl"
    dl.mkdir()
    assert b.main(downloads=dl, world=w) == 1
    files = list(dl.iterdir())
    assert [f.name for f in files] == ["lab-state-backup-20261208T064305Z-RED.txt"]
    text = files[0].read_text()
    assert "Vault snapshot" in text and R2["secret_access_key"] not in text
