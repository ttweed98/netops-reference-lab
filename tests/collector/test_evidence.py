"""Where the check tools leave their latest result, and when a timer run writes to Downloads (docs/07 E1)."""

import importlib
import stat

import pytest

from collector import evidence


def result(status, started="2026-12-08T11:00:06Z"):
    return {"started": started, "finished": started, "status": status,
            "groups": {}, "checks": [{"group": "g", "check": "c", "status": status, "detail": "d",
                                      "source": "s", "read_at": started}]}


def test_save_and_load(tmp_path):
    d = tmp_path / "evidence"
    evidence.save("ddi", result("green"), d)
    assert evidence.load("ddi", d)["status"] == "green"
    assert stat.S_IMODE(d.stat().st_mode) == 0o700
    assert [p.name for p in d.iterdir()] == ["ddi.json"]      # no temporary file left behind


def test_unreadable_or_missing_is_none(tmp_path):
    assert evidence.load("backups", tmp_path) is None
    (tmp_path / "backups.json").write_text("{half")
    assert evidence.load("backups", tmp_path) is None
    (tmp_path / "backups.json").write_text('{"status": "green"}')    # not a result: no checks
    assert evidence.load("backups", tmp_path) is None


def test_only_known_tools(tmp_path):
    with pytest.raises(ValueError):
        evidence.save("other", result("green"), tmp_path)


def files(p):
    return sorted(x.name for x in p.iterdir())


def test_by_hand_always_writes_to_downloads(tmp_path):
    dl, st = tmp_path / "dl", tmp_path / "st"
    dl.mkdir()
    evidence.finish("ddi", "ddi", result("green"), ["line"], dl, timer=False, directory=st)
    assert files(dl) == ["ddi-check-20261208T110006Z.json", "ddi-check-20261208T110006Z.txt"]
    assert evidence.load("ddi", st)["status"] == "green"


def test_timer_writes_only_when_the_status_changes_to_not_green(tmp_path):
    dl, st = tmp_path / "dl", tmp_path / "st"
    dl.mkdir()
    runs = [("green", "T1"), ("red", "T2"), ("red", "T3"), ("grey", "T4"), ("green", "T5"), ("red", "T6")]
    for status, t in runs:
        evidence.finish("backups", "backups", result(status, f"2026-12-08{t}0000Z"), ["x"], dl, timer=True, directory=st)
    assert files(dl) == ["backups-check-20261208T20000Z-RED.txt", "backups-check-20261208T40000Z-GREY.txt",
                         "backups-check-20261208T60000Z-RED.txt"]
    assert evidence.load("backups", st)["status"] == "red"


@pytest.mark.parametrize("argv,ok", [
    (["c", "ddi"], True), (["c", "ddi", "--timer"], True), (["c", "backups", "--timer"], True),
    (["c", "targets", "--check"], True), (["c", "exporter"], True),
    (["c", "exporter", "--listen", "127.0.0.1:9810"], True),
    (["c", "ddi", "--check"], False), (["c", "targets", "--timer"], False), (["c", "exporter", "--listen"], False),
    (["c", "exporter", "--listen", "nohost"], False), (["c"], False), (["c", "other"], False),
    (["c", "ddi", "--timer", "x"], False)])
def test_command_line(argv, ok):
    main = importlib.import_module("collector.__main__")
    assert main.valid(argv) is ok


@pytest.mark.parametrize("module", ["ddi", "backups"])
@pytest.mark.parametrize("timer,status,code", [(False, "green", 0), (False, "red", 1), (False, "grey", 1),
                                               (True, "red", 0), (True, "grey", 0), (True, "green", 0)])
def test_exit_codes(tmp_path, monkeypatch, module, timer, status, code):
    """By hand the exit code is the verdict; a timer run that completes exits 0 (only a crash fails
    the systemd unit; the verdict is in the stored result)."""
    mod = importlib.import_module(f"collector.{module}")
    monkeypatch.setattr(mod, "run", lambda: result(status))
    monkeypatch.setattr(evidence, "STATE_DIR", tmp_path / "st")
    (tmp_path / "dl").mkdir()
    assert mod.main(downloads=tmp_path / "dl", timer=timer) == code
