"""The alert receiver (docs/07 M9, step h, H6): one file per Alertmanager notification, never a
secret, never an overwrite; anything that isn't a version 4 notification is refused."""

import datetime as dt
import http.client
import importlib
import json
import threading
from http.server import ThreadingHTTPServer

import pytest

from collector import alertfiles

NOW = dt.datetime(2026, 12, 8, 23, 40, 5, tzinfo=dt.timezone.utc)


def note(status="firing", alertname="BgpUpBfdDown", device="br4-rtr-01", alerts=None):
    a = {"status": status,
         "labels": {"alertname": alertname, "check": "bfd", "device": device, "item": "10.0.2.6",
                    "source": "eapi", "severity": "warning"},
         "annotations": {"summary": f"{device}: BGP to 10.0.2.6 is up but its BFD session is down",
                         "runbook": "docs/runbook.md#9-alerts"},
         "startsAt": "2026-12-08T23:38:50.123Z",
         "endsAt": "2026-12-08T23:45:20.5Z" if status == "resolved" else "0001-01-01T00:00:00Z",
         "generatorURL": "http://10.255.100.42:9090/graph", "fingerprint": "abc"}
    return {"version": "4", "groupKey": '{}:{alertname="%s", device="%s"}' % (alertname, device),
            "truncatedAlerts": 0, "status": status, "receiver": "lab-files",
            "groupLabels": {"alertname": alertname, "device": device},
            "commonLabels": {}, "commonAnnotations": {}, "externalURL": "http://alertmanager:9093",
            "alerts": alerts if alerts is not None else [a]}


def test_file_names():
    assert alertfiles.file_name(note(), NOW) == "alert-20261208T234005Z-BgpUpBfdDown-br4-rtr-01-FIRING.txt"
    assert alertfiles.file_name(note("resolved"), NOW).endswith("-BgpUpBfdDown-br4-rtr-01-RESOLVED.txt")
    # a group with no device (DDI and source rows), and labels that would make a bad file name
    assert alertfiles.file_name(note(device=""), NOW) == "alert-20261208T234005Z-BgpUpBfdDown-lab-FIRING.txt"
    odd = alertfiles.file_name(note(alertname="A/../B", device="x y:z"), NOW)
    assert "/" not in odd and " " not in odd and ":" not in odd and odd.endswith("-FIRING.txt")


def test_render_lists_each_alert_with_its_row_and_runbook():
    text = alertfiles.render(note(), NOW)
    assert text.startswith("BgpUpBfdDown FIRING (1 firing, 0 resolved)\n")
    for line in ("device:   br4-rtr-01", "received: 2026-12-08 23:40:05 UTC",
                 "[firing] br4-rtr-01: BGP to 10.0.2.6 is up but its BFD session is down",
                 "  started:   2026-12-08 23:38:50 UTC", "  check:     bfd", "  item:      10.0.2.6",
                 "  alertname: BgpUpBfdDown", "  runbook:   docs/runbook.md#9-alerts"):
        assert line in text, line
    assert "ended" not in text                 # a firing alert has no end (Alertmanager's year 1)
    done = alertfiles.render(note("resolved"), NOW)
    assert "RESOLVED (0 firing, 1 resolved)" in done and "  ended:     2026-12-08 23:45:20 UTC" in done


def test_handle_writes_one_file_and_never_overwrites(tmp_path):
    body = json.dumps(note()).encode()
    assert alertfiles.handle(body, tmp_path, NOW)[0] == 200
    assert alertfiles.handle(body, tmp_path, NOW)[0] == 200      # same group, same second
    names = sorted(p.name for p in tmp_path.iterdir())
    assert names == ["alert-20261208T234005Z-BgpUpBfdDown-br4-rtr-01-FIRING-2.txt",
                     "alert-20261208T234005Z-BgpUpBfdDown-br4-rtr-01-FIRING.txt"]
    assert not list(tmp_path.glob(".*"))                         # no temporary file left


@pytest.mark.parametrize("body", [b"not json", b"[]", json.dumps({"version": "3", "alerts": []}).encode(),
                                  json.dumps({"version": "4"}).encode()])
def test_handle_refuses_anything_but_a_notification(tmp_path, body):
    assert alertfiles.handle(body, tmp_path, NOW)[0] == 400
    assert not list(tmp_path.iterdir())


def test_a_file_it_cant_write_is_a_500_so_alertmanager_sends_again(tmp_path):
    assert alertfiles.handle(json.dumps(note()).encode(), tmp_path / "missing", NOW)[0] == 500


def test_over_http(tmp_path):
    server = ThreadingHTTPServer(("127.0.0.1", 0), alertfiles.handler_for(tmp_path))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]

    def post(path, body):
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        c.request("POST", path, body=body, headers={"Content-Type": "application/json"})
        return c.getresponse().status
    try:
        assert post("/alert", json.dumps(note()).encode()) == 200
        assert post("/other", json.dumps(note()).encode()) == 404
        # Too big: the receiver judges Content-Length alone and never reads the body, so send only
        # the headers. Sending a real 1 MB body raced the server's close (BrokenPipeError on CI).
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        c.putrequest("POST", "/alert")
        c.putheader("Content-Type", "application/json")
        c.putheader("Content-Length", str(alertfiles.MAX_BODY + 1))
        c.endheaders()
        assert c.getresponse().status == 400
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        c.request("GET", "/")
        assert c.getresponse().status == 200
    finally:
        server.shutdown()
    assert [p.name for p in tmp_path.iterdir()] == [p.name for p in tmp_path.glob("alert-*-FIRING.txt")]
    assert len(list(tmp_path.iterdir())) == 1


def test_listens_on_the_lab_host_only_next_to_the_exporter():
    from collector import exporter
    assert alertfiles.LISTEN == (exporter.LISTEN[0], 9811)


@pytest.mark.parametrize("argv,ok", [
    (["c", "alert-receiver"], True), (["c", "alert-receiver", "--listen", "127.0.0.1:9811"], True),
    (["c", "alert-receiver", "--out", "/tmp"], True),
    (["c", "alert-receiver", "--out", "/tmp", "--listen", "127.0.0.1:1"], True),
    (["c", "alert-receiver", "--listen"], False), (["c", "alert-receiver", "--listen", "nohost"], False),
    (["c", "alert-receiver", "--out", "/a", "--out", "/b"], False), (["c", "alert-receiver", "--timer"], False)])
def test_command_line(argv, ok):
    assert importlib.import_module("collector.__main__").valid(argv) is ok
