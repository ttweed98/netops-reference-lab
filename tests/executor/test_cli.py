"""The command line refuses to install without named routers, before touching anything."""

from executor.__main__ import main


def test_certificate_install_needs_router_names(capsys):
    assert main(["certificate"]) == 2
    assert "name the routers" in capsys.readouterr().out


def test_unknown_command_prints_usage(capsys):
    assert main(["push"]) == 2
    assert "precheck" in capsys.readouterr().out


def test_executor_diff_labels_key_lines_with_verdicts_only(monkeypatch, tmp_path):
    """docs/07 M11, I7: the dry run's evidence (written to Downloads) gets verdicts, never a hash."""
    import json as _json

    from executor import __main__ as cli, inventory, secrethash
    intended = 'tacacs-server key 0 {{ "lab-tacacs" | get_secret_by_secret_group_name("key") }}\nend\n'
    monkeypatch.setattr(inventory, "intended_config", lambda name: intended)
    monkeypatch.setattr(secrethash, "last_confirmed",
                        lambda name: {"run_id": "R1", "secrets": {"lab-tacacs/key": secrethash.digest("k")}})
    ev = {"diff": "-tacacs-server key 7 <redacted>\n+tacacs-server key 7 <redacted>\n"}
    cli.label_keys("br1-rtr-01", ev, "tacacs-server key 0 k\nend\n")
    assert [(e["secret"], e["verdict"]) for e in ev["secret_lines"]] == [("lab-tacacs/key", secrethash.SAME)]
    assert ev["only_reencoded_keys"] is True
    assert secrethash.digest("k") not in _json.dumps(ev)


def test_executor_diff_keeps_the_diff_when_hashes_cant_be_made(monkeypatch):
    from executor import __main__ as cli, inventory
    monkeypatch.setattr(inventory, "intended_config", lambda name: (_ for _ in ()).throw(ValueError("no record")))
    ev = {"diff": "+x\n"}
    cli.label_keys("br1-rtr-01", ev, "x\n")
    assert "no record" in ev["secret_lines_error"] and "secret_lines" not in ev
