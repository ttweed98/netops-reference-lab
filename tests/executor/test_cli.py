"""The command line refuses to install without named routers, before touching anything."""

from executor.__main__ import main


def test_certificate_install_needs_router_names(capsys):
    assert main(["certificate"]) == 2
    assert "name the routers" in capsys.readouterr().out


def test_unknown_command_prints_usage(capsys):
    assert main(["push"]) == 2
    assert "precheck" in capsys.readouterr().out
