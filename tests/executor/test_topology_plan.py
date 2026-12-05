"""executor/topology.py: planning one step, and reading containerlab's plan.

The dry-run text is containerlab 0.83.0's real output for adding dc-srv-02 and dc-ns-01
to the running lab (2026-12-05), so the parser is tested against what it will read.
"""

import subprocess

import pytest
import yaml

from executor import topology as t

DRY_RUN_BOTH = """\
09:36:52 INFO Containerlab started version=0.83.0
09:36:52 INFO Parsing & checking topology file=phase5-preview.clab.yml
09:36:52 INFO Node will be restarted to apply link change node=dc-core-02 change="added link"
09:36:52 INFO Node will be restarted to apply link change node=dc-core-01 change="added link"
09:36:52 INFO Apply plan
╭─────────────────┬───────────────────────────────────╮
│      Action     │              Details              │
├─────────────────┼───────────────────────────────────┤
│ added nodes     │ dc-ns-01                          │
│ added nodes     │ dc-srv-02                         │
│ added links     │ dc-core-02:eth7 -- dc-srv-02:eth1 │
│ added links     │ dc-core-01:eth8 -- dc-ns-01:eth1  │
│ restarted nodes │ dc-core-01 (added link)           │
│ restarted nodes │ dc-core-02 (added link)           │
╰─────────────────┴───────────────────────────────────╯
"""


PHASE5 = {"dc-srv-02", "dc-ns-01"}   # added in Phase 5; lab.clab.yml holds them from 2026-12-05


def topo(extra_nodes=True) -> dict:
    """The lab as it ran before Phase 5 (the committed file without PHASE5), plus the two
    servers and their cables when extra_nodes is set: the same input whether or not
    lab.clab.yml already lists them."""
    data = t.load()
    nodes = data["topology"]["nodes"]
    for name in PHASE5:
        nodes.pop(name, None)
    data["topology"]["links"] = [l for l in data["topology"]["links"]
                                 if not any(e.split(":")[0] in PHASE5 for e in l["endpoints"])]
    if extra_nodes:
        nodes = data["topology"]["nodes"]
        nodes["dc-srv-02"] = {"kind": "linux", "mgmt-ipv4": "10.255.0.11"}
        nodes["dc-ns-01"] = {"kind": "linux", "mgmt-ipv4": "10.255.0.12"}
        data["topology"]["links"] += [{"endpoints": ["dc-core-02:eth7", "dc-srv-02:eth1"]},
                                      {"endpoints": ["dc-core-01:eth8", "dc-ns-01:eth1"]}]
    return data


UP = set(t.node_names(topo(False)))   # the 13 that ran before Phase 5


def test_nothing_new_is_no_step():
    assert t.next_step(topo(False), UP) is None


def test_first_step_adds_one_node_and_restarts_one_core():
    step = t.next_step(topo(), UP)
    assert step["node"] == "dc-srv-02" and step["restart"] == ["dc-core-02"] and step["later"] == ["dc-ns-01"]
    assert step["links"] == [["dc-core-02:eth7", "dc-srv-02:eth1"]]
    staged = step["stage"]["topology"]
    assert "dc-ns-01" not in staged["nodes"] and "dc-srv-02" in staged["nodes"]
    assert all("dc-ns-01" not in " ".join(l["endpoints"]) for l in staged["links"])
    assert staged["kinds"] == t.load()["topology"]["kinds"]          # startup config path kept


def test_last_step_uses_the_real_file():
    step = t.next_step(topo(), UP | {"dc-srv-02"})
    assert step["node"] == "dc-ns-01" and step["restart"] == ["dc-core-01"] and step["stage"] is None
    assert t.write_stage(None, "R1") == t.TOPOLOGY


def test_running_node_missing_from_file_is_refused():
    with pytest.raises(t.TopologyError, match="removal is not supported"):
        t.next_step(topo(False), UP | {"old-node"})


def test_node_cabled_to_a_later_node_is_refused():
    data = topo()
    data["topology"]["links"].append({"endpoints": ["dc-srv-02:eth2", "dc-ns-01:eth2"]})
    with pytest.raises(t.TopologyError, match="add that node first"):
        t.next_step(data, UP)


def test_staged_file_is_next_to_the_real_one_and_loads(tmp_path, monkeypatch):
    step = t.next_step(topo(), UP)
    path = t.write_stage(step["stage"], "R20261205T000000Z-dc-srv-02-abcd")
    try:
        assert path.parent == t.TOPOLOGY.parent and path.name.startswith(".stage-")
        assert yaml.safe_load(path.read_text())["topology"]["nodes"]["dc-srv-02"]["mgmt-ipv4"] == "10.255.0.11"
    finally:
        path.unlink()


def test_parse_real_dry_run_both_nodes():
    plan = t.parse_plan(DRY_RUN_BOTH)
    assert plan["added_nodes"] == ["dc-ns-01", "dc-srv-02"]
    assert plan["restarted"] == ["dc-core-01", "dc-core-02"] and plan["other"] == []
    assert ["dc-core-02:eth7", "dc-srv-02:eth1"] in plan["added_links"]


def test_expected_plan_for_one_step_matches_its_dry_run():
    one = "\n".join(l for l in DRY_RUN_BOTH.splitlines() if "dc-ns-01" not in l and "dc-core-01 (added" not in l)
    assert t.parse_plan(one) == t.expected_plan(t.next_step(topo(), UP))


def test_recreate_or_unknown_action_lands_in_other():
    text = DRY_RUN_BOTH.replace("restarted nodes │ dc-core-01 (added link)", "recreated nodes │ dc-core-01 (image)")
    text += "09:36:53 INFO Node will be recreated node=dc-core-01\n"
    plan = t.parse_plan(text)
    assert plan["other"] and plan["restarted"] == ["dc-core-02"]


def test_interface_names_follow_nautobot():
    data = topo()
    assert t.interface_name(data, "dc-core-01:eth8") == ("dc-core-01", "Ethernet8")
    assert t.interface_name(data, "dc-ns-01:eth1") == ("dc-ns-01", "eth1")


def test_deploy_uses_sudo_non_interactive_and_dry_run_flag():
    seen = []

    def run(cmd, **kw):
        seen.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "plan", "")
    ok, text = t.deploy(t.TOPOLOGY, True, run=run)
    assert ok and seen[0][:3] == ["sudo", "-n", "containerlab"] and seen[0][-1] == "--dry-run"
    t.deploy(t.TOPOLOGY, False, run=run)
    assert "--dry-run" not in seen[1]
