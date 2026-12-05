"""Lab topology changes through containerlab: add nodes and their cables to the running lab.

The executor is the only writer (NAF); this module is the only code that runs
containerlab against the running lab. The orchestrator (orchestrator/topology.py)
decides, asks for approval and verifies.

containerlab 0.83 reconciles a running lab with its topology file: `deploy` adds the
nodes and links that are new, and `--dry-run` prints the plan without applying it.
A cEOS router that gets a new link is **restarted** so it sees the new interface
(proven 2026-12-05 with a dry-run of dc-srv-02 and dc-ns-01: both cores "restarted
nodes (added link)", no recreate). Given the final file, containerlab restarts every
affected router at once, so this module hands it one step at a time: a staged file
holding the running lab plus ONE new node and its links. The last step applies
lab.clab.yml itself.

Add-only: a node that runs but is no longer in the file, or a link removed or
changed between running nodes, is refused (nothing here removes anything).
"""

import copy
import re
import subprocess
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
TOPOLOGY = ROOT / "topology" / "lab.clab.yml"
PREFIX = "clab-netops-ref-"


class TopologyError(Exception):
    pass


def load(path: Path = TOPOLOGY) -> dict:
    return yaml.safe_load(path.read_text())


def node_names(topo: dict) -> list[str]:
    return list(topo["topology"]["nodes"])


def kind(topo: dict, node: str) -> str:
    return topo["topology"]["nodes"][node]["kind"]


def links(topo: dict) -> list[tuple[str, str]]:
    return [tuple(l["endpoints"]) for l in topo["topology"].get("links", [])]


def ends(link: tuple[str, str]) -> list[str]:
    return [e.split(":")[0] for e in link]


def running(run=subprocess.run) -> set[str]:
    r = run(["docker", "ps", "--format", "{{.Names}}", "--filter", f"name=^{PREFIX}"],
            capture_output=True, text=True, timeout=30)
    if r.returncode:
        raise TopologyError(f"docker ps: {r.stderr.strip()}")
    return {n[len(PREFIX):] for n in r.stdout.split() if n.startswith(PREFIX)}


def interface_name(topo: dict, endpoint: str) -> tuple[str, str]:
    """containerlab endpoint -> (device, interface name as Nautobot holds it). cEOS ethN is EthernetN."""
    node, iface = endpoint.split(":")
    if kind(topo, node) == "arista_ceos" and iface.startswith("eth"):
        return node, "Ethernet" + iface[3:]
    return node, iface


def next_step(topo: dict, up: set[str]) -> dict | None:
    """The next node to add, its links, the routers containerlab will restart, and the staged
    topology for it. None when every node in the file is running."""
    final = node_names(topo)
    gone = sorted(up - set(final))
    if gone:
        raise TopologyError(f"running but not in the topology file: {', '.join(gone)} (removal is not supported)")
    new = [n for n in final if n not in up]
    if not new:
        return None
    node, later = new[0], set(new[1:])
    node_links = [l for l in links(topo) if node in ends(l)]
    if not node_links:
        raise TopologyError(f"{node} has no links in the topology file")
    for l in node_links:
        other = [e for e in ends(l) if e != node]
        if any(o in later for o in other):
            raise TopologyError(f"{node} is cabled to {other}, which is not running yet: add that node first")
    restart = sorted({e for l in node_links for e in ends(l) if e != node and kind(topo, e) == "arista_ceos"})
    stage = None
    if later:
        stage = copy.deepcopy(topo)
        for n in later:
            del stage["topology"]["nodes"][n]
        stage["topology"]["links"] = [l for l in stage["topology"].get("links", [])
                                      if not (set(ends(tuple(l["endpoints"]))) & later)]
    return {"node": node, "links": [list(l) for l in node_links], "restart": restart,
            "stage": stage, "later": sorted(later)}


def write_stage(stage: dict | None, run_id: str) -> Path:
    """The file containerlab is given for this step: a staged copy (git-ignored, next to
    lab.clab.yml so relative paths such as the startup config still resolve) or lab.clab.yml."""
    if stage is None:
        return TOPOLOGY
    path = TOPOLOGY.parent / f".stage-{run_id}.clab.yml"
    path.write_text(f"# Staged topology for run {run_id} (executor/topology.py): the running lab plus one\n"
                    f"# new node. Deleted when the run ends. Never edit or commit.\n"
                    + yaml.safe_dump(stage, sort_keys=False))
    return path


ROW = re.compile(r"│\s*([a-z][a-z ]*?)\s*│\s*(.*?)\s*│")


def parse_plan(text: str) -> dict:
    """containerlab's apply plan (dry-run or apply output) -> what it will do."""
    plan = {"added_nodes": [], "added_links": [], "restarted": [], "other": []}
    for line in text.splitlines():
        if "recreat" in line.lower():
            plan["other"].append(line.strip())
        m = ROW.search(line)
        if not m or m.group(1) == "action":
            continue
        action, detail = m.group(1), m.group(2)
        if action == "added nodes":
            plan["added_nodes"].append(detail)
        elif action == "added links":
            plan["added_links"].append(sorted(p.strip() for p in detail.split("--")))
        elif action == "restarted nodes":
            plan["restarted"].append(detail.split()[0])
        else:
            plan["other"].append(f"{action}: {detail}")
    for k in ("added_nodes", "added_links", "restarted"):
        plan[k].sort()
    return plan


def expected_plan(step: dict) -> dict:
    return {"added_nodes": [step["node"]], "added_links": sorted(sorted(l) for l in step["links"]),
            "restarted": step["restart"], "other": []}


def authorize(run=subprocess.run) -> bool:
    """containerlab runs under sudo: ask for the password once, at the terminal, before the run."""
    return run(["sudo", "-v"]).returncode == 0


def deploy(path: Path, dry_run: bool, run=subprocess.run) -> tuple[bool, str]:
    cmd = ["sudo", "-n", "containerlab", "deploy", "-t", str(path)] + (["--dry-run"] if dry_run else [])
    try:
        r = run(cmd, capture_output=True, text=True, timeout=120 if dry_run else 900)
    except subprocess.TimeoutExpired as err:
        return False, f"containerlab timed out: {err}"
    return r.returncode == 0, (r.stdout + r.stderr)
