"""Golden Config compliance, computed locally before Golden Config does it (docs/07 step g, G2).

Read-only. Nothing in Nautobot, Golden Config or on a router changes. It compares each router's
newest backup (netops-lab-backups, origin/main) with its intended config (netops-lab-intended,
the public repo, freshly cloned) the way Golden Config 3.1.0's compliance job does
(nornir_plays/config_compliance.py): both files read and stripped, each cut into the features of
compliance/arista_eos.yml by netutils section_config, each pair compared by netutils
feature_compliance (ordered as the file says). netutils is pinned at the Nautobot image's version.

It proves, before any rule is loaded into Golden Config:
  1. every router x feature compliant (6 x 9 = 54 expected): backups hold secret references,
     intended configs hold the same references, so a secret never makes a feature red;
  2. every top-level line of every BACKUP is in exactly one feature (tests/check_compliance_rules.py
     proves this for the rendered configs only; a line EOS adds by itself would never be compared);
  3. the comparison sees drift: br4's intended config with Management0's `no lldp` lines removed (the
     boot drift of docs/02 §4.15, the live proof of M7) is red in `interfaces` and in nothing else.

Backups are read with the collector's read-only deploy key (collector/gitread.py, as the exporter
does), straight from origin/main (`git show`): the clone's working tree is not touched.

Output: compliance-local-<time>.txt in Downloads (a red feature's missing and extra lines are listed:
references and `<removed>` only, never a value, as the backups themselves). Exit 0 on PASS.

Usage (from the repo's top folder):
    uv run python tests/check_compliance_local.py
"""

import datetime as dt
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml
from netutils.config.compliance import feature_compliance, parser_map, section_config

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from check_compliance_rules import IGNORED_TOP_LINES  # noqa: E402

RULES = ROOT / "compliance" / "arista_eos.yml"
EXPECTED = ROOT / "tests" / "expected"
BACKUPS = Path.home() / "projects" / "netops-lab-backups"
INTENDED_URL = "https://github.com/ttweed98/netops-lab-intended"
DOWNLOADS = Path("/mnt/c/Users/tonyt/Downloads")
DRIFT_ROUTER = "br4-rtr-01"
DRIFT_LINES = ("   no lldp transmit", "   no lldp receive")


def features_of(rules: dict) -> list[dict]:
    """The rule dicts Golden Config builds (get_rules): ordered and the match lines as `section`."""
    return [{"name": f["name"], "ordered": f["ordered"], "section": list(f["match"])} for f in rules["features"]]


def compare(features: list[dict], backup: str, intended: str, network_os: str) -> dict:
    """Golden Config's comparison for one router: {feature: feature_compliance result}."""
    backup, intended = backup.strip(), intended.strip()   # _open_file_config strips both files
    out = {}
    for feature in features:
        actual = section_config(feature, backup, network_os)
        want = section_config(feature, intended, network_os)
        out[feature["name"]] = feature_compliance(feature, actual, want, network_os)
    return out


def blind_spots(features: list[dict], cfg: str, network_os: str) -> list[str]:
    """Top-level lines of `cfg` in no feature or in more than one (comments are dropped by the parser)."""
    out = []
    for line in parser_map[network_os](cfg.strip()).config_lines:
        if not line.config_line or line.parents or line.config_line.strip() in IGNORED_TOP_LINES:
            continue
        text = line.config_line
        owners = [f["name"] for f in features if any(text.startswith(p) for p in f["section"])]
        if len(owners) != 1:
            out.append(f"{text.splitlines()[0]!r} in {', '.join(owners) if owners else 'no feature'}")
    return out


def drift_self_test(features: list[dict], intended: str, network_os: str) -> tuple[bool, str]:
    """br4's boot drift must be red in `interfaces` only."""
    drifted = "\n".join(ln for ln in intended.splitlines() if ln not in DRIFT_LINES)
    if drifted == intended:
        return False, f"{DRIFT_ROUTER}'s intended config has no Management0 `no lldp` lines to remove"
    red = sorted(n for n, r in compare(features, drifted, intended, network_os).items() if not r["compliant"])
    return red == ["interfaces"], f"features red with Management0's `no lldp` lines removed: {red or 'none'}"


def git(*args, cwd: Path) -> str:
    r = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, timeout=120)
    if r.returncode:
        raise RuntimeError(f"git {' '.join(args[:2])}: {r.stderr.strip()[:300]}")
    return r.stdout


def read_backups(routers: list[str]) -> tuple[dict, str]:
    from collector.gitread import fetch
    f = fetch(BACKUPS)
    if f.returncode:
        raise RuntimeError(f"fetch of netops-lab-backups failed: {f.stderr.strip()[:300]}")
    head = git("rev-parse", "--short", "origin/main", cwd=BACKUPS).strip()
    paths = [p for p in git("ls-tree", "-r", "--name-only", "origin/main", cwd=BACKUPS).splitlines()
             if p.endswith(".cfg") and not p.startswith("runs/")]
    out = {}
    for router in routers:
        hit = [p for p in paths if p.rsplit("/", 1)[-1] == f"{router}.cfg"]
        if len(hit) == 1:
            out[router] = (hit[0], git("show", f"origin/main:{hit[0]}", cwd=BACKUPS))
    return out, head


def read_intended(routers: list[str], workdir: Path) -> tuple[dict, str]:
    clone = workdir / "netops-lab-intended"
    git("clone", "-q", "--depth", "1", INTENDED_URL, str(clone), cwd=workdir)
    head = git("rev-parse", "--short", "HEAD", cwd=clone).strip()
    out = {}
    for router in routers:
        hit = sorted(clone.glob(f"*/{router}.cfg"))
        if len(hit) == 1:
            out[router] = (str(hit[0].relative_to(clone)), hit[0].read_text())
    return out, head


def main() -> int:
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    rules = yaml.safe_load(RULES.read_text())
    network_os = rules["platform"]
    features = features_of(rules)
    routers = sorted(p.stem for p in EXPECTED.glob("*.cfg"))
    lines = [f"check_compliance_local {now} (read-only; Golden Config 3.1.0's comparison, netutils, "
             f"{len(features)} features from {RULES.relative_to(ROOT)})"]
    failed = 0

    try:
        backups, bhead = read_backups(routers)
    except Exception as err:  # noqa: BLE001 - reported as a failure, the check stops
        print(f"FAIL  backups: {err}")
        return 1
    with tempfile.TemporaryDirectory() as tmp:
        try:
            intended, ihead = read_intended(routers, Path(tmp))
        except Exception as err:  # noqa: BLE001
            print(f"FAIL  intended: {err}")
            return 1
    lines.append(f"backups:  netops-lab-backups origin/main {bhead}")
    lines.append(f"intended: netops-lab-intended main {ihead} (fresh clone)")
    lines.append(f"routers:  {', '.join(routers)}")

    lines.append("\n--- 1 compliance per router and feature")
    compliant, total, red_detail = 0, 0, []
    for router in routers:
        if router not in backups or router not in intended:
            failed += 1
            where = "backup" if router not in backups else "intended config"
            lines.append(f"  FAIL   {router}: no {where} file found")
            continue
        result = compare(features, backups[router][1], intended[router][1], network_os)
        red = [n for n, r in result.items() if not r["compliant"]]
        total += len(result)
        compliant += len(result) - len(red)
        mark = "green" if not red else "RED  "
        lines.append(f"  {mark}  {router:<11} {len(result) - len(red)} of {len(result)} compliant"
                     + (f"; red: {', '.join(red)}" if red else "")
                     + f"  ({backups[router][0]} vs {intended[router][0]})")
        for n in red:
            r = result[n]
            red_detail.append(f"{router} {n}:")
            red_detail += [f"    missing  {ln}" for ln in (r["missing"] or "").splitlines()]
            red_detail += [f"    extra    {ln}" for ln in (r["extra"] or "").splitlines()]
            if not r["missing"] and not r["extra"]:
                red_detail.append("    same lines, different order")
    want = len(routers) * len(features)
    if compliant != want or total != want:
        failed += 1
    lines.append(f"  {compliant} of {want} compliant")
    if red_detail:
        lines.append("\n  red features (references and <removed> only, never a value):")
        lines += [f"  {ln}" for ln in red_detail]

    lines.append("\n--- 2 every top-level line of every backup in exactly one feature")
    spots = 0
    for router in routers:
        if router not in backups:
            continue
        found = blind_spots(features, backups[router][1], network_os)
        spots += len(found)
        lines.append(f"  {'green' if not found else 'RED  '}  {router:<11} "
                     + ("every line in one feature" if not found else f"{len(found)} line(s):"))
        lines += [f"           {x}" for x in found]
    if spots:
        failed += 1

    lines.append("\n--- 3 the comparison sees the boot drift")
    if DRIFT_ROUTER in intended:
        ok, detail = drift_self_test(features, intended[DRIFT_ROUTER][1], network_os)
    else:
        ok, detail = False, f"no intended config for {DRIFT_ROUTER}"
    failed += not ok
    lines.append(f"  {'green' if ok else 'RED  '}  {DRIFT_ROUTER}: {detail} (expected: ['interfaces'])")

    lines.append(f"\nRESULT: {'PASS' if not failed else 'FAIL'}")
    text = "\n".join(lines) + "\n"
    print(text, end="")
    if DOWNLOADS.is_dir():
        out = DOWNLOADS / f"compliance-local-{now}.txt"
        out.write_text(text)
        print(f"Wrote {out}")
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
