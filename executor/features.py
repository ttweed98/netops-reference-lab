"""A config cut into its compliance features (docs/07 M12, J5, J7).

The same cut Golden Config's compliance makes: compliance/arista_eos.yml names each feature's
top-level prefixes ("Config to Match"), and netutils' section_config (pinned at the Nautobot
image's version) takes every top-level line that starts with one of them, with its children.
tests/check_compliance_rules.py proves every rendered line falls in exactly one feature.

Used by single-feature pushes:
  scope()        J5 / J7: every feature except the plan's, and every line in no feature, must
                 be the same in the two configs (the session and the running config before;
                 the running config after the commit and the snapshot before it).
  reaches()      J5 / J7: the plan's feature must equal intent.
Secrets are masked before comparing (executor.candidate.mask): the intended config holds
type 0 values, the router type 7, and neither is a difference.
"""

from functools import lru_cache
from pathlib import Path

import yaml
from netutils.config.compliance import parser_map, section_config

from executor.candidate import mask

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "compliance" / "arista_eos.yml"
NETWORK_OS = "arista_eos"
IGNORED = {"end"}     # EOS's end-of-config marker (as tests/check_compliance_rules.py)


@lru_cache(maxsize=4)
def features(path: Path = RULES) -> tuple[dict, ...]:
    """The feature dicts Golden Config builds: name, ordered, and the match lines as `section`."""
    rules = yaml.safe_load(Path(path).read_text())
    return tuple({"name": f["name"], "ordered": f["ordered"], "section": list(f["match"])}
                 for f in rules["features"])


def names(path: Path = RULES) -> list[str]:
    return [f["name"] for f in features(path)]


def _feature(name: str, path: Path = RULES) -> dict:
    for f in features(path):
        if f["name"] == name:
            return f
    raise ValueError(f"no compliance feature {name!r} in {Path(path).name}")


def _lines(text: str) -> list[str]:
    return [mask(line).rstrip() for line in text.splitlines()
            if line.strip() and not line.strip().startswith("!")]


def cut(text: str, name: str, path: Path = RULES) -> list[str]:
    """The feature's lines of a config, secrets masked."""
    return _lines(section_config(_feature(name, path), text.strip(), NETWORK_OS))


def outside(text: str, path: Path = RULES) -> list[str]:
    """Top-level lines (with their children) that belong to no feature, secrets masked."""
    prefixes = tuple(p for f in features(path) for p in f["section"])
    out = []
    for line in parser_map[NETWORK_OS](text.strip()).config_lines:
        top = line.parents[0] if line.parents else line.config_line
        if not line.config_line or top.strip() in IGNORED:
            continue
        if not top.startswith(prefixes):
            out.append(line.config_line)
    return _lines("\n".join(out))


def scope(after: str, before: str, feature: str, path: Path = RULES) -> list[str]:
    """What changed outside the plan's feature: [] when nothing did."""
    out = [f"feature {n} changed" for n in names(path) if n != feature and cut(after, n, path) != cut(before, n, path)]
    if outside(after, path) != outside(before, path):
        out.append("lines in no feature changed")
    return out


def reaches(config: str, intended: str, feature: str, path: Path = RULES) -> list[str]:
    """How the feature differs from intent: [] when it equals intent."""
    have, want = cut(config, feature, path), cut(intended, feature, path)
    if have == want:
        return []
    out = [f"-{ln}" for ln in want if ln not in have] + [f"+{ln}" for ln in have if ln not in want]
    return out or ["the feature's lines are in a different order than intent"]
