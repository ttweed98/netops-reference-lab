"""Per-secret SHA-256 for run records (docs/07 M11, decisions I1-I8, section 18).

EOS stores the TACACS+ and NTP keys as type 7 and re-encodes them with a new salt at
every write, so every push diff shows them as a -/+ pair even when the secret is
unchanged (docs/02 §4.11). The diff is redacted, so the pair looks the same whether
the secret changed or not. This module tells the two apart without ever keeping a value:

  values()    Golden Config's intended config holds a reference where each secret goes
              ({{ "lab-tacacs" | get_secret_by_secret_group_name("key") }}); the
              postprocessed config holds the value on the same line. Matching the two
              line by line gives each value with its Secrets Group and field (I1). The
              values stay in memory; only their hashes leave this module.
  hashes()    {"lab-tacacs/key": "<sha256 hex>", ...} (I2, I3). Plain SHA-256: the run
              record already holds the routers' reversible type 7 keys in its snapshots,
              and every lab secret is long and machine-made, so a keyed hash would protect
              nothing more (I2).
  classify()  each key line of a redacted diff, judged against the hashes of the newest
              confirmed push of the same router (I4): "re-encoded, same secret", "secret
              changed" or "no earlier hash"; a line with no partner is "added" or "removed".
  only_reencoded()  True when every changed line of the diff is a key pair judged
              "re-encoded, same secret": the run may end "no change" (I5), but only when
              the router's running config also equals that push's snapshot after.
  last_confirmed()  the newest confirmed push record of a router in the local clone of
              netops-lab-backups (read only; the executor never writes records).
"""

import hashlib
import json
import re
from pathlib import Path

from executor.candidate import mask

REF = re.compile(r'\{\{ "(?P<group>[^"]+)" \| get_secret_by_secret_group_name\("(?P<field>[^"]+)"\) \}\}')

SAME, CHANGED, NO_EARLIER = "re-encoded, same secret", "secret changed", "no earlier hash"
ADDED, REMOVED = "added", "removed"

BACKUPS = Path.home() / "projects" / "netops-lab-backups"


class SecretMatchError(ValueError):
    """The intended and postprocessed configs don't line up: no hashes for this run."""


def _line_pattern(line: str) -> tuple[re.Pattern, list[str]]:
    """A pattern matching the postprocessed form of an intended line, and the secret names in it."""
    parts, names, pos = [], [], 0
    for m in REF.finditer(line):
        parts.append(re.escape(line[pos:m.start()]))
        parts.append(r"(.+?)")
        names.append(f"{m['group']}/{m['field']}")
        pos = m.end()
    parts.append(re.escape(line[pos:]))
    return re.compile("".join(parts)), names


def values(intended: str, postprocessed: str) -> dict[str, str]:
    """{"group/field": value} for every secret the intended config references."""
    ours, theirs = intended.rstrip("\n").splitlines(), postprocessed.rstrip("\n").splitlines()
    if len(ours) != len(theirs):
        raise SecretMatchError(f"intended has {len(ours)} lines, postprocessed {len(theirs)}")
    found: dict[str, str] = {}
    for n, (a, b) in enumerate(zip(ours, theirs), 1):
        if not REF.search(a):
            if a != b:
                raise SecretMatchError(f"line {n} differs and holds no secret reference")
            continue
        pattern, names = _line_pattern(a)
        m = pattern.fullmatch(b)
        if not m:
            raise SecretMatchError(f"line {n}: the postprocessed line does not fit its reference line")
        for name, value in zip(names, m.groups()):
            if not value or REF.search(value):
                raise SecretMatchError(f"line {n}: {name} did not resolve")
            if found.setdefault(name, value) != value:
                raise SecretMatchError(f"{name} resolves to two different values")
    return found


def digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def hashes(intended: str, postprocessed: str) -> dict[str, str]:
    """{"group/field": sha256 hex}, sorted by name. Never a value."""
    return {name: digest(v) for name, v in sorted(values(intended, postprocessed).items())}


def _children(text: str):
    """(parent section or "", text) for each configuration line, keeping one parent per indented line."""
    parent = ""
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith("!"):
            continue
        if not line.startswith(" "):
            parent = line.strip()
            yield "", line
        else:
            yield parent, line


def _key(section: str, text: str) -> tuple[str, str]:
    """A key line's identity in both forms: intended (type 0 + reference) and redacted diff (type 7)."""
    return section, mask(REF.sub("X", text)).strip()


def secret_lines(intended: str) -> dict[tuple[str, str], str]:
    """{(section, masked line): "group/field"} for every intended line that holds one secret."""
    out = {}
    for section, text in _children(intended):
        names = [f"{m['group']}/{m['field']}" for m in REF.finditer(text)]
        if len(names) == 1:
            out[_key(section, text)] = names[0]
    return out


def _diff_lines(diff: str):
    """(mark, section, text) for every added or removed line of a redacted diff.

    The diff the executor keeps marks context lines with one leading space (" router bgp
    65001"; docs/02 §5.15 finding); dropping one space reads both that and EOS's own text."""
    parent = ""
    for line in diff.splitlines():
        if line.startswith(("+++", "---", "@@")):
            continue
        if line[:1] in "+-":
            mark, text = line[0], line[1:]
        else:
            mark, text = " ", line[1:] if line.startswith(" ") else line
        if not text.strip() or text.strip().startswith("!"):
            continue
        if not text.startswith(" "):
            parent = text.strip()
        if mark in "+-":
            yield mark, ("" if not text.startswith(" ") else parent), text


def classify(diff: str, intended: str, now: dict[str, str] | None, before: dict[str, str] | None,
             since: str | None = None) -> list[dict]:
    """One entry per key line the diff touches: {line, section, secret, marks, verdict[, since]}.
    now/before are hashes; None means not available (verdict "no earlier hash")."""
    known = secret_lines(intended)
    entries: dict[tuple[str, str], dict] = {}
    for mark, section, text in _diff_lines(diff):
        k = _key(section, text)
        if k not in known:
            continue
        e = entries.setdefault(k, {"line": k[1], "section": section or None, "secret": known[k], "marks": ""})
        if mark not in e["marks"]:
            e["marks"] = "".join(sorted(e["marks"] + mark, key="-+".index))
    out = []
    for e in entries.values():
        name = e["secret"]
        if e["marks"] == "+":
            e["verdict"] = ADDED
        elif e["marks"] == "-":
            e["verdict"] = REMOVED
        elif not now or name not in now or not before or name not in before:
            e["verdict"] = NO_EARLIER
        elif now[name] == before[name]:
            e["verdict"] = SAME
        else:
            e["verdict"] = CHANGED
        if since and e["verdict"] in (SAME, CHANGED):
            e["since"] = since
        out.append(e)
    return out


def only_reencoded(diff: str, intended: str, entries: list[dict]) -> bool:
    """True when the diff changes nothing but key lines re-encoded with the same secret."""
    known = secret_lines(intended)
    changed = list(_diff_lines(diff))
    if not changed or not entries:
        return False
    if any(_key(section, text) not in known for _, section, text in changed):
        return False
    return all(e["verdict"] == SAME for e in entries)


def last_confirmed(device: str, repo: Path = BACKUPS) -> dict | None:
    """The newest confirmed push of this router in the local clone (run IDs sort by time)."""
    runs = repo / "runs"
    if not runs.is_dir():
        return None
    for path in sorted(runs.glob(f"*/*/R*-{device}-*.json"), key=lambda p: p.name, reverse=True):
        if not re.fullmatch(rf"R\d{{8}}T\d{{6}}Z-{re.escape(device)}-[0-9a-f]{{4}}\.json", path.name):
            continue
        try:
            data = json.loads(path.read_text())
        except (OSError, ValueError):
            continue
        if data.get("device") == device and data.get("mode") == "push" and data.get("outcome") == "confirmed":
            return data
    return None


def describe(entries: list[dict]) -> list[str]:
    """One line per key line, for the operator (no value, no hash)."""
    out = []
    for e in entries:
        where = f" ({e['section']})" if e.get("section") else ""
        since = f" as in {e['since']}" if e.get("since") else ""
        out.append(f"{e['line']}{where} [{e['secret']}]: {e['verdict']}{since}")
    return out
