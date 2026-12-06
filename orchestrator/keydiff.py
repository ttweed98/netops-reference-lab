"""Reading BGP key changes out of a redacted EOS session diff (docs/02 §5.15).

A key change shows as a pair of lines under "router bgp", values redacted:
    -   neighbor 10.1.1.2 password 7 <redacted>
    +   neighbor 10.1.1.2 password 7 <redacted>
A neighbor with only a "+" line is a new session (br5's first push), not a key change.

Used by orchestrator rekey (the diff may hold only the AS's key lines) and by
orchestrator push (which refuses to change an existing BGP key, K4).
"""

import re

PASSWORD = re.compile(r"^\s*neighbor (\S+) password ")
# Lines a rekey diff may also hold, unchanged in meaning:
#   - the TACACS+ and NTP keys, which EOS re-encodes as type 7 at every write (docs/02 §4.11);
#   - Management0's two "no lldp" lines, which a boot or an abort can drop (docs/02 §4.11,
#     abort drift); the push puts them back.
TOP_LEVEL_OK = ("tacacs-server key ", "ntp authentication-key ")
MGMT0_OK = ("no lldp transmit", "no lldp receive")


def _lines(diff: str):
    """(mark, text, parent section) for every added or removed line of the diff."""
    parent = None
    for line in diff.splitlines():
        if line.startswith(("+++", "---")):
            continue
        if line.startswith("@@"):
            continue
        # The diff the executor keeps (NAPALM's compare_config) marks context lines with one
        # leading space, unified style: " router bgp 65001" (seen on br1, 2026-12-06; the first
        # rekey run refused its own key lines because this parser took that line for a child).
        # EOS's own text can also show a context line with no mark at all. Dropping one leading
        # space reads both: "router bgp ..." is top level, "   neighbor ..." stays a child.
        if line[:1] in "+-":
            mark, text = line[0], line[1:]
        else:
            mark, text = " ", line[1:] if line.startswith(" ") else line
        if not text.strip() or text.strip().startswith("!"):
            continue
        if not text.startswith(" "):
            parent = text.strip()
        if mark in "+-":
            yield mark, text, parent


def password_changes(diff: str) -> set[str]:
    """Neighbors whose existing key the diff changes (a '-' and a '+' line)."""
    removed, added = set(), set()
    for mark, text, parent in _lines(diff):
        m = PASSWORD.match(text)
        if m and (parent or "").startswith("router bgp"):
            (removed if mark == "-" else added).add(m.group(1))
    return removed & added


def scope(diff: str, neighbors: set[str]) -> tuple[set[str], list[str]]:
    """-> (neighbors whose key changes, lines outside a rekey's scope).

    In scope: the key lines of this AS's neighbors (as a -/+ pair), the re-encoded
    TACACS+/NTP key lines, and Management0's 'no lldp' lines. Anything else is a
    change the rekey run must not carry."""
    changed = password_changes(diff)
    outside = []
    for mark, text, parent in _lines(diff):
        m = PASSWORD.match(text)
        if m and (parent or "").startswith("router bgp"):
            if m.group(1) not in neighbors or m.group(1) not in changed:
                outside.append(f"{mark}{text.rstrip()}")
            continue
        if not text.startswith(" ") and text.strip().startswith(TOP_LEVEL_OK):
            continue
        if parent == "interface Management0" and text.strip() in MGMT0_OK:
            continue
        outside.append(f"{mark}{text.rstrip()}")
    return changed & neighbors, outside
