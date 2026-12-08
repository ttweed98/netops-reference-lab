"""Where each check tool leaves its latest result for the exporter (docs/07 E1).

    ~/.local/state/netops-lab/evidence/<tool>.json      (folder 700, file 644)

Every run of `collector ddi`, `collector backups` and `collector compliance` replaces its file whole (written beside it,
then renamed over it), so the exporter never reads half a result. The exporter only reads these
files; it never runs a tool itself. A result carries its own times ("started", "finished") and
each check its "read_at", which is what makes a stale result grey (docs/07 M6, step f).

Where a run also writes for a person:
  by hand      <prefix>-check-<time>.txt and .json in Downloads, as before
  by a timer   only when the run is not green AND its status differs from the previous run's:
               <prefix>-check-<time>-<STATUS>.txt (one file per change, like the clock watch,
               not one every 15 minutes while something stays red)
"""

import json
import os
from pathlib import Path

STATE_DIR = Path.home() / ".local" / "state" / "netops-lab" / "evidence"
TOOLS = ("ddi", "backups", "compliance")


def path(tool: str, directory: Path | None = None) -> Path:
    if tool not in TOOLS:
        raise ValueError(f"unknown tool {tool!r}")
    return (directory or STATE_DIR) / f"{tool}.json"


def save(tool: str, result: dict, directory: Path | None = None) -> Path:
    target = path(tool, directory)
    target.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(target.parent, 0o700)
    tmp = target.with_name(f".{target.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(result, indent=2) + "\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, target)
    return target


def load(tool: str, directory: Path | None = None) -> dict | None:
    try:
        data = json.loads(path(tool, directory).read_text())
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) and "checks" in data else None


def finish(tool: str, prefix: str, result: dict, lines: list[str], downloads: Path, timer: bool,
           directory: Path | None = None) -> None:
    """Store the result for the exporter, then write what a person should see (see above)."""
    previous = load(tool, directory)
    try:
        print(f"Stored {save(tool, result, directory)}")
    except OSError as err:
        print(f"could not store the result for the exporter: {err}")
    stamp = result["started"].replace("-", "").replace(":", "")
    try:
        if not timer:
            out = downloads / f"{prefix}-check-{stamp}"
            out.with_suffix(".txt").write_text("\n".join(lines) + "\n")
            out.with_suffix(".json").write_text(json.dumps(result, indent=2) + "\n")
            print(f"Wrote {out}.txt and .json")
        elif result["status"] != "green" and (previous or {}).get("status") != result["status"]:
            out = downloads / f"{prefix}-check-{stamp}-{result['status'].upper()}.txt"
            out.write_text("\n".join(lines) + "\n")
            print(f"Wrote {out} (status changed to {result['status']})")
    except OSError as err:
        print(f"could not write to {downloads}: {err}")
