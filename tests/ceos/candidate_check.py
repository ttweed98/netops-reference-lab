"""Prove a rendered config on the router itself, WITHOUT changing it.

Design doc §4.5 and §4.7 step 4. For one device:
  1. Render its intended config from tests/fixtures/<device>.json, exactly as CI does
     (tests/render_configs.py), and fill every secret with a public stand-in.
  2. Open an EOS configuration session, empty it ("rollback clean-config"), load the
     whole rendered config. That is what a config replace does.
  3. Read back:
       - "show session-config": EOS's own version of our config. Compared line by line
         with what we rendered, after masking secret values (EOS stores keys as type 7).
         Any difference is a template line EOS rewrites, reorders or drops, and would
         show as false drift in compliance.
       - "show session-config diffs": what a config replace would change on the live
         router today, i.e. a preview of the first push.
  4. ABORT the session. The running config is hashed before and after; they must match.

Output goes to Downloads for review. Nothing here is committed to the device.
Usage (from the repo's top folder):
    uv run python tests/ceos/candidate_check.py br1-rtr-01
    uv run python tests/ceos/candidate_check.py dc-core-01
"""

import difflib
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT))
from render_configs import first_pass_env, postprocess, render_intended  # noqa: E402
from executor.candidate import redact  # noqa: E402

DOWNLOADS = Path("/mnt/c/Users/tonyt/Downloads")

# EOS stores these values encrypted (type 7), so only the line shape is compared.
SECRET_LINE = re.compile(r"((?:tacacs-server key|authentication-key \d+ \w+|password)) [07] \S+")


def cli(container, commands):
    run = subprocess.run(["docker", "exec", container, "Cli", "-p", "15", "-c", commands],
                         capture_output=True, text=True, check=False)
    return run.stdout + run.stderr


def running_hash(container):
    text = cli(container, "show running-config")
    body = "\n".join(line for line in text.splitlines() if not line.startswith("! Command:"))
    return hashlib.sha256(body.encode()).hexdigest()[:16]


def config_body(text):
    """The config lines between the '! device:' header and 'end', without blank lines."""
    lines, keep = [], False
    for line in text.splitlines():
        if line.startswith("! device:"):
            keep = True
            continue
        if keep:
            if line.strip():
                lines.append(line)
            if line == "end":
                break
    return lines


def mask(lines):
    return [SECRET_LINE.sub(r"\1 <secret>", line) for line in lines]


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    device = sys.argv[1]
    container = f"clab-netops-ref-{device}"
    fixture = ROOT / "tests" / "fixtures" / f"{device}.json"
    data = json.loads(fixture.read_text())
    intended = render_intended(first_pass_env(), data)
    candidate, problems = postprocess(intended, device)
    if problems:
        sys.exit("Postprocessing dry run failed: " + "; ".join(problems))

    before = running_hash(container)
    session = f"cand-{device}"
    out = cli(container, "\n".join([f"configure session {session}", "rollback clean-config",
                                    candidate.rstrip("\n").removesuffix("end").rstrip("\n"),
                                    "show session-config", "show session-config diffs", "abort"]))
    after = running_hash(container)

    errors = [line for line in out.splitlines() if line.startswith("% ")]
    # The output holds "show session-config" (from its "! device:" header to "end"),
    # then the diffs against the running config.
    start = out.find("! device:")
    end = out.find("\nend\n", start) if start >= 0 else -1
    if start < 0 or end < 0:
        sys.exit(f"Could not find the session config in the output:\n{out[:2000]}")
    ours = mask(config_body("! device:\n" + candidate))
    theirs = mask(config_body(out[start:end + 5]))
    drift = list(difflib.unified_diff(ours, theirs, "rendered", "EOS session-config", lineterm=""))
    # The preview's "-" lines are the LIVE running config: real keys (type 7 is reversible)
    # and the local account's hash. Everything written to Downloads goes through the
    # executor's redaction rule, the same one its evidence uses.
    push_preview = redact(out[end + 5:].strip()) or "(no differences from the running config)"

    report = DOWNLOADS / f"{device}-candidate.txt"
    with report.open("w") as f:
        f.write(f"### device {device}\n### running-config hash BEFORE: {before}\n\n")
        f.write("### errors while loading the rendered config (should be none):\n")
        f.write(("\n".join(errors) if errors else "(none)") + "\n\n")
        f.write("### rendered vs EOS's version of it (secrets masked; should be empty):\n")
        f.write(("\n".join(drift) if drift else "(identical)") + "\n\n")
        f.write("### what a config replace would change on the live router (first-push preview, secrets redacted):\n")
        f.write(push_preview.strip() + "\n\n")
        f.write("### full session output (for reference, secrets redacted):\n" + redact(out) + "\n")
        f.write(f"\n### running-config hash AFTER:  {after}\n")
        f.write("### UNCHANGED: running config identical before and after\n" if before == after
                else "### WARNING: running config CHANGED\n")

    print(f"wrote {report}")
    print(f"  errors: {len(errors)}   rendered vs EOS differences: {sum(1 for l in drift if l[:1] in '+-' and l[:3] not in ('+++', '---'))}")
    print(f"  {'UNCHANGED' if before == after else 'WARNING: running config CHANGED'} ({before} / {after})")
    return 0 if before == after and not errors and not drift else 1


if __name__ == "__main__":
    sys.exit(main())
