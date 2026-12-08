#!/bin/sh
# The orchestrator's write deploy key for netops-lab-backups (docs/07 section 14, W1-W5;
# orchestrator/gitwrite.py): run records reach GitHub from systemd too, without VS Code's login.
#
#   sh ops/backups-write-key.sh create   # make the key once (never overwrites); prints the PUBLIC half
#   sh ops/backups-write-key.sh check    # prove it as a systemd service would see it
#
# create: an Ed25519 key at ~/.config/netops-lab/backups-write (folder 700, key 600), no passphrase
# (a timer has nobody to type one), comment naming its purpose. The private key is never printed.
# Then add the public key to GitHub: ttweed98/netops-lab-backups -> Settings -> Deploy keys ->
# Add deploy key, title "netops-lab orchestrator run records (write)", and TICK "Allow write access".
# It is a different key from the collector's read-only one (ops/backups-read-key.sh), which keeps
# write access off: the read path never holds this key.
#
# check, with the environment emptied of VS Code's Git login (env -i), as under systemd:
#   1 key and folder modes                      5 the orchestrator's own fetch (gitwrite) succeeds
#   2 GitHub accepts the key, and names this    6 git push --dry-run through the key is accepted
#     repo (deploy key)                            (origin's own main to main: nothing is sent)
#   3 it is not the collector's read key        7 GitHub's host key matched the pinned one
#   4 GitHub offers to take a push (write on)
# Writes backups-write-key-check-<time>.txt to Downloads. Prints no secret. Changes nothing on GitHub.
set -u
KEY="$HOME/.config/netops-lab/backups-write"
READKEY="$HOME/.config/netops-lab/backups-read"
DIR="$(dirname "$KEY")"
REPO=ttweed98/netops-lab-backups
CLONE="$HOME/projects/netops-lab-backups"
TOP="$(cd "$(dirname "$0")/.." && pwd)"
KH="$TOP/ops/ssh/github_known_hosts"
SSHOPTS="-i $KEY -o IdentitiesOnly=yes -o IdentityAgent=none -o BatchMode=yes -o StrictHostKeyChecking=yes \
-o UserKnownHostsFile=$KH -o GlobalKnownHostsFile=/dev/null -o HostKeyAlgorithms=ssh-ed25519 -o ConnectTimeout=15"
# The environment a systemd unit gets (the same PATH as ops/systemd/netops-cert-renewal.service): no VS Code
# login, and none of WSL's Windows folders, whose names hold spaces.
CLEAN="env -i HOME=$HOME PATH=$HOME/.local/bin:/usr/local/bin:/usr/bin:/bin"

case "${1:-}" in
create)
    if [ -e "$KEY" ]; then
        echo "backups-write-key: $KEY already exists; not replaced (delete it and its GitHub deploy key to rotate)"
    else
        mkdir -p "$DIR" && chmod 700 "$DIR"
        ssh-keygen -q -t ed25519 -N "" -C "netops-lab orchestrator run records (write), $REPO (docs/07 W1)" -f "$KEY" || exit 1
        chmod 600 "$KEY"; chmod 644 "$KEY.pub"
        echo "made $KEY (private, mode 600, not shown)"
    fi
    echo
    echo "Add this PUBLIC key to GitHub: $REPO -> Settings -> Deploy keys -> Add deploy key"
    echo "  Title: netops-lab orchestrator run records (write)      Allow write access: TICK it"
    echo
    cat "$KEY.pub"
    ;;
check)
    STAMP=$(date -u +%Y%m%dT%H%M%SZ)
    OUT=/mnt/c/Users/tonyt/Downloads/backups-write-key-check-$STAMP.txt
    fail=0
    {
        echo "backups-write-key check $STAMP (environment without VS Code's Git login, as under systemd)"
        ok() { echo "  ok    $1"; }
        bad() { echo "  FAIL  $1"; fail=1; }
        m=$(stat -c %a "$KEY" 2>/dev/null); d=$(stat -c %a "$DIR" 2>/dev/null)
        [ "$m" = 600 ] && [ "$d" = 700 ] && ok "1 key mode $m, folder $d" || bad "1 key mode ${m:-missing}, folder ${d:-missing} (want 600, 700)"
        # 2: GitHub answers a deploy key with the repository's name, and closes (exit 1, no shell).
        said=$($CLEAN ssh $SSHOPTS -T git@github.com 2>&1)
        case "$said" in
            *"Hi $REPO!"*) ok "2 GitHub accepts the key as a deploy key of $REPO";;
            *) bad "2 GitHub's answer: $(echo "$said" | tail -1)";;
        esac
        # 3: never the collector's key (its write access must stay off; ops/backups-read-key.sh check 5).
        wf=$(ssh-keygen -lf "$KEY.pub" 2>/dev/null | cut -d' ' -f2)
        rf=$(ssh-keygen -lf "$READKEY.pub" 2>/dev/null | cut -d' ' -f2)
        [ -n "$wf" ] && [ "$wf" != "$rf" ] && ok "3 not the collector's read key ($wf)" || bad "3 fingerprint '${wf:-none}' equals the read key's or is missing"
        # 4: ask GitHub to accept a push and send nothing: a key with write access gets the ref advertisement
        #    (pkt-lines: 4 hex digits, then a commit id); a read-only key is refused at the door.
        w=$($CLEAN ssh $SSHOPTS git@github.com "git-receive-pack '$REPO.git'" </dev/null 2>&1)
        case "$(echo "$w" | tr 'A-Z' 'a-z')" in
            [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]*) ok "4 GitHub offers to take a push with this key (write access on)";;
            *"read only"*|*"read-only"*|*denied*) bad "4 GitHub refuses the key for writing: tick 'Allow write access' on this deploy key";;
            *) bad "4 could not test writing: $(echo "$w" | tail -1)";;
        esac
        f=$(cd "$TOP" && $CLEAN uv run python -c 'import subprocess, sys
from orchestrator import gitwrite
from orchestrator.runrecord import BACKUPS as C
name, args = gitwrite.steps()[0]
r = subprocess.run(["git", "-C", str(C), *args], capture_output=True, text=True, timeout=120, env=gitwrite.environment())
print(r.returncode, (r.stderr or "").strip()[:200]); sys.exit(r.returncode)' 2>&1)
        [ $? -eq 0 ] && ok "5 the orchestrator's fetch succeeds; origin/main at $(git -C "$CLONE" rev-parse --short=12 origin/main)" \
                     || bad "5 the orchestrator's fetch: $(echo "$f" | tail -1)"
        # 6: git's own push path through the key, origin's main onto main: up to date, nothing sent.
        p=$(cd "$CLONE" && $CLEAN GIT_SSH_COMMAND="ssh $SSHOPTS" GIT_TERMINAL_PROMPT=0 \
            git push --dry-run "git@github.com:$REPO.git" refs/remotes/origin/main:refs/heads/main 2>&1)
        [ $? -eq 0 ] && ok "6 git push --dry-run accepted: $(echo "$p" | tail -1)" || bad "6 git push --dry-run: $(echo "$p" | tail -1)"
        # 7: with only the pinned key in the known-hosts file and StrictHostKeyChecking=yes, steps 2, 4-6
        #    could not have connected to any other host key.
        [ $fail -eq 0 ] && ok "7 GitHub's host key matched the pinned key ($(sed -n 's/^# Published fingerprint \(SHA256:[^ ]*\).*/\1/p' "$KH"))"
        echo
        [ $fail -eq 0 ] && echo "Result: PASS" || echo "Result: FAIL"
    } | tee "$OUT"
    echo "Wrote $OUT"
    grep -q "^Result: PASS" "$OUT"
    ;;
*)
    echo "usage: sh ops/backups-write-key.sh create | check" >&2
    exit 2
    ;;
esac
