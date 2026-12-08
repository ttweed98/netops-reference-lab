#!/bin/sh
# The collector's read-only deploy key for netops-lab-backups (docs/07 E5b; collector/gitread.py).
#
#   sh ops/backups-read-key.sh create   # make the key once (never overwrites); prints the PUBLIC half
#   sh ops/backups-read-key.sh check    # prove it as a systemd service would see it
#
# create: an Ed25519 key at ~/.config/netops-lab/backups-read (folder 700, key 600), no passphrase
# (a service has nobody to type one), comment naming its purpose. The private key is never printed.
# Then add the public key to GitHub: ttweed98/netops-lab-backups -> Settings -> Deploy keys ->
# Add deploy key, title "netops-lab collector (read only)", and leave "Allow write access" OFF.
#
# check, with the environment emptied of VS Code's Git login (env -i), as under systemd:
#   1 key and folder modes          4 the collector's own fetch (collector/gitread.py) succeeds
#   2 GitHub accepts the key, and    5 GitHub refuses the key for writing (git-receive-pack is
#     names this repo (deploy key)     refused at the door; nothing can be pushed)
#   3 the repo's main is readable   6 GitHub's host key matched the pinned one (no other accepted)
# Writes backups-read-key-check-<time>.txt to Downloads. Prints no secret.
set -u
KEY="$HOME/.config/netops-lab/backups-read"
DIR="$(dirname "$KEY")"
REPO=ttweed98/netops-lab-backups
TOP="$(cd "$(dirname "$0")/.." && pwd)"
KH="$TOP/ops/ssh/github_known_hosts"
SSHOPTS="-i $KEY -o IdentitiesOnly=yes -o IdentityAgent=none -o BatchMode=yes -o StrictHostKeyChecking=yes \
-o UserKnownHostsFile=$KH -o GlobalKnownHostsFile=/dev/null -o HostKeyAlgorithms=ssh-ed25519 -o ConnectTimeout=15"
# The environment a systemd unit gets (the same PATH as ops/systemd/netops-collector-*.service): no VS Code
# login, and none of WSL's Windows folders, whose names hold spaces.
CLEAN="env -i HOME=$HOME PATH=$HOME/.local/bin:/usr/local/bin:/usr/bin:/bin"

case "${1:-}" in
create)
    if [ -e "$KEY" ]; then
        echo "backups-read-key: $KEY already exists; not replaced (delete it and its GitHub deploy key to rotate)"
    else
        mkdir -p "$DIR" && chmod 700 "$DIR"
        ssh-keygen -q -t ed25519 -N "" -C "netops-lab collector read-only, $REPO (docs/07 E5b)" -f "$KEY" || exit 1
        chmod 600 "$KEY"; chmod 644 "$KEY.pub"
        echo "made $KEY (private, mode 600, not shown)"
    fi
    echo
    echo "Add this PUBLIC key to GitHub: $REPO -> Settings -> Deploy keys -> Add deploy key"
    echo "  Title: netops-lab collector (read only)      Allow write access: leave it OFF"
    echo
    cat "$KEY.pub"
    ;;
check)
    STAMP=$(date -u +%Y%m%dT%H%M%SZ)
    OUT=/mnt/c/Users/tonyt/Downloads/backups-read-key-check-$STAMP.txt
    fail=0
    {
        echo "backups-read-key check $STAMP (environment without VS Code's Git login, as under systemd)"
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
        head=$($CLEAN GIT_SSH_COMMAND="ssh $SSHOPTS" git ls-remote "git@github.com:$REPO.git" refs/heads/main 2>&1)
        case "$head" in
            [0-9a-f]*refs/heads/main) ok "3 main is readable: $(echo "$head" | cut -c1-12)";;
            *) bad "3 git ls-remote: $(echo "$head" | tail -1)";;
        esac
        f=$(cd "$TOP" && $CLEAN uv run python -c 'import sys; from collector import gitread; from collector.backups import BACKUPS_CLONE as C
r = gitread.fetch(C); print(r.returncode, (r.stderr or "").strip()[:200]); sys.exit(r.returncode)' 2>&1)
        [ $? -eq 0 ] && ok "4 the collector's fetch succeeds; origin/main at $(git -C "$HOME/projects/netops-lab-backups" rev-parse --short=12 origin/main)" \
                     || bad "4 the collector's fetch: $(echo "$f" | tail -1)"
        # 5: ask GitHub to accept a push and send nothing: a read-only key is refused before any ref is offered.
        w=$($CLEAN ssh $SSHOPTS git@github.com "git-receive-pack '$REPO.git'" </dev/null 2>&1)
        # A key allowed to write gets GitHub's ref advertisement (pkt-lines: 4 hex digits, then a commit id).
        case "$(echo "$w" | tr 'A-Z' 'a-z')" in
            *"read only"*|*"read-only"*|*denied*) ok "5 GitHub refuses the key for writing: $(echo "$w" | grep -i -m1 -E 'read.only|denied')";;
            [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]*) bad "5 GitHub offered to take a push with this key: turn off 'Allow write access' on the deploy key";;
            *) bad "5 could not test writing: $(echo "$w" | tail -1)";;
        esac
        # 6: with only the pinned key in the known-hosts file and StrictHostKeyChecking=yes, steps 2-4 could
        #    not have connected to any other host key.
        [ $fail -eq 0 ] && ok "6 GitHub's host key matched the pinned key ($(sed -n 's/^# Published fingerprint \(SHA256:[^ ]*\).*/\1/p' "$KH"))"
        echo
        [ $fail -eq 0 ] && echo "Result: PASS" || echo "Result: FAIL"
    } | tee "$OUT"
    echo "Wrote $OUT"
    grep -q "^Result: PASS" "$OUT"
    ;;
*)
    echo "usage: sh ops/backups-read-key.sh create | check" >&2
    exit 2
    ;;
esac
