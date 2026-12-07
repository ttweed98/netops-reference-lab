"""Prove both TACACS+ servers work, from the lab host over the management network.

For each server it checks:
  - each account logs in with its password, and a wrong password is refused
  - a client with the wrong shared key gets nothing
  - the collector and backup accounts may run show commands but not configure
    or enable (read path and write path stay separate); the executor account may configure

Reads the key and passwords from services/.env. Prints one line per check and
exits non-zero if any check fails.

Usage (from the repo's top folder):
    uv run python services/tests/check_tacacs.py
    uv run python services/tests/check_tacacs.py 10.255.100.22   # one server only
"""

import sys
from pathlib import Path

from tacacs_plus.client import TACACSClient
from tacacs_plus.flags import TAC_PLUS_AUTHOR_STATUS_PASS_ADD, TAC_PLUS_AUTHOR_STATUS_PASS_REPL

ENV_FILE = Path(__file__).resolve().parent.parent / ".env"
SERVERS = ["10.255.100.21", "10.255.100.22"]
PASS = (TAC_PLUS_AUTHOR_STATUS_PASS_ADD, TAC_PLUS_AUTHOR_STATUS_PASS_REPL)


def load_env():
    env = {}
    for line in ENV_FILE.read_text().splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip()
    return env


def login(server, key, user, password):
    return TACACSClient(server, 49, key, timeout=5).authenticate(user, password).valid


def may_run(server, key, user, command):
    words = command.split()
    args = [b"service=shell", f"cmd={words[0]}".encode()] + [f"cmd-arg={w}".encode() for w in words[1:]]
    return TACACSClient(server, 49, key, timeout=5).authorize(user, arguments=args).status in PASS


def check_server(server, env):
    key = env["TACACS_KEY"]
    users = {
        "netops": env["TACACS_NETOPS_PASSWORD"],
        "svc-executor": env["TACACS_EXECUTOR_PASSWORD"],
        "svc-collector": env["TACACS_COLLECTOR_PASSWORD"],
        "svc-backup": env["TACACS_BACKUP_PASSWORD"],
    }
    checks = []
    for user, password in users.items():
        checks.append((f"{user} logs in", login(server, key, user, password), True))
        checks.append((f"{user} wrong password refused", login(server, key, user, password + "x"), False))
    checks.append(("wrong shared key refused", login(server, key + "x", "netops", users["netops"]), False))
    checks += [
        ("svc-collector may run 'show running-config'", may_run(server, key, "svc-collector", "show running-config"), True),
        ("svc-collector may not run 'configure terminal'", may_run(server, key, "svc-collector", "configure terminal"), False),
        ("svc-executor may run 'configure terminal'", may_run(server, key, "svc-executor", "configure terminal"), True),
        ("svc-backup may run 'show running-config'", may_run(server, key, "svc-backup", "show running-config"), True),
        ("svc-backup may not run 'configure terminal'", may_run(server, key, "svc-backup", "configure terminal"), False),
        # docs/06 section 2: the backup must never need enable; Golden Config sets force_no_enable
        ("svc-backup may not run 'enable'", may_run(server, key, "svc-backup", "enable"), False),
    ]
    return checks


def main():
    env = load_env()
    servers = sys.argv[1:] or SERVERS
    failed = 0
    for server in servers:
        print(f"TACACS+ server {server}")
        try:
            checks = check_server(server, env)
        except Exception as err:  # unreachable server, timeout, protocol error
            print(f"  FAIL  server unreachable ({type(err).__name__}: {err})")
            failed += 1
            continue
        for name, got, want in checks:
            ok = got == want
            failed += not ok
            print(f"  {'PASS' if ok else 'FAIL'}  {name}")
    print(f"\n{'All checks passed.' if not failed else f'{failed} check(s) FAILED.'}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
