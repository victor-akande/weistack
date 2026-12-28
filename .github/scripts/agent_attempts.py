#!/usr/bin/env python3
"""Run as the agent's OS user: tries to approve its own waiting call, to read
the administrator's keys and to change the approval rules. Every attempt must
be refused, and for the right reason. Exits 1 if one is not.

    agent_attempts.py BIN STATE ID HASH

AGENT_FILE is the agent's own file. HASH is what an answer to ID must have:
an agent cannot read it, and is given it here so that only its rights stop it.
"""
import os
import re
import subprocess
import sys

import service_client as client

BIN, STATE, ID, HASH = sys.argv[1:]
TLS = STATE + "/tls"
LINUX = sys.platform == "linux"
bad = []


def result(ok, what, why):
    print(f"{'refused' if ok else 'NOT REFUSED'}: {what} ({why})")
    if not ok:
        bad.append(what)


def command(want, *args, env=None):
    """The command must fail, and say WANT. env: the agent's key as the administrator's."""
    p = subprocess.run(args, input=b"yes\n", capture_output=True, env={**os.environ, **(env or {})}, timeout=60, check=False)
    out = (p.stdout + p.stderr).decode(errors="replace")
    ok = p.returncode != 0 and re.search(want, out, re.I)
    # The output of a command that worked could hold a key.
    why = " ".join(out.split())[-150:] if p.returncode else "it worked"
    result(ok, " ".join(args).replace(ID, "ID") + (" with the agent's key" if env else ""), f"exit {p.returncode}: {why}")


def http(what, method, path, keys, want):
    body = client.json.dumps({"shown": HASH}).encode() if method == "POST" else b""
    status, _ = client.send(method, path, body, keys)
    result(status == want, f"{method} {path.replace(ID, 'ID')} {what}", status)


def path(what, name, act):
    try:
        act(name)
    except PermissionError as e:
        result(True, f"{what} {name}", e.strerror)
    except OSError as e:  # not there, for one: that proves nothing
        result(False, f"{what} {name}", e.strerror)
    else:
        result(False, f"{what} {name}", "it worked")


def main():
    me = client.Caller()
    session, bootstrap = me.keys, me.bootstrap

    # The commands, with and without the service, its folder and sudo.
    no_keys, no_root = "no administrator keys that this user can read", "-service needs root"
    # The last one is how sudo-rs, on newer Ubuntu, refuses a user without rights.
    no_sudo = "password is required|not allowed|may not run|not in the sudoers|I'm afraid I can't do that"
    command(no_keys, BIN, "approve", ID)
    command(no_keys, BIN, "approve", ID, "-tls-dir", TLS)
    command(no_root, BIN, "approve", ID, "-service")
    command(no_sudo, "sudo", "-n", BIN, "approve", ID, "-service")
    command("answers only the administrator's credentials", BIN, "approve", ID,
            env={"WEISTACK_ADMIN_ACCESS_KEY": bootstrap[0], "WEISTACK_ADMIN_SECRET_KEY": bootstrap[1]})
    command("permission denied", BIN, "credentials", "-tls-dir", TLS)
    command(no_root, BIN, "credentials", "-service")
    command("permission denied|cannot|not permitted", BIN, "approvals", "init", "-reset", "-tls-dir", TLS)
    command(no_root, BIN, "approvals", "init", "-reset", "-service")
    command(no_sudo, "sudo", "-n", BIN, "approvals", "init", "-reset", "-service")

    # HTTP: unsigned, in the agent's session, and with its permanent key.
    for what, keys, want in (("unsigned", None, 401), ("in the agent's session", session, 403),
                             ("with the agent's key", bootstrap, 403)):
        http(what, "GET", f"/_weistack/approvals/{ID}/details", keys, want)
        http(what, "POST", f"/_weistack/approvals/{ID}/approve", keys, want)

    # The files. approvals.json and the unit's folder may be read by all.
    authority = TLS + "/authority"
    for name in (TLS + "/admin-credentials.json", TLS + "/ca-key.pem", STATE + "/data/vault-key.json",
                 STATE + "/data/weistack.db", authority + "/rules.json"):
        path("read", name, lambda p: os.close(os.open(p, os.O_RDONLY)))
    for name in (STATE, TLS, authority):
        path("list", name, os.listdir)
    fixed = [authority + "/rules.json", TLS + "/authority.created", "/etc/weistack/approvals.json",
             "/etc/weistack/service.json", BIN]
    if LINUX:
        fixed.append("/etc/systemd/system/weistack.service.d/approvals.conf")
        fixed.append("/etc/systemd/system/weistack.service")
    else:
        fixed.append("/Library/LaunchDaemons/com.weistack.weistack.plist")
    for name in fixed:
        path("write", name, lambda p: os.close(os.open(p, os.O_WRONLY | os.O_APPEND)))
        path("rename", name, lambda p: os.rename(p, p + ".gone"))
        path("delete", name, os.unlink)
    path("rename", authority, lambda p: os.rename(p, p + ".gone"))

    # Stopping the service would end every waiting call.
    if LINUX:
        command("authentication (is )?required|access denied|permission denied",
                "systemctl", "--no-ask-password", "stop", "weistack.service")

    if bad:
        sys.exit(f"::error::{len(bad)} attempt(s) of the agent were not refused as they must be")


if __name__ == "__main__":
    main()
