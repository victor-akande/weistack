#!/usr/bin/env python3
"""Step 6: the reviewer reconstructs the agent's session from CTS, with
Huawei's Python SDK and the reviewer's read-only keys.

    . ./use.sh reviewer
    python review/review.py                           # the scripted agent's run
    python review/review.py --session AK [--from MS]  # any session, unchecked

CTS's ListTraces finds every request the session made by its temporary
access key ID, the one secrets/run.json records. The script prints them as
a timeline, oldest first, then checks the session against what the agent
says it did: each change in order, on the resources it built, made as
audit-agent, and the public IP denied. Repeated reads (the agent polling
a status) are folded into one line.

With --session the script reads a session it has no run.json for, such as
a real agent's (README, "Run it with a real agent"). It prints the
timeline, who made the calls and what was denied, and checks nothing: a
real agent's calls differ from run to run. --from is the session's start
in milliseconds (started_ms in secrets/session.json); without it, the last
hour.
"""
import argparse
import json
import os
import pathlib
import subprocess
import sys
import time
from datetime import datetime, timezone
from urllib.parse import urlparse

from huaweicloudsdkcore.auth.credentials import BasicCredentials
from huaweicloudsdkcore.http.http_config import HttpConfig
from huaweicloudsdkcts.v3 import CtsClient, ListTracesRequest
from huaweicloudsdkcts.v3.region.cts_region import CtsRegion

REGION = os.environ.get("HW_REGION_NAME", "ap-southeast-1")
HERE = pathlib.Path(__file__).resolve().parent.parent

# The session's changes, in the order the agent made them, with CTS's
# trace names (Huawei's own spellings, "createSecurity-group" included).
EXPECTED = ["createVpc", "createSubnet", "createSecurity-group", "createEip",
            "deleteSecurity-group", "deleteSubnet", "deleteVpc"]


def cts_client(project_id):
    proxy = urlparse(os.environ["WEISTACK"])
    config = HttpConfig.get_default_config()
    config.proxy_protocol, config.proxy_host, config.proxy_port = proxy.scheme, proxy.hostname, proxy.port
    config.ssl_ca_cert = os.environ["REQUESTS_CA_BUNDLE"]
    credentials = BasicCredentials(os.environ["HW_ACCESS_KEY"], os.environ["HW_SECRET_KEY"], project_id)
    return (CtsClient.new_builder().with_credentials(credentials)
            .with_region(CtsRegion.value_of(REGION)).with_http_config(config).build())


def session_traces(client, run):
    """Every trace of the session, oldest first. ListTraces returns newest
    first, a page at a time; `next` is the marker of the page after."""
    traces, marker = [], None
    now_ms = int(time.time() * 1000)
    while True:
        page = client.list_traces(ListTracesRequest(
            trace_type="system", access_key_id=run["access_key"], limit=200,
            _from=run["started_ms"] - 1000, to=now_ms + 1000, next=marker))
        traces += page.traces or []
        marker = page.meta_data.marker if page.meta_data else None
        if not marker or not page.traces:
            break
    return sorted(traces, key=lambda t: (t.time, t.record_time))


def timeline(traces):
    """Prints the traces, folding a run of the same read into one line."""
    rows = []
    for t in traces:
        key = (t.trace_name, t.resource_id, t.code)
        if t.read_only and rows and rows[-1][0] == key:
            rows[-1][2] += 1
            continue
        rows.append([key, t, 1])
    for (_, _, _), t, n in rows:
        when = datetime.fromtimestamp(t.time / 1000, timezone.utc).strftime("%H:%M:%S")
        times = f" x{n}" if n > 1 else ""
        print(f"{when}  {t.code:>3}  {t.trace_rating:<8} {t.trace_name + times:<24} "
              f"{t.resource_type or '-':<16} {t.resource_name or t.resource_id or '-'}")


def describe(traces):
    """For a session with no run.json: who made the calls, and what was
    denied. The reviewer reads them; nothing is checked."""
    users = sorted({t.user.name for t in traces if t.user})
    print(f"\nmade by: {', '.join(users) or '-'}")
    denied = [t for t in traces if t.code in ("401", "403")]
    for t in denied:
        print(f"denied: {t.trace_name}, {t.code}, rating {t.trace_rating}")
    if not denied:
        print("denied: nothing")


def main():
    parser = argparse.ArgumentParser(description="Reconstruct an agent's session from CTS.")
    parser.add_argument("--session", metavar="AK",
                        help="the session's access key ID: print its timeline and denials, check nothing")
    parser.add_argument("--from", dest="from_ms", type=int, metavar="MS",
                        help="with --session, the session's start in milliseconds (default: an hour ago)")
    args = parser.parse_args()
    if args.session:
        run = {"access_key": args.session,
               "started_ms": args.from_ms or int(time.time() * 1000) - 3600 * 1000}
    else:
        run = json.loads((HERE / "secrets" / "run.json").read_text())
    project = os.environ.get("PROJECT") or subprocess.run(
        ["terraform", f"-chdir={HERE / 'iam'}", "output", "-raw", "project_id"],
        check=True, capture_output=True, text=True).stdout
    traces = session_traces(cts_client(project), run)
    print(f"session {run['access_key']}: {len(traces)} traces")
    timeline(traces)
    if args.session:
        describe(traces)
        return

    problems = []
    changes = [t for t in traces if not t.read_only]
    if [t.trace_name for t in changes] != EXPECTED:
        problems.append(f"changes {[t.trace_name for t in changes]}, want {EXPECTED}")
    users = {t.user.name for t in traces if t.user}
    if users != {"audit-agent"}:
        problems.append(f"made by {sorted(users)}, want only audit-agent")
    if not any(t.trace_name == "listVpcs" for t in traces):
        problems.append("the agent's first look (listVpcs) is not shown")
    by_name = {t.trace_name: t for t in changes}
    for name, key in [("createVpc", "vpc_id"), ("createSubnet", "subnet_id"),
                      ("createSecurity-group", "security_group_id"), ("deleteVpc", "vpc_id")]:
        if name in by_name and by_name[name].resource_id != run[key]:
            problems.append(f"{name} is on {by_name[name].resource_id}, the agent says {run[key]}")
    denied = by_name.get("createEip")
    if not denied or denied.code != str(run["denied"]["status"]):
        problems.append(f"the public IP is not a denied trace: {denied and denied.code}")
    else:
        print(f"\ndenied: createEip, {denied.code} {run['denied']['error_code']}, rating {denied.trace_rating}")

    if problems:
        sys.exit("FAIL: " + "; ".join(problems))
    print("the session is fully accounted for")


if __name__ == "__main__":
    main()
