#!/usr/bin/env bash
# Step 7, on the cloud machine: WeiStack's own audit log, below CTS.
#
#   sudo -u weistack ./cloud.sh <the session's access key ID>
#
# 1. Prints the session's events from the log, one line each.
# 2. Follows the agent's CreateVpc through its trace ID, with the admin
#    API: the request, and the system event of the VPC becoming ready,
#    which WeiStack did on its own after answering.
# 3. Verifies the whole log: every record, the hash chain and the signed
#    checkpoints.
# 4. A tamper drill, on a copy: an event is edited to blame someone else,
#    and verify catches it and names the event.
#
# The defaults are the service's directories from the web-app guide;
# DATA_DIR, TLS_DIR, PORT and WEISTACK_BIN override them.
set -euo pipefail
ak="${1:?usage: cloud.sh SESSION_ACCESS_KEY_ID}"
DATA_DIR="${DATA_DIR:-/var/lib/weistack/data}"
TLS_DIR="${TLS_DIR:-/var/lib/weistack/tls}"
PORT="${PORT:-8780}"
ws="${WEISTACK_BIN:-weistack}"
step() { printf '\n== %s\n' "$*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }

step "the session's events in WeiStack's audit log"
# tail reads the data directory's log directly; the session made fewer
# than a thousand requests.
"$ws" audit tail -n 1000 -output json -data-dir "$DATA_DIR" |
	jq -c --arg ak "$ak" 'select(.actor.access_key_id == $ak)' >/tmp/agent-session.jsonl
jq -r '"\(.seq)\t\(.decision.outcome)\t\(.result.status)\t\(.op.operation)\t\(.actor.user_name // .actor.principal_urn)"' \
	/tmp/agent-session.jsonl
[ -s /tmp/agent-session.jsonl ] || fail "no event of session $ak"
jq -e 'select(.decision.outcome == "denied")' /tmp/agent-session.jsonl >/dev/null || fail "the denial is not in the log"
jq -r 'select(.decision.outcome == "denied") | "denied: \(.op.operation), \(.op.actions | join(", ")): \(.decision.detail // .decision.by)"' \
	/tmp/agent-session.jsonl

step "one request, followed through its trace"
trace="$(jq -r 'select(.op.operation == "CreateVpc") | .links.trace_id' /tmp/agent-session.jsonl)"
[ -n "$trace" ] || fail "no CreateVpc in the session"
"$ws" admin GET "audit?trace_id=$trace" -tls-dir "$TLS_DIR" -port "$PORT" -output json >/tmp/agent-trace.json
jq -r '.events | sort_by(.seq)[] | "\(.seq)\t\(.kind)\t\(.op.operation)\t\(.op.resource_id // "-")\t\(.links.origin // "")"' /tmp/agent-trace.json
jq -e '.events | map(select(.kind == "system" and .op.operation == "vpc.vpc.create")) | length == 1' /tmp/agent-trace.json >/dev/null ||
	fail "trace $trace has no system event for the VPC"
rm -f /tmp/agent-session.jsonl /tmp/agent-trace.json

step "the whole log verifies"
"$ws" audit verify -data-dir "$DATA_DIR"

step "tamper drill, on a copy"
drill="$(mktemp -d)"
trap 'rm -rf "$drill"' EXIT
cp -r "$DATA_DIR/audit" "$DATA_DIR/vault-key.json" "$drill/"
segment="$(grep -l "\"access_key_id\":\"$ak\"" "$drill"/audit/*.seg | head -n 1)"
# Make the agent's denied request someone else's.
seq="$(grep -n "\"access_key_id\":\"$ak\"" "$segment" | grep '"outcome":"denied"' | head -n 1 | cut -d: -f1)"
sed -i "${seq}s/\"user_name\":\"audit-agent\"/\"user_name\":\"someone-else\"/" "$segment"
if "$ws" audit verify -data-dir "$drill" -output json >"$drill/verify.json" 2>&1; then
	fail "verify did not notice the edit"
fi
jq -r '.error | "verify: \(.kind), event \(.seq): \(.message)"' "$drill/verify.json"
echo
echo "PASS: the session is in the log, traced and verified, and an edit is caught"
