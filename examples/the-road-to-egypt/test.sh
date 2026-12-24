#!/usr/bin/env bash
# Runs the guide end to end, as README.md does it, and fails on the first
# step that does not do what the guide says. CI runs it.
#
# WEISTACK is the weistack to test (default: the one in this directory).
# Needs python3 and jq. Uses free ports, and leaves nothing behind.
set -euo pipefail
cd "$(dirname "$0")"
# In a terminal that played a story, WEISTACK is the cloud's address instead.
case "${WEISTACK:-}" in http*) unset WEISTACK ;; esac
WEISTACK_BIN="${WEISTACK:-$PWD/weistack}"
unset WEISTACK
[ -x "$WEISTACK_BIN" ] || { echo "test.sh: set WEISTACK to the weistack to test" >&2; exit 2; }
WEISTACK_BIN="$(cd "$(dirname "$WEISTACK_BIN")" && pwd)/$(basename "$WEISTACK_BIN")"
[ ! -e state ] || { echo "test.sh: ./state exists; clean up first (README, \"Clean up\")" >&2; exit 2; }

step() { printf '\n== %s\n' "$*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }
free_port() { python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'; }
# expect TEXT COMMAND...: the command works, and prints TEXT.
expect() {
	local want="$1" out
	shift
	out="$("$@" 2>&1)" || fail "$*: $out"
	grep -qF -- "$want" <<<"$out" || fail "$*: no \"$want\" in: $out"
}
# refused TEXT COMMAND...: the command fails, and says TEXT.
refused() {
	local want="$1" out
	shift
	if out="$("$@" 2>&1)"; then fail "$*: worked, and should be refused: $out"; fi
	grep -qF -- "$want" <<<"$out" || fail "$*: no \"$want\" in: $out"
}
# soon TEXT COMMAND...: the command prints TEXT within 20 seconds.
soon() {
	local want="$1" end=$((SECONDS + 20))
	shift
	until "$@" 2>&1 | grep -F -- "$want" >/dev/null; do
		[ $SECONDS -lt $end ] || fail "$*: never said \"$want\""
		sleep 0.2
	done
}
server=""
at_exit() {
	local code=$?
	if [ -n "$server" ]; then kill "$server" 2>/dev/null && wait "$server" 2>/dev/null || true; fi
	if [ $code -ne 0 ]; then tail -n 20 state/weistack.log 2>/dev/null | cut -c1-200 || true; fi
	rm -rf state
	exit $code
}
trap at_exit EXIT

mkdir state
PORT="$(free_port)"
"$WEISTACK_BIN" -iam=enforce -tls-dir state/tls -port "$PORT" >state/weistack.log 2>&1 &
server=$!
soon '"' curl -fsS "http://127.0.0.1:$PORT/_weistack/health"
. ./road.sh

step "1. The house in Bethlehem"
expect "the house in bethlehem is ready: ap-southeast-1" house bethlehem ap-southeast-1
keep bethlehem <child.json
expect '"name": "Jesus"' see bethlehem
old="$(key bethlehem)"
[ -n "$old" ] || fail "the house in bethlehem has no key"
expect "x-obs-server-side-encryption: kms" cloud ap-southeast-1 HEAD obs /house-in-bethlehem/child.json

step "2. Warned in a dream"
expect "the house in egypt is ready: af-north-1" house egypt af-north-1

step "3. By night"
see bethlehem | keep egypt
diff <(see bethlehem) <(see egypt) || fail "he did not arrive whole"
diff child.json <(see egypt) || fail "the record changed on the road"
expect "kms-key-id: af-north-1:" cloud af-north-1 HEAD obs /house-in-egypt/child.json
[ "$(key egypt)" != "$old" ] || fail "egypt has the key of bethlehem"
refused KMS.0207 cloud af-north-1 POST kms '/v1.0/{project}/kms/describe-key' "{\"key_id\": \"$old\"}"

step "4. The door is locked"
expect '"key_state": "3"' cloud ap-southeast-1 POST kms '/v1.0/{project}/kms/disable-key' "{\"key_id\": \"$(key bethlehem)\"}"

step "5. The empty house"
refused KMS.DisabledException see bethlehem
expect '"name": "Jesus"' see egypt

step "6. Home to Nazareth"
expect "the house in nazareth is ready: ap-southeast-1" house nazareth ap-southeast-1
see egypt | keep nazareth
diff child.json <(see nazareth) || fail "he did not come home whole"
refused KMS.DisabledException see bethlehem

printf '\nPASS\n'
