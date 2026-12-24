#!/usr/bin/env bash
# Runs the guide end to end, as README.md does it, and fails on the first
# step that does not do what the guide says. CI runs it.
#
# WEISTACK is the weistack to test (default: the one in this directory).
# Needs curl, jq and python3 (to find a free port). Uses a free port, and
# leaves nothing behind.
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
"$WEISTACK_BIN" -tls-dir state/tls -port "$PORT" >state/weistack.log 2>&1 &
server=$!
soon '"' curl -fsS "http://127.0.0.1:$PORT/_weistack/health"
. ./flock.sh

step "1. The fold"
expect "the-fold is ready: 10.25.8.0/24" fold

step "2. The flock"
expect "olive comes in: 10.25.8.11" sheep olive 11
expect "lily comes in: 10.25.8.12" sheep lily 12
expect "dove comes in: 10.25.8.13" sheep dove 13
expect "the shepherd watches dove" shepherd olive lily dove

step "3. Counting the flock"
soon "3 of 3 are here" flock

step "4. One is missing"
stray lily
soon "2 of 3 are here" flock
expect "$(printf 'lily\t10.25.8.12\tOFFLINE')" flock

step "5. Until he found it"
expect '"remaining": 3' cloud POST _weistack /faults '{"type": "request", "service": "ecs", "method": "POST", "path": "/v1/*/cloudservers/action", "status": 429, "times": 3}'
refused APIGW.0308 search lily
tries=1
until out="$(search lily 2>&1)"; do
	tries=$((tries + 1))
	[ $tries -le 3 ] || fail "lily is not found: $out"
done
[ $tries = 3 ] || fail "the search failed $tries times, not 3"
[ "$out" = "lily is found, and on the way home" ] || fail "search: $out"
soon "3 of 3 are here" flock

step "6. Good news of great joy"
cloud PUT obs /bethlehem-manger
cloud PUT obs /bethlehem-manger/birth.json @../no-room-at-the-inn/birth.json
expect '"name": "Jesus"' cloud GET obs /bethlehem-manger/birth.json
cloud PUT obs /good-news
cloud PUT obs /good-news/from-the-shepherds 'We have seen him. A Savior is born, who is Christ the Lord.'
expect "We have seen him." cloud GET obs /good-news/from-the-shepherds

printf '\nPASS\n'
