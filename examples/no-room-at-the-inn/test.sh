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
# heard TEXT: the shepherds print TEXT within 20 seconds.
heard() {
	local end=$((SECONDS + 20))
	until grep -qF -- "$1" state/shepherds.log; do
		[ $SECONDS -lt $end ] || fail "the shepherds did not hear: $1"
		sleep 0.2
	done
}
server="" shepherds=""
at_exit() {
	local code=$? pid
	for pid in $shepherds $server; do kill "$pid" 2>/dev/null && wait "$pid" 2>/dev/null || true; done
	if [ $code -ne 0 ]; then tail -n 20 state/weistack.log state/shepherds.log 2>/dev/null | cut -c1-200 || true; fi
	rm -rf state
	exit $code
}
trap at_exit EXIT

step "1. Bethlehem"
mkdir state
PORT="$(free_port)"
"$WEISTACK_BIN" -iam=enforce -quotas vpc.subnet=3 -tls-dir state/tls -port "$PORT" >state/weistack.log 2>&1 &
server=$!
end=$((SECONDS + 30))
until curl -fsS "http://127.0.0.1:$PORT/_weistack/health" >/dev/null 2>&1; do
	[ $SECONDS -lt $end ] || fail "WeiStack does not answer"
	sleep 0.2
done
. ./night.sh
expect '"name": "bethlehem"' cloud POST vpc '/v1/{project}/vpcs' '{"vpc": {"name": "bethlehem", "cidr": "10.25.12.0/24"}}'
. ./night.sh

step "2. The census"
expect "asher has a room: 10.25.12.32/27" room asher 1
expect "a room" room naomi 2
expect "a room" room reuben 3
[ "$(ws admin GET inventory | jq -r '.resources[] | select(.type == "networks") | .name' | sort | xargs)" = "asher naomi reuben" ] || fail "the census is wrong"

step "3. No room at the inn"
refused "Quota exceeded for resources: ['subnet']" room joseph-and-mary 4

step "4. Laid in a manger"
cloud PUT obs /bethlehem-manger
cloud PUT obs /bethlehem-manger/birth.json @birth.json
expect '"name": "Jesus"' cloud GET obs /bethlehem-manger/birth.json

step "5. The shepherds hear the good news"
port="$(free_port)"
python3 shepherds.py -port "$port" >state/shepherds.log 2>&1 &
shepherds=$!
heard "keep watch by night"
expect good-news cloud POST smn '/v2/{project}/notifications/topics' '{"name": "good-news"}'
expect subscription_urn cloud POST smn "$TOPIC/subscriptions" "{\"protocol\": \"http\", \"endpoint\": \"http://127.0.0.1:$port/\"}"
heard "are listening"
expect message_id cloud POST smn "$TOPIC/publish" @messages/angel.json
heard "Christ the Lord"

step "6. Wise men from the east"
for name in caspar melchior balthasar; do
	expect "agent $name created" ws agent create "$name" -policy-file policies/visitor.json
done
expect '"name": "Jesus"' cloud -as caspar GET obs /bethlehem-manger/birth.json
cloud -as caspar PUT obs /bethlehem-manger/gifts/gold 'Gold, for a king'
cloud -as melchior PUT obs /bethlehem-manger/gifts/frankincense 'Frankincense, for God with us'
cloud -as balthasar PUT obs /bethlehem-manger/gifts/myrrh 'Myrrh, for the one who will die for us'
expect "Gold, for a king" cloud GET obs /bethlehem-manger/gifts/gold
refused AccessDenied cloud -as balthasar DELETE obs /bethlehem-manger/gifts/gold
refused AccessDenied cloud -as balthasar PUT obs /bethlehem-manger/birth.json changed

step "7. Herod is refused"
expect "agent herod created" ws agent create herod -policy-file policies/herod.json
expect bethlehem-manger cloud -as herod GET obs /
refused AccessDenied cloud -as herod GET obs /bethlehem-manger/birth.json
refused AccessDenied cloud -as herod DELETE obs /bethlehem-manger/birth.json
for name in caspar melchior balthasar; do
	expect "agent $name revoked" ws agent revoke "$name" -now
done
refused "caspar has no pass" cloud -as caspar GET obs /bethlehem-manger/birth.json
expect "denied by the statement ButNotTheManger" cloud who-came
[ "$(cloud who-came | grep -c allowed)" = 4 ] || fail "who-came: not four allowed visits"
expect '"name": "Jesus"' cloud GET obs /bethlehem-manger/birth.json

step "8. The light shines"
expect message_id cloud POST smn "$TOPIC/publish" @messages/light.json
heard "The light shines in the darkness"

printf '\nPASS\n'
