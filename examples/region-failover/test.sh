#!/usr/bin/env bash
# Runs the guide end to end, as README.md does it, and fails on the first
# step that does not do what the guide says. CI runs it on Linux and macOS.
#
#   WEISTACK=./weistack ./test.sh
#
# WEISTACK is the weistack to test (default: the one in PATH), v0.8.0 or
# later. Needs terraform, python3, jq and curl. It works in a temporary
# folder and on a free port, and removes everything it made.
set -euo pipefail
cd "$(dirname "$0")"
bin="${WEISTACK:-$(command -v weistack || true)}"
[ -x "$bin" ] || { echo "test.sh: set WEISTACK to the weistack to test" >&2; exit 2; }
bin="$(cd "$(dirname "$bin")" && pwd)/$(basename "$bin")"
unset WEISTACK WEISTACK_BIN HTTPS_PROXY https_proxy NO_PROXY no_proxy SSL_CERT_FILE

step() { printf '\n== %s\n' "$*"; }
failure=""
fail() { failure="FAIL: $*"; exit 1; }

work="$(mktemp -d)"
server_pid="" shop_pid=""
stop() {
	[ -z "$1" ] || { kill "$1" 2>/dev/null && wait "$1" 2>/dev/null; } || true
}
at_exit() {
	local code=$?
	stop "$shop_pid"
	stop "$server_pid"
	if [ $code -ne 0 ]; then
		for log in terraform shop weistack; do
			[ ! -f "$work/state/$log.log" ] || { echo "--- $log"; tail -n 25 "$work/state/$log.log" | cut -c1-300; }
		done
		echo "${failure:-FAIL: a command failed; its message is above}" >&2
	fi
	rm -rf "$work"
	exit $code
}
trap at_exit EXIT

# until_ok SECONDS WHAT COMMAND...: retries the command until it works.
until_ok() {
	local end=$((SECONDS + $1)) what="$2"
	shift 2
	until "$@" >/dev/null 2>&1; do
		[ $SECONDS -lt $end ] || fail "$what"
		sleep 1
	done
}
# tf FOLDER COMMAND COUNT [FLAGS]: applies or destroys, and checks that
# Terraform's last line says COUNT.
tf() {
	local folder="$1" command="$2" want="$3"
	shift 3
	terraform -chdir="$folder" "$command" -auto-approve -no-color "$@" >state/terraform.log 2>&1 || fail "terraform $command in $folder"
	grep -q "$want" state/terraform.log || fail "terraform $command in $folder did not say: $want"
	echo "$folder: $want"
}
status_of() { curl -s --cacert state/ca.pem -o /dev/null -w '%{http_code}' "https://$1.myhuaweicloud.com/v3/projects"; }
# field NAME FILE: the number after NAME in a report.
field() { sed -n "s/^$1  *\([0-9][0-9]*\).*/\1/p" "$2"; }
saved_in() { grep -c "order [0-9]* saved in $1" state/shop.log || true; }
at_least() { [ "$("$1" "$2")" -ge "$3" ]; }
# Orders saved since the last backup.
unsaved() { awk '/ backup .* copied/ {n = 0; seen = 1} / saved in / {n++} END {print seen ? n : 0}' state/shop.log; }
enough_to_lose() { [ "$(unsaved)" -ge 4 ]; }
open_shop() {
	(. ./env.sh app >/dev/null && exec ./shop.py open) >>state/shop.log 2>&1 &
	shop_pid=$!
}

cp -R README.md env.sh shop.py who.jq people shop johannesburg singapore "$work/"
cd "$work"
rm -rf people/.terraform johannesburg/.terraform singapore/.terraform
mkdir state
export TF_IN_AUTOMATION=1 TF_INPUT=0 WEISTACK_BIN="$bin"

step "1. Terraform's plugins"
if [ -z "${TF_PLUGIN_CACHE_DIR:-}" ]; then
	export TF_PLUGIN_CACHE_DIR="$PWD/state/plugins"
	mkdir -p "$TF_PLUGIN_CACHE_DIR"
fi
for folder in people johannesburg singapore; do
	terraform -chdir=$folder init -no-color >state/terraform.log 2>&1 || fail "terraform init in $folder"
done
echo "three folders initialized"

step "2. Start WeiStack"
PORT="$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')"
export PORT
"$bin" -persist -data-dir state/data -tls-dir state/tls -iam=enforce -port "$PORT" >state/weistack.log 2>&1 &
server_pid=$!
until_ok 30 "WeiStack did not start" curl -fsS -o state/ca.pem "http://127.0.0.1:$PORT/_weistack/ca"
echo "ready on port $PORT"

step "3. The administrator creates the two users"
. ./env.sh admin 2>/dev/null
tf people apply "23 added, 0 changed, 0 destroyed"
. ./env.sh operator

step "4. The operator builds the shop twice"
tf johannesburg apply "23 added, 0 changed, 0 destroyed"
tf singapore apply "19 added, 0 changed, 0 destroyed"
home_key="$(terraform -chdir=johannesburg output -raw kms_key_id)"
standby_key="$(terraform -chdir=singapore output -raw kms_key_id)"
[ "$home_key" != "$standby_key" ] || fail "both regions have the same key"
[ "$(terraform -chdir=johannesburg output -json web_servers | jq length)" = 3 ] || fail "Johannesburg does not have 3 servers"
[ "$(terraform -chdir=singapore output -json web_servers | jq length)" = 1 ] || fail "Singapore does not have 1 server"

step "5. The shop opens in Johannesburg"
echo af-south-1 >state/live-region
open_shop
until_ok 90 "no backup, or no orders after it" enough_to_lose
grep ' backup ' state/shop.log | tail -n 1
grep ' backup .* copied' state/shop.log | tail -n 1 | grep -q "ap-southeast-3:.*:key/$standby_key\$" || fail "the backup is not encrypted with Singapore's key"
(. ./env.sh app >/dev/null && python3 - <<'PY') || fail "the shop's user may delete files"
import sys, shop
try:
    shop.obs("DELETE", shop.HOME, "orders/000001.json")
except shop.Refused as e:
    sys.exit("403 AccessDenied" not in str(e))
sys.exit(1)
PY
echo "the shop's user may not delete an order"

step "6. Johannesburg goes dark, and the operator fails over"
began=$SECONDS
ws admin POST faults '{"type": "request", "region": "af-south-1", "status": 503, "times": 0}' >/dev/null
until_ok 15 "no customer was refused" grep -q "REFUSED: af-south-1 answered 503" state/shop.log
answers="$(status_of vpc.af-south-1) $(status_of vpc.ap-southeast-3) $(status_of iam)"
[ "$answers" = "503 401 401" ] || fail "Johannesburg, Singapore and IAM answered $answers, not 503 401 401"
! terraform -chdir=johannesburg plan -no-color >state/terraform.log 2>&1 || fail "Terraform could still read Johannesburg"
tf singapore apply "4 added, 0 changed, 0 destroyed" -var web_servers=3
./shop.py restore | tee state/restore
echo ap-southeast-3 >state/live-region
until_ok 15 "no order was saved in Singapore" at_least saved_in ap-southeast-3 3
took=$((SECONDS - began))

step "7. The damage"
./shop.py report | tee state/report
backed_up="$(sed -n 's/.* backup  \([0-9]*\) orders copied.*/\1/p' state/shop.log | tail -n 1)"
[ "$(sed -n 's/^newest backup: .*, \([0-9]*\) orders$/\1/p' state/restore)" = "$backed_up" ] || fail "the restore did not use the last backup, of $backed_up orders"
lost="$(field 'orders lost' state/report)" recovery="$(field 'recovery time' state/report)"
want=$(($(saved_in af-south-1) - backed_up))
[ "$lost" = "$want" ] && [ "$lost" -gt 0 ] || fail "the report says $lost orders are lost; the shop's own log says $want"
[ "$recovery" -gt 0 ] && [ "$recovery" -le "$took" ] || fail "a recovery time of $recovery seconds, in a failover of $took"

step "8. Who did what"
ws audit tail -n 100000 -output json 2>/dev/null >state/audit.jsonl
jq -nrf who.jq state/audit.jsonl | tee state/who
for line in "admin  *AddFault  *WeiStack  *allowed  1x" "shop-app  *PUT  *af-south-1  *refused" \
	"shop-operator  *CreateServers  *ap-southeast-3  *allowed  2x" "shop-operator  *PutObject  *ap-southeast-3  *allowed  ${backed_up}x" \
	"shop-app  *PutObject  *ap-southeast-3  *allowed"; do
	grep -q "$line" state/who || fail "the audit log's list has no line: $line"
done
# The rescue must not have come from Johannesburg's bucket, through any
# region's endpoint (issue #363).
jq -es '(map(select(.op.operation == "AddFault"))[0].seq) as $start
	| [.[] | select(.op.resource_name // "" | startswith("ticketshop-af-south-1"))]
	| length > 0 and all(.[]; .region == "af-south-1" and (.seq < $start or .result.status == 503))' state/audit.jsonl >/dev/null ||
	fail "Johannesburg's bucket answered during the outage, or through another region's endpoint"
echo "Johannesburg's bucket gave nothing during the outage"

step "9. Fail back"
ws admin DELETE faults >/dev/null
terraform -chdir=johannesburg plan -detailed-exitcode -no-color >state/terraform.log 2>&1 || fail "Johannesburg is not as it was"
stop "$shop_pid"
shop_pid=""
./shop.py return
echo af-south-1 >state/live-region
before="$(saved_in af-south-1)"
open_shop
until_ok 15 "no order was saved in Johannesburg" at_least saved_in af-south-1 $((before + 3))
tf singapore apply "0 added, 0 changed, 4 destroyed"
./shop.py report | tee state/report
[ "$(field 'orders lost' state/report)" = 0 ] || fail "orders are still missing after the fail back"

step "10. Clean up"
stop "$shop_pid"
shop_pid=""
tf johannesburg destroy "23 destroyed"
tf singapore destroy "19 destroyed"
. ./env.sh admin 2>/dev/null
tf people destroy "23 destroyed"
"$bin" audit verify -data-dir state/data

echo
echo "PASS: the guide works. Down for $recovery seconds, $lost orders lost."
