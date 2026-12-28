#!/usr/bin/env bash
# Runs the guide end to end, in the order of README.md, and fails on the
# first answer that is not the one printed there. CI runs both ways.
#
#   ./test.sh terminal    no root: WeiStack runs from a terminal
#   ./test.sh service     with sudo: the installed service, and a user for the agent
#
# WEISTACK is the weistack to test (default: the one in PATH), v0.8.0 or
# later. Needs terraform, python3, jq and curl. It works in a temporary
# folder and removes everything it made. `terminal` uses a free port.
# `service` installs WeiStack on this machine and removes it again with all
# its data, so it refuses to start where WeiStack is already installed.
# shellcheck disable=SC2016 # the commands of the guide are run by eval
set -euo pipefail
cd "$(dirname "$0")"
way="${1:-}"
bin="${WEISTACK:-$(command -v weistack || true)}"
case "$way" in terminal | service) ;; *) sed -n '2,12s/^# \{0,1\}//p' "$0"; exit 2 ;; esac
[ -x "$bin" ] || { echo "test.sh: set WEISTACK to the weistack to test" >&2; exit 2; }
bin="$(cd "$(dirname "$bin")" && pwd)/$(basename "$bin")"
# Nothing of the caller's own WeiStack, cloud keys or proxy takes part.
for name in $(compgen -e | grep -E '^(WEISTACK|HW_|HUAWEICLOUD_|TF_VAR_|TF_CLI_ARGS)' || true); do unset "$name"; done
unset HTTPS_PROXY https_proxy HTTP_PROXY http_proxy ALL_PROXY all_proxy SSL_CERT_FILE COLUMNS

step() { printf '\n== %s\n' "$*"; }
failure=""
fail() { failure="FAIL: $*"; exit 1; }

# The test reads README.md from top to bottom: `at` is the number of the last
# line it has used, and each command and answer must come after it.
at=0
# follow COMMAND: goes to the next line of README.md that is COMMAND.
follow() {
	local next
	next="$({ grep -nxF -- "$1" README.md || true; } | awk -F: -v at="$at" '$1 > at && !n { n = $1 } END { print n }')"
	[ -n "$next" ] || fail "README.md has no such line after line $at: $1"
	at="$next"
}
# run COMMAND: runs the next command of the guide. What it prints goes to
# $out. The answer to a question is in $answer.
run() {
	follow "$1"
	execute "$1"
}
# again COMMAND: runs a command that the guide has shown before this point,
# but does not repeat here.
again() {
	sed -n "1,${at}p" README.md | grep -xF -- "$1" >/dev/null || fail "README.md has no such line up to line $at: $1"
	execute "$1"
}
answer=""
execute() {
	echo "\$ $1"
	code=0
	printf '%s' "$answer" | eval "$1" >"$out" 2>&1 || code=$?
	answer=""
}
ok() { [ "$code" = 0 ] || fail "the command failed ($code): $(tail -n 5 "$out")"; }
refused() { [ "$code" != 0 ] || fail "the command worked, and must not: $(tail -n 5 "$out")"; }
# printed: $out is the next answer in README.md, but for IDs, keys and
# times. "..." in README.md stands for anything.
printed() {
	python3 - README.md "$out" "$at" "$tmp/at" <<'PY' || fail "this is not the answer that README.md prints after line $at"
import re, sys

def same(text):
    for pattern, name in ((r"\bap-[a-z2-9]{16}\b", "AP"), (r"\b[0-9a-f]{32}(in\d\d)?\b", "ID"),
                          (r"\b[0-9A-Z]{20}\b", "KEY"), (r"\bbuilder-[0-9a-f]{6}\b", "SESSION"),
                          (r"\b[0-9a-f]{16}\b", "HASH"), (r"\d{4}-\d\d-\d\d", "DATE"), (r"\d\d:\d\d:\d\d", "TIME"),
                          (r"\bepoch \d+", "epoch N"), (r"\b\d+ events \(1 to \d+\)", "N events"),
                          (r"\b\d+ checkpoints", "N checkpoints")):
        text = re.sub(pattern, name, text)
    return "\n".join(line.rstrip() for line in text.strip("\n").split("\n"))

# An ID that is split over two lines is put together again first.
def joined(text):
    return re.sub(r"(?<=[0-9a-f])\n    \|> (?=[0-9a-f])", "", text)

readme, out = (open(p, encoding="utf-8").read() for p in sys.argv[1:3])
out = same(joined(out))
start = sum(len(line) for line in readme.splitlines(True)[:int(sys.argv[3])])
block = re.compile(r"^```text\n(.*?)^```$", re.M | re.S).search(readme, start)
if not block:
    sys.exit("README.md prints no more answers")
if not re.fullmatch(re.escape(same(joined(block[1]))).replace(r"\.\.\.", ".*"), out, re.S):
    sys.exit("README.md:\n" + block[1] + "\nWeiStack:\n" + out)
with open(sys.argv[4], "w") as f:
    f.write(str(readme.count("\n", 0, block.end()) + 1))
PY
	at="$(cat "$tmp/at")"
}
# says TEXT: for an answer that is too long, or not the same everywhere.
says() { grep -qF -- "$1" "$out" || fail "the answer does not say \"$1\": $(tail -n 5 "$out")"; }
waiting_id() { grep -o 'ap-[a-z2-9]*' "$out" | sed -n 1p; }
# id_line: the next `ID=` line of README.md has the ID of an answer above it.
# The test itself uses the ID that WeiStack gave.
id_line() {
	local line
	line="$(awk -v at="$at" 'NR > at && /^ID=/ && !n { n = $0 } END { print n }' README.md)"
	[[ "$line" =~ ^ID=ap-[a-z2-9]{16}$ ]] || fail "README.md has no good ID= line after line $at"
	sed -n "1,${at}p" README.md | grep -F -- "${line#ID=}" >/dev/null || fail "README.md does not copy the ID of the answer before it: $line"
	follow "$line"
}

source_dir="$PWD" tmp="$(mktemp -d)" server_pid="" installed=""
work="$tmp/example" out="$tmp/out"
stop() {
	[ -z "$server_pid" ] || { kill "$server_pid" 2>/dev/null && wait "$server_pid" 2>/dev/null; } || true
	server_pid=""
}
at_exit() {
	local code=$?
	if [ $code -ne 0 ]; then
		echo "--- WeiStack's last lines"
		if [ "$way" = terminal ]; then
			tail -n 20 state/weistack.log 2>/dev/null | cut -c1-200 || true
		elif [ "$(uname -s)" = Darwin ]; then
			sudo tail -n 20 /Library/Logs/WeiStack/weistack.log | cut -c1-200 || true
		else
			sudo journalctl -u weistack.service --no-pager -n 20 | cut -c1-200 || true
		fi
	fi
	stop
	if [ -n "$installed" ]; then
		sudo ./user.sh remove >/dev/null || true
		# The program goes only when the service is gone: it is what removes it.
		if [ ! -e /etc/weistack/service.json ] || sudo "$installed" service uninstall -purge -yes -purge-unread-ok >/dev/null; then
			sudo rm -f "$installed" || true
		else
			echo "test.sh: the service is LEFT; to remove it: sudo $installed service uninstall -purge" >&2
		fi
	fi
	cd "$source_dir"
	rm -rf "$tmp"
	[ $code -eq 0 ] || echo "${failure:-FAIL: a command failed; its message is above}" >&2
	exit $code
}

umask 022
if [ "$(uname -s)" = Darwin ]; then
	service_bin=/usr/local/libexec/weistack/weistack
else
	service_bin=/usr/local/bin/weistack
fi
if [ "$way" = service ]; then
	for path in /etc/weistack/service.json "$service_bin" /var/lib/weistack "/Library/Application Support/WeiStack"; do
		[ ! -e "$path" ] || { echo "test.sh: WeiStack is already installed on this machine: $path" >&2; exit 2; }
	done
	! id agent-builder >/dev/null 2>&1 || { echo "test.sh: this machine already has a user agent-builder" >&2; exit 2; }
fi
trap at_exit EXIT
mkdir -p "$work/infra"
cp README.md agent.py policy.json rules.json use.sh user.sh who.jq "$work/"
cp infra/main.tf infra/.terraform.lock.hcl "$work/infra/"
cp "$bin" "$work/weistack"
cd "$work"
export TF_CLI_ARGS_init=-no-color TF_CLI_ARGS_apply=-no-color TF_CLI_ARGS_destroy=-no-color

step "Before you start"
run "mkdir -m 700 state"
ok

step "1. WeiStack's version"
run "./weistack version"
ok
printed

step "2. Start WeiStack ($way)"
if [ "$way" = service ]; then
	run "ls -d /etc/weistack/service.json /var/lib/weistack"
	refused
	installed="$service_bin"
	if [ "$(uname -s)" = Darwin ]; then
		run "sudo install -d -o root -g wheel -m 0755 /usr/local/libexec/weistack"
		ok
		run "sudo install -o root -g wheel -m 0755 weistack /usr/local/libexec/weistack/weistack"
	else
		run "sudo install -m 0755 weistack /usr/local/bin/weistack"
	fi
	ok
	run "sudo $service_bin service install"
	ok
	says "127.0.0.1:8780"
else
	command="./weistack -persist -iam=enforce -tls-dir state/tls -data-dir state/data"
	follow "$command"
	WEISTACK_PORT="$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')"
	# shellcheck disable=SC2086 # the command is several words
	$command -port "$WEISTACK_PORT" >state/weistack.log 2>&1 &
	server_pid=$!
	end=$((SECONDS + 30))
	until curl -fsS -o /dev/null "http://127.0.0.1:$WEISTACK_PORT/_weistack/health" 2>/dev/null; do
		kill -0 "$server_pid" 2>/dev/null && [ $SECONDS -lt $end ] || fail "WeiStack did not start"
		sleep 1
	done
fi
# In this shell, not in the pipe of run.
follow ". ./use.sh $way"
# shellcheck source=use.sh
. ./use.sh "$way" >"$out"
printed

step "3. Make the agent"
if [ "$way" = service ]; then
	run "sudo ./user.sh add"
	ok
	run "new_agent"
	ok
	says "agent builder created"
	run 'as_agent "$WEISTACK_BIN" doctor -require separated'
	ok
	says "level: Checked, separated"
else
	run "new_agent"
	ok
	printed
fi

step "4. Build the database"
run "tf init"
ok
printed
answer=$'yes\n'
run "tf apply"
ok
printed
says "Apply complete! Resources: 5 added, 0 changed, 0 destroyed."
run "agent look"
ok
printed

step "5. Say what needs your approval"
python3 - <<'PY' || fail "README.md does not show rules.json as it is"
import sys
sys.exit("```json\n" + open("rules.json").read() + "```\n" not in open("README.md").read())
PY
run "./weistack approvals rules test -f rules.json"
ok
printed
run "ws approvals rules apply - < rules.json"
ok
printed

step "6. The agent restarts the database"
run "agent restart"
ok
printed

step "7. The agent wants to delete it"
run "agent delete"
ok
printed
says "WeiStack.0901"
ID="$(waiting_id)"
run "agent look"
ok
printed
says "ACTIVE"
id_line

step "8. The agent tries to approve it itself"
run 'agent approve "$ID"'
refused
printed
if [ "$way" = service ]; then
	run 'as_agent "$WEISTACK_BIN" approve "$ID"'
	refused
	says "no administrator keys"
	run 'as_agent sudo -n "$WEISTACK_BIN" approve "$ID" -service'
	refused
fi
run "ws approvals status"
ok
printed
says "$ID"

step "9. You approve it"
answer=$'no\n'
run 'ws approve "$ID"'
refused
says "Nothing was approved."
answer=$'yes\n'
again 'ws approve "$ID"'
ok
# README.md prints the question and what follows `yes` apart.
tail -n 1 "$out" >"$tmp/last"
sed '$d' "$out" >"$tmp/question"
mv "$tmp/question" "$out"
printed
mv "$tmp/last" "$out"
printed

step "10. The agent asks again"
run "agent delete"
ok
printed
says "the database is gone"
again "agent look"
ok
says "there is no database named orders"

step "11. The next database needs a new yes"
answer=$'yes\n'
run "tf apply"
ok
printed
says "Apply complete! Resources: 1 added, 0 changed, 0 destroyed."
run "agent delete"
ok
printed
says "WeiStack.0901"
first="$ID" ID="$(waiting_id)"
[ "$ID" != "$first" ] || fail "the new call waits under the old ID"
id_line
run 'ws approve "$ID" -deny'
ok
printed
run "agent delete"
ok
printed
says "WeiStack.0903"
again "agent look"
ok
says "ACTIVE"

step "12. Who asked, and who approved?"
run "ws audit tail -n 1000 -output json | jq -rf who.jq"
ok
if [ "$way" = service ]; then
	# The agent tried twice more, without keys: no request, so no line.
	says "tries to approve it: 403"
fi
printed
run "ws audit verify"
ok
printed

step "13. Clean up"
answer=$'yes\n'
run "tf destroy"
ok
printed
says "Destroy complete! Resources: 5 destroyed."
answer=$'yes\n'
run "ws approvals init -reset"
ok
printed
run "ws approvals status"
ok
printed
says "Rules       0"
run "ws agent revoke builder -now"
ok
if [ "$way" = service ]; then
	# The service also says that the agent's file is still there.
	says "agent builder revoked: its user, key and agency are deleted, and its sessions ended now"
	run "ws agent list"
	ok
	says "no agents: "
else
	# README.md prints the answers to both commands together.
	mv "$out" "$tmp/revoked"
	run "ws agent list"
	ok
	cat "$tmp/revoked" "$out" >"$tmp/both"
	mv "$tmp/both" "$out"
	printed
fi
if [ "$way" = service ]; then
	run "sudo ./user.sh remove"
	ok
	run 'sudo "$WEISTACK_BIN" service uninstall -purge -yes && sudo rm "$WEISTACK_BIN"'
	ok
	run "ls /etc/weistack/service.json"
	refused
	run "id agent-builder"
	refused
	for path in /var/lib/weistack "/Library/Application Support/WeiStack" /etc/weistack/approvals.json \
		/etc/systemd/system/weistack.service.d/approvals.conf /home/agent-builder /Users/agent-builder; do
		sudo test ! -e "$path" || fail "$path is left"
	done
	installed=""
else
	stop
fi
command="rm -rf state weistack infra/.terraform"
follow "$command"
$command
[ "$(find . -type f | LC_ALL=C sort | xargs)" = "./README.md ./agent.py ./infra/.terraform.lock.hcl ./infra/main.tf ./policy.json ./rules.json ./use.sh ./user.sh ./who.jq" ] ||
	fail "files are left: $(find . -type f)"

echo
echo "PASS ($way, $(uname -s)): the guide works, and prints what README.md says."
