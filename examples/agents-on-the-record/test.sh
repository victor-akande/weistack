#!/usr/bin/env bash
# Runs the guide end to end, as README.md does it, and fails on the first
# step that does not do what the guide says. CI runs both variants.
#
#   ./test.sh dev        no root: WeiStack from a terminal (README, "Without root")
#   ./test.sh service    with sudo: the installed service, one OS user per agent
#
# WEISTACK is the weistack to test (default: the one in PATH). The upgrade
# step downloads WeiStack v0.6.2 unless WEISTACK_V06 names one.
#
# `service` installs WeiStack on this machine and removes it again with all
# its data, so it refuses to start where WeiStack is already installed.
# Needs python3, jq, openssl and curl.
set -euo pipefail
cd "$(dirname "$0")"
variant="${1:-}"
new="${WEISTACK:-$(command -v weistack || true)}"
unset WEISTACK
case "$variant" in dev | service) ;; *) sed -n '2,15s/^# \{0,1\}//p' "$0"; exit 2 ;; esac
[ -x "$new" ] || { echo "test.sh: set WEISTACK to the weistack to test" >&2; exit 2; }
new="$(cd "$(dirname "$new")" && pwd)/$(basename "$new")"
[ ! -e state ] || { echo "test.sh: ./state exists; clean up first (README, step 9)" >&2; exit 2; }

step() { printf '\n== %s\n' "$*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }
# until_ok SECONDS WHAT COMMAND...: retries the command until it works.
until_ok() {
	local end=$((SECONDS + $1)) what="$2"
	shift 2
	until "$@" >/dev/null 2>&1; do
		[ $SECONDS -lt $end ] || fail "$what"
		sleep 1
	done
}
free_port() { python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'; }
# This machine's address on its private network, or loopback if it has none.
lan_address() {
	python3 - <<-'PY'
		import ipaddress, socket
		s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
		try:
		    s.connect(("192.0.2.1", 9))  # sends nothing: asks which address would be used
		    ip = s.getsockname()[0]
		except OSError:
		    ip = "127.0.0.1"
		print(ip if ipaddress.ip_address(ip).is_private else "127.0.0.1")
	PY
}

server_pid="" alert_pid="" installed=""
stop() {
	[ -z "$1" ] || { kill "$1" 2>/dev/null && wait "$1" 2>/dev/null; } || true
}
at_exit() {
	local code=$?
	stop "$alert_pid"
	stop "$server_pid"
	if [ $code -ne 0 ]; then
		[ ! -f state/alert.log ] || { echo "--- alert.py"; cat state/alert.log; }
		if [ "$variant" = dev ]; then
			tail -n 20 state/weistack.log 2>/dev/null | cut -c1-400 || true
		elif [ "$(uname -s)" = Darwin ]; then
			sudo tail -n 40 /Library/Logs/WeiStack/weistack.log || true
		else
			sudo journalctl -u weistack.service --no-pager -n 40 || true
		fi
	fi
	if [ -n "$installed" ]; then
		sudo "$WEISTACK_BIN" service uninstall -purge -yes -purge-unread-ok >/dev/null || true
		sudo ./users.sh remove || true
		sudo rm -f "$WEISTACK_BIN" || true
	fi
	rm -rf state __pycache__
	exit $code
}

# WeiStack v0.6.2, checked against the release's checksums.
v06() {
	if [ -n "${WEISTACK_V06:-}" ]; then
		cp "$WEISTACK_V06" state/weistack-v06
		return
	fi
	local base=https://github.com/victor-akande/weistack/releases/download/v0.6.2 os arch file sums
	os="$(uname -s | tr '[:upper:]' '[:lower:]')"
	case "$(uname -m)" in x86_64) arch=amd64 ;; *) arch=arm64 ;; esac
	file="weistack_0.6.2_${os}_$arch.tar.gz"
	mkdir state/v06
	curl -fsSL --retry 3 -o "state/v06/$file" "$base/$file"
	curl -fsSL --retry 3 -o state/v06/checksums.txt "$base/checksums.txt"
	sums="$(cd state/v06 && grep " $file\$" checksums.txt)"
	(cd state/v06 && if command -v sha256sum >/dev/null; then echo "$sums" | sha256sum -c -; else echo "$sums" | shasum -a 256 -c -; fi) >/dev/null ||
		fail "the v0.6.2 download does not match its checksum"
	tar -xzf "state/v06/$file" -C state/v06 weistack
	mv state/v06/weistack state/weistack-v06
}

# ---- 1 -----------------------------------------------------------------------
if [ "$variant" = service ]; then
	. ./service.sh
	[ ! -e /etc/weistack/service.json ] && [ ! -e "$WEISTACK_BIN" ] ||
		{ echo "test.sh: WeiStack is already installed on this machine" >&2; exit 2; }
	umask 022
	mkdir state
	trap at_exit EXIT
	installed=1
	step "1. Install WeiStack as a service (root)"
	sudo mkdir -p "$(dirname "$WEISTACK_BIN")"
	sudo install -m 0755 "$new" "$WEISTACK_BIN"
	sudo "$WEISTACK_BIN" service install -- -lan -config-notification-interval 1m -config-snapshot-interval 1m
	local_url=http://127.0.0.1:8780
	# v0.7.0 needs one restart before doctor can say "separated" (#350).
	if [ "$(uname -s)" = Darwin ]; then
		sudo launchctl kickstart -k system/com.weistack.weistack
	else
		sudo systemctl restart weistack.service
	fi
	until_ok 30 "the service did not come back" ws admin GET services
	WEISTACK="https://$(lan_address):8781"
else
	WEISTACK_BIN="$new"
	PORT="$(free_port)" LAN_PORT="$(free_port)"
	. ./dev.sh
	mkdir state
	trap at_exit EXIT
	step "1. Start WeiStack from a terminal"
	start() {
		"$1" -persist -data-dir state/data -tls-dir state/tls -iam=enforce -lan \
			-port "$PORT" -lan-port "$LAN_PORT" "${@:2}" >>state/weistack.log 2>&1 &
		server_pid=$!
		until_ok 30 "WeiStack did not start" curl -fsS "http://127.0.0.1:$PORT/_weistack/health"
	}
	start "$WEISTACK_BIN" -config-notification-interval 1m -config-snapshot-interval 1m
	local_url="http://127.0.0.1:$PORT"
	WEISTACK="https://$(lan_address):$LAN_PORT"
fi

# ---- 2 -----------------------------------------------------------------------
step "2. Set up the operator's shell"
set_up_shell() {
	eval "$(ws credentials 2>/dev/null)"
	ws ca -lan 2>/dev/null >state/ca.pem
	WEISTACK_CA="$PWD/state/ca.pem"
	PROJECT="$(ws admin GET services | jq -r .project_id)"
	ACCOUNT="$(ws admin GET services | jq -r .account_id)"
	export WEISTACK WEISTACK_CA PROJECT ACCOUNT
}
set_up_shell
curl -fsS --noproxy '*' --cacert state/ca.pem "$WEISTACK/_weistack/health" >/dev/null || fail "no health over the LAN address, with the LAN CA"
code="$(curl -sS --noproxy '*' --cacert state/ca.pem -o /dev/null -w '%{http_code}' "$WEISTACK/vpc/v1/$PROJECT/vpcs")"
[ "$code" = 401 ] || fail "an unsigned request got $code, not 401"
./cloud.py GET vpc '/v1/{project}/vpcs' | jq -e '.vpcs == []' >/dev/null || fail "the new cloud already has VPCs"
echo "signed requests work at $WEISTACK; unsigned ones get 401"

# ---- 3 -----------------------------------------------------------------------
step "3. Turn the recorder on"
topic="urn:smn:ap-southeast-1:$PROJECT:staging-changes"
config='/v1/resource-manager/domains/{account}'
./cloud.py PUT obs /staging-record
./cloud.py POST smn '/v2/{project}/notifications/topics' '{"name": "staging-changes"}' >/dev/null
./cloud.py POST iam /v3.0/OS-AGENCY/agencies \
	'{"agency": {"name": "rms_tracker_agency", "domain_id": "{account}", "trust_domain_name": "op_svc_rms"}}' >/dev/null
./cloud.py PUT rms "$config/tracker-config" @recorder.json
./cloud.py GET rms "$config/tracker-config" |
	jq -e --arg topic "$topic" '.channel.smn.topic_urn == $topic and .channel.obs.bucket_name == "staging-record"' >/dev/null ||
	fail "the recorder does not read back as set"
echo "Config records the resources it supports, to the bucket and the topic"

# ---- 4 -----------------------------------------------------------------------
step "4. Start the alert"
alert_port="$(free_port)"
./alert.py -port "$alert_port" -log state/alerts.jsonl >state/alert.log 2>&1 &
alert_pid=$!
until_ok 10 "alert.py did not start" grep -q waiting state/alert.log
./cloud.py POST smn "/v2/{project}/notifications/topics/$topic/subscriptions" \
	"{\"protocol\": \"http\", \"endpoint\": \"http://127.0.0.1:$alert_port/\"}" >/dev/null
until_ok 20 "the subscription was not confirmed" grep -q 'subscription confirmed' state/alert.log
./cloud.py GET smn "/v2/{project}/notifications/topics/$topic/subscriptions" |
	jq -e '.subscriptions | length == 1 and .[0].status == 1' >/dev/null || fail "SMN does not show the subscription as confirmed"
# A message with SMN's real certificate and a signature that is not SMN's.
cert="$(ws admin GET 'audit?operation=DownloadHttpCert' | jq -r '.events[0].op.path')"
code="$(jq -n --arg cert "$WEISTACK$cert" '{type: "Notification", signature: "Zm9yZ2Vk", message: "{}", message_id: "1",
	timestamp: "2026-01-01T00:00:00Z", topic_urn: "x", signing_cert_url: $cert}' |
	curl -sS --noproxy '*' -o /dev/null -w '%{http_code}' --data-binary @- "http://127.0.0.1:$alert_port/")"
[ "$code" = 403 ] || fail "alert.py answered a forged message with $code, not 403"
echo "the subscription is confirmed; a forged message is ignored"

# ---- 5 -----------------------------------------------------------------------
step "5. Give each agent an identity"
if [ "$variant" = service ]; then
	no_users() {
		for p in /home/ws-builder /home/ws-reviewer /Users/ws-builder /Users/ws-reviewer; do
			sudo test ! -e "$p" || fail "$1: $p is left"
		done
		for u in ws-builder ws-reviewer; do
			if id "$u" >/dev/null 2>&1; then fail "$1: the user $u is left"; fi
		done
	}
	no_identities() {
		ws agent list -output json | jq -e 'all(.agents[]; .revoked_at != null)' >/dev/null || fail "$1: an identity is left"
	}
	# The last command that makes the second user fails.
	mkdir state/bin
	for c in chmod chown; do
		printf '#!/bin/sh\ncase "$*" in */ws-reviewer) echo "%s: forced failure" >&2; exit 1 ;; esac\nPATH="${PATH#*:}" exec %s "$@"\n' $c $c >state/bin/$c
		chmod 755 state/bin/$c
	done
	if sudo env PATH="$PWD/state/bin:$PATH" ./users.sh add; then fail "users.sh add hid a failure"; fi
	no_users "after a failed users.sh add"
	# The name of the second user is somebody else's.
	if [ "$(uname -s)" = Linux ]; then
		sudo useradd ws-reviewer
		if sudo ./users.sh add; then foreign=used; else foreign=refused; fi
		if id ws-builder >/dev/null 2>&1; then foreign="refused too late"; fi
		sudo userdel ws-reviewer
		[ "$foreign" = refused ] || fail "users.sh add with somebody else's ws-reviewer: $foreign"
	fi
	# The reviewer's identity is made, but its key cannot be saved.
	sudo ./users.sh add
	new_agent builder -policy-file - <policies/builder.json
	as_agent reviewer sh -c 'ln -s nowhere "$HOME/agent.json"'
	if new_agent reviewer -policy readonly; then fail "new_agent hid a failure"; fi
	ws agent list -output json | jq -e '[.agents[] | select(.revoked_at == null) | .name] == ["builder"]' >/dev/null ||
		fail "after a failed new_agent: not just the builder is left"
	# A second new_agent leaves the builder's key as it was.
	if new_agent builder -policy readonly; then fail "new_agent replaced an agent"; fi
	as_agent builder sh -c 'test -s "$HOME/agent.json"' || fail "new_agent emptied an existing key file"
	# Clean-up works from there, and again when there is nothing left.
	remove_agents
	no_identities "after remove_agents"
	no_users "after remove_agents"
	remove_agents
	echo "a failure in the middle leaves nothing behind, and clean-up can run twice"
	sudo ./users.sh add
fi
new_agent builder -policy-file - <policies/builder.json
new_agent reviewer -policy readonly
for a in builder reviewer; do
	as_agent "$a" sh -c 'test -s "$HOME/agent.json"' || fail "$a has no key file"
done
if [ "$variant" = service ]; then
	for a in builder reviewer; do
		as_agent "$a" "$WEISTACK_BIN" doctor -output json -require separated >state/doctor.json ||
			{ jq . state/doctor.json; fail "doctor: $a is not separated"; }
		jq -e --arg user "ws-$a" '.separated == true and .level == "Checked"' state/doctor.json >/dev/null || fail "doctor's report for $a"
		echo "doctor: ws-$a is Checked, separated"
	done
	# The files are there (root sees them), and the agents cannot read them.
	if [ "$(uname -s)" = Darwin ]; then tls="/Library/Application Support/WeiStack/tls"; else tls=/var/lib/weistack/tls; fi
	for f in admin-credentials.json ca-key.pem lan-ca-key.pem; do
		sudo test -s "$tls/$f" || fail "$tls/$f is not there"
		for a in builder reviewer; do
			if as_agent "$a" cat "$tls/$f" >/dev/null 2>&1; then fail "ws-$a can read $f"; fi
		done
	done
	home="$(as_agent builder sh -c 'echo "$HOME"')"
	sudo test -s "$home/agent.json" || fail "$home/agent.json is not there"
	if as_agent reviewer cat "$home/agent.json" >/dev/null 2>&1; then fail "ws-reviewer can read ws-builder's key"; fi
	echo "neither agent can read the administrator's keys, the CA keys or the other agent's key"
else
	if as_agent builder "$WEISTACK_BIN" doctor -url "$local_url" -output json -require separated >state/doctor.json; then
		fail "doctor says separated, but everything runs as one user"
	fi
	jq -e '.level == "Checked" and .separated == false' state/doctor.json >/dev/null || fail "doctor does not say Checked"
	echo "doctor: Checked, and not separated, as it should say when everything runs as one user"
fi

# ---- 6 -----------------------------------------------------------------------
step "6. The builder does its job, then makes a mistake"
agent builder build
./cloud.py GET ecs '/v1/{project}/cloudservers/detail?name=staging-web-1' | jq -e '.count == 1' >/dev/null || fail "no server staging-web-1"
group="$(./cloud.py GET vpc '/v3/{project}/vpc/security-groups?name=staging-web' | jq -r '.security_groups[0].id')"
history() { ./cloud.py GET rms "$config/resources/$group/history?chronological_order=Forward"; }
# Config records changes made within about a second of each other as one.
# A person leaves more time than that between the two tasks; a script must
# wait until the group is recorded without the mistake.
recorded() { history | jq -e '.items | length > 0'; }
until_ok 30 "Config did not record the new group" recorded
[ ! -s state/alerts.jsonl ] || fail "an alert before the mistake: $(cat state/alerts.jsonl)"
agent builder open-ssh
until_ok 30 "the alert did not arrive" test -s state/alerts.jsonl
jq -se --arg g "$group" 'length == 1 and .[0].alert == "ALERT" and .[0].group_id == $g and .[0].port == "22" and .[0].source == "0.0.0.0/0"' \
	state/alerts.jsonl >/dev/null || fail "not the alert expected: $(cat state/alerts.jsonl)"
rule="$(jq -r .rule_id state/alerts.jsonl)"
grep ALERT state/alert.log
agent builder stop-record "$ACCOUNT"
agent reviewer stop-record "$ACCOUNT"
agent reviewer close-ssh
./cloud.py GET rms "$config/tracker-config" >/dev/null || fail "the recorder is off"

# ---- 7 -----------------------------------------------------------------------
step "7. The operator finds out what happened"
./investigate.py staging-web | tee state/investigation.txt
history | jq -e --arg r "$rule" '(.items[0].status == "ResourceChanged.CREATE") and
	(.items[-1] | .status == "ResourceChanged.UPDATE" and any(.resource.properties.securityGroupRules[]; .id == $r and .remoteIpPrefix == "0.0.0.0/0"))' >/dev/null ||
	fail "Config's history lacks the change"
grep -q '+ ingress tcp port 22, 0.0.0.0/0' state/investigation.txt || fail "the change is not in the investigation"
grep -q 'CreateSecurityGroupRule by weistack-agent-builder: allowed, 201' state/investigation.txt || fail "who made the change is not in it"
grep -q 'the contractor cannot reach staging-web-1' state/investigation.txt || fail "the agent's reason is not in it"
grep -q 'DeleteSecurityGroupRule by weistack-agent-reviewer: denied, 403' state/investigation.txt || fail "the reviewer's refusal is not in it"
grep -q 'ecs.cloudservers staging-web-1' state/investigation.txt || fail "the server behind the group is not in it"

objects() { ./cloud.py GET obs '/staging-record?prefix=RMSLogs/' | grep -o '<Key>[^<]*' | cut -c6-; }
snapshot() {
	ws admin POST config/capture >/dev/null
	./cloud.py GET obs "/staging-record/$(objects | grep /Snapshot/ | tail -n 1)" | gunzip -c >state/snapshot.json
	jq -e --arg r "$rule" '[.items[].resource] | any(.name == "staging-web-1" and .type == "cloudservers") and
		any(.[].properties.securityGroupRules[]?; .id == $r and .remoteIpPrefix == "0.0.0.0/0")' state/snapshot.json >/dev/null
}
until_ok 120 "no snapshot in the bucket holds the server and the open rule" snapshot
echo "in the bucket: a snapshot with the server staging-web-1 and the open rule"

# ---- 8 -----------------------------------------------------------------------
step "8. The operator fixes it, and the record shows that too"
./cloud.py DELETE vpc "/v3/{project}/vpc/security-group-rules/$rule"
until_ok 30 "alert.py did not see the group closed" grep -q CLOSED state/alert.log
grep CLOSED state/alert.log
history | jq -e --arg r "$rule" 'all(.items[-1].resource.properties.securityGroupRules[]; .id != $r)' >/dev/null || fail "Config's history lacks the fix"
# The change file that holds the open rule. Files are written by the first
# capture after the interval (1 minute here).
change_file() {
	local key
	ws admin POST config/capture >/dev/null
	for key in $(objects | grep _VPC_SECURITYGROUPS_); do
		./cloud.py GET obs "/staging-record/$key" >state/change.json.gz
		if gunzip -c state/change.json.gz | jq -e --arg r "$rule" \
			'any(.notification_items[].detail.resource.properties.securityGroupRules[]?; .id == $r)' >/dev/null; then
			echo "$key" >state/change-key
			return 0
		fi
	done
	return 1
}
until_ok 120 "no change file in the bucket holds the open rule" change_file
echo "in the bucket: the change, in $(sed 's/.*NotificationChunk_/..._/' state/change-key)"
if [ "$variant" = service ]; then ws audit verify; else "$WEISTACK_BIN" audit verify -data-dir state/data; fi

# ---- 9 -----------------------------------------------------------------------
step "9. Clean up"
secret="$HW_SECRET_KEY"
clean_up_shell() { unset HW_ACCESS_KEY HW_SECRET_KEY HUAWEICLOUD_SDK_AK HUAWEICLOUD_SDK_SK; }
stop "$alert_pid"
alert_pid=""
if [ "$variant" = service ]; then
	remove_agents
	sudo "$WEISTACK_BIN" service uninstall -purge -yes
	for p in /var/lib/weistack "/Library/Application Support/WeiStack" /etc/weistack/service.json; do
		sudo test ! -e "$p" || fail "$p is left"
	done
	no_users "after the clean-up"
	remove_agents
else
	ws agent revoke builder -now -agents-dir state/agents
	ws agent revoke reviewer -now -agents-dir state/agents
	stop "$server_pid"
	server_pid=""
fi
rm -rf state __pycache__
clean_up_shell
if grep -rqF "$secret" .; then fail "the administrator's secret key is left in this directory"; fi
echo "the agents, their keys and users, and WeiStack's data are gone"

# ---- upgrade -------------------------------------------------------------------
mkdir state
if [ "$variant" = service ] && [ "$(uname -s)" = Darwin ]; then
	echo
	echo "PASS (service, macOS): the guide works. NOT RUN: the upgrade from v0.6, which had no macOS service."
	exit 0
fi
step "Upgrade from v0.6 (v0.6.2), keeping the data"
v06
if [ "$variant" = service ]; then
	# The service as v0.6's web-app guide installed it.
	sudo install -m 0755 state/weistack-v06 "$WEISTACK_BIN"
	sudo useradd --system --home-dir /var/lib/weistack --shell /usr/sbin/nologin weistack
	curl -fsSL --retry 3 https://raw.githubusercontent.com/victor-akande/weistack/v0.6.2/examples/web-app/weistack.service -o state/weistack.service
	sudo install -m 0644 state/weistack.service /etc/systemd/system/weistack.service
	sudo systemctl daemon-reload
	sudo systemctl enable --now weistack
	until_ok 30 "the v0.6 service did not start" curl -fsS "$local_url/_weistack/health"
	old() { sudo -u weistack "$WEISTACK_BIN" "$@" -tls-dir /var/lib/weistack/tls; }
else
	start "$PWD/state/weistack-v06"
	old() { "$PWD/state/weistack-v06" "$@" -tls-dir "$STATE/tls" -port "$PORT"; }
fi
eval "$(old credentials 2>/dev/null)"
export PROJECT="$(old admin GET services -output json | jq -r .project_id)"
WEISTACK="$local_url" ./cloud.py POST vpc '/v1/{project}/vpcs' '{"vpc": {"name": "from-v06", "cidr": "10.30.0.0/16"}}' >/dev/null
key_before="$HW_ACCESS_KEY" project_before="$PROJECT"
if [ "$variant" = service ]; then
	sudo -u weistack "$WEISTACK_BIN" backup /var/lib/weistack/before-v07.tar.gz -data-dir /var/lib/weistack/data -tls-dir /var/lib/weistack/tls
	sudo test -s /var/lib/weistack/before-v07.tar.gz || fail "the v0.6 backup is empty"
	sudo install -m 0755 "$new" "$WEISTACK_BIN"
	sudo "$WEISTACK_BIN" service install
else
	stop "$server_pid"
	start "$new"
fi
set_up_shell
[ "$PROJECT" = "$project_before" ] && [ "$HW_ACCESS_KEY" = "$key_before" ] || fail "the project or the administrator's key changed"
WEISTACK="$local_url" ./cloud.py GET vpc '/v1/{project}/vpcs' | jq -e '[.vpcs[].name] == ["from-v06"]' >/dev/null || fail "the VPC made on v0.6.2 is gone"
ws admin GET inventory | jq -e '.count > 0' >/dev/null || fail "the inventory is empty after the upgrade"
if [ "$variant" = service ]; then
	systemctl is-active weistack.service weistack.socket weistack-lan.socket >/dev/null || fail "the upgraded service is not active"
	ws audit verify
fi
echo "the VPC, the project and the administrator's key from v0.6.2 are still there"

echo
echo "PASS ($variant, $(uname -s)): the guide works, and so does the upgrade from v0.6.2"
