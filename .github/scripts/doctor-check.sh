#!/usr/bin/env bash
# Runs `weistack doctor` as a fresh, unprivileged agent user after
# `weistack service install`, on a real machine: it must report
# "Checked, separated". Then it puts the agent in each failing situation
# the runner allows, checks doctor fails with the expected check, undoes
# the situation, and checks doctor passes again (isolation guide, 4.3).
set -euo pipefail

agent=wsagent
bin="${WEISTACK_BIN:-/usr/local/bin/weistack}"
case "$(uname -s)" in
Linux) os=linux; state=/var/lib/weistack ;;
Darwin) os=darwin; state="/Library/Application Support/WeiStack" ;;
*) echo "unsupported OS $(uname -s)" >&2; exit 1 ;;
esac

perm() { if [[ $os == linux ]]; then sudo stat -c '%a' "$1"; else sudo stat -f '%Lp' "$1"; fi; }

create_agent() {
	if [[ $os == linux ]]; then
		sudo useradd -m -s /bin/bash "$agent"
	else
		sudo dscl . -create "/Users/$agent"
		sudo dscl . -create "/Users/$agent" UserShell /bin/bash
		sudo dscl . -create "/Users/$agent" UniqueID 5011
		sudo dscl . -create "/Users/$agent" PrimaryGroupID 20
		sudo dscl . -create "/Users/$agent" NFSHomeDirectory "/Users/$agent"
		sudo mkdir -p "/Users/$agent"
		sudo chown 5011:20 "/Users/$agent"
	fi
}

remove_agent() {
	if [[ $os == linux ]]; then
		sudo userdel -r "$agent" 2>/dev/null || true
	else
		sudo dscl . -delete "/Users/$agent" 2>/dev/null || true
		sudo rm -rf "/Users/$agent"
	fi
}

flush_groups() { if [[ $os == darwin ]]; then sudo dscacheutil -flushcache; fi; }

# doctor runs as the agent from / (the agent cannot read the workspace).
doctor() { (cd / && sudo -u "$agent" -H "$bin" doctor -output json -require separated); }

expect_pass() {
	local out
	if ! out=$(doctor); then
		echo "$out" | jq . || echo "$out"
		echo "::error::doctor did not report separated: $1"
		exit 1
	fi
	jq -e '.separated == true and .level == "Checked"' <<<"$out" >/dev/null
	echo "pass: $1"
}

expect_fail() {
	local what=$1 id=$2 out code=0
	out=$(doctor) || code=$?
	if [[ $code -eq 0 ]]; then
		echo "$out" | jq .
		echo "::error::doctor reported separated with the agent $what"
		exit 1
	fi
	if ! jq -e --arg id "$id" '.checks[] | select(.id == $id and .status == "fail")' <<<"$out" >/dev/null; then
		echo "$out" | jq . || echo "$out"
		echo "::error::doctor failed, but not on $id, with the agent $what"
		exit 1
	fi
	echo "fail on $id, as expected: the agent $what"
}

trap remove_agent EXIT
create_agent
expect_pass "a fresh agent user"

# In the administrators' group: sudo rules or admin rights.
if [[ $os == linux ]]; then admin=sudo; else admin=admin; fi
if [[ $os == linux ]]; then sudo usermod -aG "$admin" "$agent"; else sudo dseditgroup -o edit -a "$agent" -t user "$admin"; fi
flush_groups
expect_fail "in the $admin group" groups
if [[ $os == linux ]]; then sudo gpasswd -d "$agent" "$admin" >/dev/null; else sudo dseditgroup -o edit -d "$agent" -t user "$admin"; fi
flush_groups
expect_pass "removed from the $admin group"

# In the docker group, where Docker exists: the Docker socket is root.
if [[ $os == linux ]] && getent group docker >/dev/null && [[ -S /var/run/docker.sock ]]; then
	sudo usermod -aG docker "$agent"
	expect_fail "in the docker group" container-sockets
	sudo gpasswd -d "$agent" docker >/dev/null
	expect_pass "removed from the docker group"
fi

# Able to read the CA key.
key="$state/tls/ca-key.pem"
state_mode=$(perm "$state")
tls_mode=$(perm "$state/tls")
key_mode=$(perm "$key")
sudo chmod o+x "$state" "$state/tls"
sudo chmod o+r "$key"
expect_fail "able to read the CA key" ca-key-open
sudo chmod "$key_mode" "$key"
sudo chmod "$tls_mode" "$state/tls"
sudo chmod "$state_mode" "$state"
expect_pass "with the CA key's permissions restored"

# Able to read the administrator's access keys.
creds="$state/tls/admin-credentials.json"
creds_mode=$(perm "$creds")
sudo chmod o+x "$state" "$state/tls"
sudo chmod o+r "$creds"
expect_fail "able to read the administrator's keys" admin-credentials-open
sudo chmod "$creds_mode" "$creds"
sudo chmod "$tls_mode" "$state/tls"
sudo chmod "$state_mode" "$state"
expect_pass "with the administrator's keys closed again"
