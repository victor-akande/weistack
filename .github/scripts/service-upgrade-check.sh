#!/usr/bin/env bash
# Upgrades an installed service with its data, as docs/service.md says:
# installs OLD, stores some of everything, upgrades to NEW, goes back to OLD
# and upgrades again. After each step everything stored must be as it was,
# the audit log whole, the agent made before still at work and doctor content.
# Leaves NEW installed, without approval rules.
# Usage: service-upgrade-check.sh OLD NEW VERSION (programs, and OLD's version)
set -euo pipefail

old=$1 new=$2 version=$3
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
bin="${WEISTACK_BIN:-/usr/local/bin/weistack}"
agent=wsupgrade
name=made-before
case "$(uname -s)" in
Linux) os=linux; state=/var/lib/weistack; owner=(); agents=.config/weistack/agents ;;
Darwin) os=darwin; state="/Library/Application Support/WeiStack"; owner=(-o root -g wheel); agents="Library/Application Support/weistack/agents" ;;
*) echo "unsupported OS $(uname -s)" >&2; exit 1 ;;
esac
# shellcheck source=.github/scripts/agent-user.sh
source "$here/agent-user.sh"

work=$(mktemp -d)
trap 'remove_agent; sudo rm -rf "$work"' EXIT

fail() { echo "::error::$1"; exit 1; }
# The administrator's keys stay out of the environment of everything else.
client() { (eval "$keys" && exec python3 "$here/service_client.py" "$@"); }
as_agent() { (cd / && sudo -u "$agent" -H "$@"); }
no_rules() {
	local p
	for p in "$state/tls/authority" "$state/tls/authority.created" /etc/weistack/approvals.json /etc/systemd/system/weistack.service.d; do
		sudo test ! -e "$p" || fail "$p is there, and nobody used approval rules"
	done
}

# The documented upgrade, and the way back: put the program in place and
# install again.
install_service() {
	echo "== $2"
	sudo install ${owner[@]+"${owner[@]}"} -m 0755 "$1" "$bin"
	sudo "$bin" service install -- -lan
	curl -fsS --retry 30 --retry-delay 1 --retry-all-errors http://127.0.0.1:8780/_weistack/health >/dev/null
	no_rules
}

# doctor's failing checks, one on a line.
doctor_fails() {
	as_agent "$bin" doctor -output json >"$1.json" || true
	jq -r '.checks[] | select(.status == "fail") | .id' "$1.json" | sort >"$1"
	jq -e '(.checks | length) > 0' "$1.json" >/dev/null || fail "doctor gave no checks"
}

# check STEP: everything is as it was before the first upgrade.
check() {
	client record "$work/$1.json" "$work/stored.json"
	client compare "$work/before.json" "$work/$1.json"
	sudo "$bin" audit verify -service
	as_agent "$bin" mcp "$name" </dev/null || fail "$1: the agent made before cannot start a session"
	as_agent env AGENT_FILE="$home/$agents/$name.json" "$python" "$home/service_client.py" call GET "/vpc/v1/{project}/vpcs" >"$work/vpcs"
	grep -q '^200 .*upgrade-one' "$work/vpcs" || fail "$1: the agent made before does not see the networks"
	doctor_fails "$work/$1.doctor"
	comm -13 "$work/before.doctor" "$work/$1.doctor" >"$work/worse"
	[[ ! -s "$work/worse" ]] || { cat "$work/worse"; fail "$1: doctor has new errors"; }
	echo "pass: $1"
}

install_service "$old" "installing $version"

# generate.sh makes one of everything on a server of OLD; its backup goes
# into the service. The rest is made on the service itself.
WEISTACK_FIXTURE_BINARY=$old WEISTACK_FIXTURE_OUT=$work/fixture \
	"$here/../../internal/app/testdata/upgrade/generate.sh" "$version" >/dev/null
"$old" backup "$work/fixture.tar.gz" -data-dir "$work/fixture/data"
sudo "$bin" restore - -service <"$work/fixture.tar.gz" >/dev/null
keys=$(sudo "$bin" credentials -service 2>/dev/null)
client store "$work/stored.json"

create_agent
home=$(eval echo "~$agent")
python=$(command -v python3)
sudo install -m 0644 "$here/service_client.py" "$home/service_client.py"
sudo "$bin" agent create "$name" -service -policy operator |
	as_agent sh -c 'umask 077; d="$HOME/$1"; mkdir -p "$d"; cat >"$d/$2.json"; test -s "$d/$2.json"' _ "$agents" "$name"

client record "$work/before.json" "$work/stored.json"
doctor_fails "$work/before.doctor"
sudo "$bin" audit verify -service

sudo "$bin" backup -service -out "$work/before-upgrade.tar.gz"
install_service "$new" "upgrading"
check upgraded
install_service "$old" "going back to $version"
check back
install_service "$new" "upgrading again"
check upgraded-again

# The objects of generate.sh have no known owner until they are adopted.
sudo "$bin" obs adopt fixture-bucket -service
[[ "$(client call GET /obs/fixture-bucket/notes/hello.txt)" == "200 written by WeiStack v$version" ]] ||
	fail "the object made by generate.sh does not have its bytes"
echo "pass: $version's data went through an upgrade, the way back and another upgrade"
