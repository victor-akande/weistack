#!/usr/bin/env bash
# Upgrades an installed service with its data, as docs/service.md says:
# installs OLD, stores some of everything, upgrades to NEW, goes back to OLD
# and upgrades again. Each version stores something more. After each step
# everything stored until then must be as it was, whichever version wrote it,
# the CAs the same, the audit log whole, the agent made before still at work
# and doctor content.
# Leaves NEW installed, without approval rules.
# Usage: service-upgrade-check.sh OLD NEW VERSION (programs that say
# different versions, and OLD's)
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
# sudo may keep the caller's XDG folders, which are not the agent's.
as_agent() { (cd / && sudo -u "$agent" -H env -u XDG_CONFIG_HOME -u XDG_DATA_HOME "$@"); }
version_of() { "$1" version | awk '{print $2}'; }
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
	local want running
	want=$(version_of "$1")
	running=$(curl -fsS --retry 30 --retry-delay 1 --retry-all-errors http://127.0.0.1:8780/_weistack/health | jq -r .version)
	[[ $running == "$want" ]] || fail "WeiStack $running runs, not $want"
	no_rules
}

# note STEP: writes down everything stored, and the CAs.
note() {
	client record "$work/$1.json" "$work/stored.json"
	# shellcheck disable=SC2024 # the list is this user's
	sudo shasum -a 256 "$state/tls/ca.pem" "$state/tls/ca-key.pem" "$state/tls/lan-ca.pem" "$state/tls/lan-ca-key.pem" >"$work/$1.ca"
}

# The agent's user is new and has no rights, so doctor may fail nothing.
doctor() {
	as_agent "$bin" doctor -output json -require separated >"$work/doctor.json" || true
	jq -e '.separated == true and (.checks | length) > 0 and all(.checks[]; .status != "fail")' "$work/doctor.json" >/dev/null || {
		jq -c '.checks[]? | select(.status == "fail")' "$work/doctor.json"
		fail "$1: doctor does not find the agent separated"
	}
}

# check STEP: everything is as it was just before.
last=""
check() {
	note "$1"
	client compare "$work/$last.json" "$work/$1.json"
	diff "$work/$last.ca" "$work/$1.ca" >/dev/null || fail "$1: a CA is not the one from before"
	sudo "$bin" audit verify -service
	as_agent "$bin" mcp "$name" </dev/null || fail "$1: the agent made before cannot start a session"
	as_agent env AGENT_FILE="$home/$agents/$name.json" "$python" "$home/service_client.py" call GET "/vpc/v1/{project}/vpcs" >"$work/vpcs"
	grep -q '^200 .*upgrade-on-old' "$work/vpcs" || fail "$1: the agent made before does not see the networks"
	doctor "$1"
	last=$1
	echo "pass: $1"
}

# more STAGE: the running version stores something. The next step has to keep it.
more() {
	client store "$work/stored.json" "$1"
	note "$1"
	[[ -z "$last" ]] || client compare "$work/$last.json" "$work/$1.json"
	last=$1
}

[[ "$(version_of "$old")" == "v$version" ]] || fail "the old program is not v$version"
[[ "$(version_of "$new")" != "v$version" ]] || fail "both programs say v$version"
install_service "$old" "installing $version"

# generate.sh makes one of everything on a server of OLD; its backup goes
# into the service. The rest is made on the service itself.
WEISTACK_FIXTURE_BINARY=$old WEISTACK_FIXTURE_OUT=$work/fixture WEISTACK_FIXTURE_OWNER=administrator \
	"$here/../../internal/app/testdata/upgrade/generate.sh" "$version" >/dev/null
"$old" backup "$work/fixture.tar.gz" -data-dir "$work/fixture/data"
sudo "$bin" restore - -service <"$work/fixture.tar.gz" >/dev/null
keys=$(sudo "$bin" credentials -service 2>/dev/null)

create_agent
home=$(eval echo "~$agent")
python=$(command -v python3)
sudo install -m 0644 "$here/service_client.py" "$home/service_client.py"
sudo "$bin" agent create "$name" -service -policy operator |
	as_agent sh -c 'umask 077; d="$HOME/$1"; mkdir -p "$d"; cat >"$d/$2.json"; test -s "$d/$2.json"' _ "$agents" "$name"

more on-old
[[ "$(client call GET /obs/fixture-bucket/notes/hello.txt)" == "200 written by WeiStack v$version" ]] ||
	fail "the data of generate.sh is not in the service"
doctor "before the upgrade"
sudo "$bin" audit verify -service

sudo "$bin" backup -service -out "$work/before-upgrade.tar.gz"
install_service "$new" "upgrading"
check upgraded
more on-new
# v0.8 and older do not start with the approval page's socket, so they are
# installed after an uninstall, which keeps the data.
[[ $os != linux ]] || sudo "$bin" service uninstall
install_service "$old" "going back to $version"
check back
more on-old-again
install_service "$new" "upgrading again"
check upgraded-again
echo "pass: $version's data went through an upgrade, the way back and another upgrade"
