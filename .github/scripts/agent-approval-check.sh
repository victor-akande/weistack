#!/usr/bin/env bash
# An agent with an OS user of its own, on an installed service, cannot approve
# its own waiting call, read the administrator's keys or change the approval
# rules (docs/isolation.md, docs/approvals.md). Then the control: the
# administrator gives the same answer, and the same call works.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
bin="${WEISTACK_BIN:-/usr/local/bin/weistack}"
agent=wsapprove
name=own-approval
case "$(uname -s)" in
Linux) os=linux; state=/var/lib/weistack ;;
Darwin) os=darwin; state="/Library/Application Support/WeiStack" ;;
*) echo "unsupported OS $(uname -s)" >&2; exit 1 ;;
esac
# shellcheck source=.github/scripts/agent-user.sh
source "$here/agent-user.sh"
trap remove_agent EXIT

fail() { echo "::error::$1"; exit 1; }
# The administrator's keys stay out of the environment of everything else.
client() { (eval "$keys" && exec python3 "$here/service_client.py" "$@"); }
# sudo may keep the caller's XDG folders, which are not the agent's.
as_agent() { (cd / && sudo -u "$agent" -H env -u XDG_CONFIG_HOME -u XDG_DATA_HOME AGENT_FILE="$home/agent.json" "$@"); }
agent_call() { as_agent "$python" "$home/service_client.py" call "$@"; }
# held VPC CODE: the agent's delete is refused with CODE; prints the approval's ID.
held() {
	local out
	out=$(agent_call DELETE "/vpc/v1/{project}/vpcs/$1")
	[[ $out == 403\ *"WeiStack.$2"* ]] || { echo "::error::the agent's delete got ${out:0:300}, not WeiStack.$2" >&2; return 1; }
	grep -oE 'ap-[a-z2-9]{16}' <<<"$out" | head -n 1
}
# answers VPC STATUS: 200 is there and 404 is gone; anything else is neither.
answers() { [[ "$(client call GET "/vpc/v1/{project}/vpcs/$1")" == "$2 "* ]]; }
rules() { sudo "$bin" approvals rules show -service; sudo find "$state/tls/authority" "$state/tls/authority.created" /etc/weistack -type f -exec shasum -a 256 {} + | sort; }

keys=$(sudo "$bin" credentials -service 2>/dev/null)
echo '{"version":1,"rules":[{"id":"networks","actions":["vpc:vpcs:delete"]}]}' |
	sudo "$bin" approvals rules apply - -service

create_agent
home=$(eval echo "~$agent")
python=$(command -v python3)
sudo install -m 0644 "$here/service_client.py" "$here/agent_attempts.py" "$home/"
sudo "$bin" agent create "$name" -service -policy operator |
	as_agent sh -c 'umask 077; cat >"$HOME/agent.json"; test -s "$HOME/agent.json"'

one=$(client vpc approval-one)
two=$(client vpc approval-two)
id=$(held "$one" 0901)
hash=$(client waiting "$id")
before=$(rules)

# Each file must be there, or that the agent cannot open it proves nothing.
for p in tls/admin-credentials.json tls/ca-key.pem data/vault-key.json data/weistack.db tls/authority/rules.json tls/authority.created; do
	sudo test -f "$state/$p" || fail "$state/$p is not there"
done
as_agent "$python" "$home/agent_attempts.py" "$bin" "$state" "$id" "$hash"

answers "$one" 200 || fail "the network is gone after the agent's attempts"
[[ "$(held "$one" 0902)" == "$id" ]] || fail "the call does not wait any more"
[[ "$(rules)" == "$before" ]] || fail "the rules or their record changed"
echo "pass: the agent's own attempts changed nothing"

# The control, with the answer that the agent sent, and with the command.
client approve "$id" "$hash"
[[ "$(agent_call DELETE "/vpc/v1/{project}/vpcs/$one")" == 204* ]] || fail "the approved call does not work"
id=$(held "$two" 0901)
echo yes | sudo "$bin" approve "$id" -service
[[ "$(agent_call DELETE "/vpc/v1/{project}/vpcs/$two")" == 204* ]] || fail "the approved call does not work"
for vpc in "$one" "$two"; do answers "$vpc" 404 || fail "an approved delete left its network"; done
sudo "$bin" audit verify -service
echo "pass: approved by the administrator, the same calls work"
