# shellcheck shell=bash disable=SC2016
# Run this in your terminal, from examples/approve-before-delete:
#
#   . ./use.sh terminal      WeiStack runs in another terminal
#   . ./use.sh service       WeiStack is installed as a service (part 2)
#
# It defines these commands, the same for both. It works in bash and zsh.
# use.ps1 is the same for Windows PowerShell.
#
#   ws ...           WeiStack's own command, as its administrator (you)
#   tf ...           terraform, with the administrator's keys
#   new_agent        makes the agent's identity, and gives it its key file
#   agent "TASK"     gives the task to a real AI agent, Claude Code
#   databases        lists the databases that WeiStack has
#   trail            what the agent did, from WeiStack's audit log
#   ws_as_agent ...  WeiStack's own command, with the agent's key, not yours
#   as_agent ...     (service only) runs a command as the agent's own user
#
# The administrator's keys never stay in your shell and never go to a file.

# An alias with one of these names would change the definitions below.
unalias ws tf new_agent agent databases trail ws_as_agent as_agent start_claude 2>/dev/null || true
case "${1:-}" in
service)
	if [ "$(uname -s)" = Darwin ]; then
		WEISTACK_BIN=/usr/local/libexec/weistack/weistack
	else
		WEISTACK_BIN=/usr/local/bin/weistack
	fi
	WEISTACK_PORT=8780

	ws() { sudo "$WEISTACK_BIN" "$@" -service; }

	# From /, because the agent's user may not be able to open this folder.
	# XDG_CONFIG_HOME, which some sudo setups pass on, would name yours.
	as_agent() { (cd / && sudo -H -u agent-builder env -u XDG_CONFIG_HOME WEISTACK_BIN="$WEISTACK_BIN" "$@"); }

	# The key goes through a pipe into a file that only the agent's user can
	# read. If it cannot be saved, the new agent is revoked again.
	new_agent() {
		as_agent sh -c 'test -w "$HOME" && ! test -e "$HOME/agent.json"' ||
			{ echo "new_agent: the user agent-builder is missing or already has a key; nothing was changed" >&2; return 1; }
		_key="$(ws agent create builder -policy-file - <policy.json)" || return 1
		if printf '%s\n' "$_key" | as_agent sh -c 'umask 077; cat >"$HOME/agent.json"'; then
			unset _key
			return 0
		fi
		unset _key
		echo "new_agent: could not save the key; revoking the agent" >&2
		ws agent revoke builder -now >&2
		return 1
	}

	# The agent's user has no administrator's keys, so this finds none.
	ws_as_agent() { as_agent "$WEISTACK_BIN" "$@"; }

	start_claude() {
		as_agent env SETTINGS="$(cat agent-settings.json)" sh -c '
			umask 077
			mkdir -p "$HOME/desk" && cd "$HOME/desk" || exit
			printf "{\"mcpServers\": {\"weistack\": {\"command\": \"%s\", \"args\": [\"mcp\", \"builder\", \"-agent-file\", \"%s/agent.json\"]}}}\n" \
				"$WEISTACK_BIN" "$HOME" >../mcp.json
			printf "%s\n" "$SETTINGS" >../settings.json
			exec "$HOME/.local/bin/claude" "$@"' claude "$@"
	}
	;;
terminal)
	WEISTACK_BIN="$PWD/weistack"
	: "${WEISTACK_PORT:=8780}"

	ws() { "$WEISTACK_BIN" "$@" -tls-dir state/tls -data-dir state/data -port "$WEISTACK_PORT"; }
	new_agent() { ws agent create builder -policy-file policy.json -out state/agent.json; }
	ws_as_agent() (
		WEISTACK_ADMIN_ACCESS_KEY="$(jq -r .access_key state/agent.json)"
		WEISTACK_ADMIN_SECRET_KEY="$(jq -r .secret_key state/agent.json)"
		export WEISTACK_ADMIN_ACCESS_KEY WEISTACK_ADMIN_SECRET_KEY
		"$WEISTACK_BIN" "$@" -port "$WEISTACK_PORT"
	)
	start_claude() (
		command -v claude >/dev/null || { echo "agent: install Claude Code first" >&2; exit 1; }
		mkdir -p state/desk
		jq -n --arg bin "$WEISTACK_BIN" --arg key "$PWD/state/agent.json" \
			'{mcpServers: {weistack: {command: $bin, args: ["mcp", "builder", "-agent-file", $key]}}}' >state/mcp.json || exit
		cp agent-settings.json state/settings.json || exit
		cd state/desk && claude "$@"
	)
	;;
*)
	echo "usage: . ./use.sh terminal|service" >&2
	false
	;;
esac && {
	# One session, in an empty folder. --tools= takes away the shell and the
	# files, so WeiStack's tools are all the agent has. --setting-sources=
	# and --strict-mcp-config keep your own settings and MCP servers out.
	# agent-settings.json keeps out files that the task names as @file, what
	# Claude Code remembers about you, and the state of your git folder.
	# The task goes in on standard input: as an argument, a task that begins
	# with - or has quotes in it could turn into options.
	agent() {
		[ $# = 1 ] || { echo 'usage: agent "TASK"' >&2; return 2; }
		printf '%s\n' "$1" | start_claude -p --model sonnet --mcp-config ../mcp.json --strict-mcp-config --settings ../settings.json \
			--tools= --allowedTools mcp__weistack --setting-sources= --no-session-persistence
	}

	databases() {
		ws admin GET 'inventory?type=rds.instances' |
			jq -r 'if .count == 0 then "no databases" else .resources[] | "\(.name)  created \(.created[11:19])" end'
	}
	trail() { ws audit tail -n 1000 -output json | jq -rf trail.jq; }

	# Requests to *.myhuaweicloud.com go to WeiStack, whose certificates are
	# signed by its own CA. Only `init` talks to the internet: it downloads.
	tf() (
		if [ "${1:-}" != init ]; then
			if ! ws ca >state/ca.pem 2>state/tf-error || ! _keys="$(ws credentials 2>state/tf-error)"; then
				cat state/tf-error >&2
				echo "tf: no keys: have you started WeiStack, and are you in examples/approve-before-delete?" >&2
				exit 1
			fi
			# Your own cloud settings, such as HW_PROJECT_ID, stay out of it.
			for _name in $(env | sed -n 's/^\(HW_[A-Za-z0-9_]*\)=.*/\1/p; s/^\(HUAWEICLOUD_[A-Za-z0-9_]*\)=.*/\1/p'); do
				unset "$_name"
			done
			eval "$_keys"
			export HTTPS_PROXY="http://127.0.0.1:$WEISTACK_PORT" https_proxy="http://127.0.0.1:$WEISTACK_PORT"
			unset NO_PROXY no_proxy
			if [ "$(uname -s)" = Darwin ]; then
				# On macOS the provider reads only the keychain, so it does not
				# check the certificate. Its requests stay on this machine.
				export HW_INSECURE=true
			else
				export SSL_CERT_FILE="$PWD/state/ca.pem"
			fi
		fi
		command terraform -chdir=infra "$@"
	)
	export WEISTACK_BIN WEISTACK_PORT
	echo "ready: ws, tf, new_agent, agent, databases and trail"
}
