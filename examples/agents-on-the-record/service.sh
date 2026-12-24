# Source this from examples/agents-on-the-record when WeiStack runs as an
# installed service (. ./service.sh). It defines these shell functions, so
# that the guide's commands are the same with and without root:
#
#   ws ...                an operator command: weistack ... -service, with sudo
#   as_agent NAME ...     runs a command as the agent's own OS user, ws-NAME
#   new_agent NAME ...    makes the agent, and gives its key file to that user
#   agent NAME TASK ...   the agent does a task (agent.py)
#   remove_agents         removes both agents and their OS users
case "$(uname -s)" in
Darwin) : "${WEISTACK_BIN:=/usr/local/libexec/weistack/weistack}" ;;
*) : "${WEISTACK_BIN:=/usr/local/bin/weistack}" ;;
esac
# Every OS user must be able to run it, so not one from a virtual environment.
: "${PYTHON:=/usr/bin/python3}"
export WEISTACK_BIN PYTHON

ws() { sudo "$WEISTACK_BIN" "$@" -service; }

as_agent() {
	_user="ws-$1"
	shift
	# From /, because the agent cannot read this directory.
	(cd / && sudo -H -u "$_user" env WEISTACK_BIN="$WEISTACK_BIN" "$@")
}

# The key goes from WeiStack to the agent's user through a pipe, never a
# file another user can read. `agent create` undoes itself when it fails;
# when only saving the key fails, the new identity is revoked. A key file
# that is already there is left alone.
new_agent() {
	as_agent "$1" sh -c 'test -w "$HOME" && ! test -e "$HOME/agent.json"' ||
		{ echo "new_agent: ws-$1 is missing or already has a key; nothing was changed" >&2; return 1; }
	_key="$(ws agent create "$@")" || return 1
	if printf '%s\n' "$_key" | as_agent "$1" sh -c 'f="$HOME/agent.json"; umask 077; set -C
		: >"$f" || exit 1; cat >|"$f" || { rm -f "$f"; exit 1; }'; then
		unset _key
		return 0
	fi
	unset _key
	echo "new_agent: could not save the key of $1; revoking it" >&2
	ws agent revoke "$1" -now >&2 || echo "new_agent: the identity $1 is LEFT; run: ws agent revoke $1 -now" >&2
	return 1
}

# Works from any half-finished state, and twice.
remove_agents() {
	_left=0
	if [ -e /etc/weistack/service.json ]; then
		if _agents="$(ws agent list -output json)"; then
			for _a in builder reviewer; do
				printf '%s' "$_agents" | jq -e --arg a "$_a" 'any(.agents[]; .name == $a and .revoked_at == null)' >/dev/null || continue
				ws agent revoke "$_a" -now || _left=1
			done
		else
			_left=1
		fi
		[ $_left = 0 ] || echo "remove_agents: an identity may be LEFT; start WeiStack, then run: remove_agents" >&2
	fi
	sudo ./users.sh remove || _left=1
	return $_left
}

agent() {
	_user="ws-$1"
	shift
	# From /, because the agent cannot read this directory.
	(cd / && sudo -H -u "$_user" env WEISTACK_BIN="$WEISTACK_BIN" "$@")
}

# The key goes from WeiStack to the agent's user through a pipe: no other
# user can read it on the way.
new_agent() {
	ws agent create "$@" | as_agent "$1" sh -c 'umask 077; cat >"$HOME/agent.json"'
}

agent() {
	as_agent "$1" sh -c 'exec "$0" - "$@" -use-lan -agent-file "$HOME/agent.json"' "$PYTHON" "$@" <agent.py
}
