# Source this from examples/agents-on-the-record when WeiStack runs as an
# installed service (. ./service.sh). It defines four shell functions, so
# that the guide's commands are the same with and without root:
#
#   ws ...                an operator command: weistack ... -service, with sudo
#   as_agent NAME ...     runs a command as the agent's own OS user, ws-NAME
#   new_agent NAME ...    makes the agent, and gives its key file to that user
#   agent NAME TASK ...   the agent does a task (agent.py)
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

# The key goes from WeiStack to the agent's user through a pipe: no other
# user can read it on the way.
new_agent() {
	ws agent create "$@" | as_agent "$1" sh -c 'umask 077; cat >"$HOME/agent.json"'
}

agent() {
	as_agent "$1" sh -c 'exec "$0" - "$@" -use-lan -agent-file "$HOME/agent.json"' "$PYTHON" "$@" <agent.py
}
