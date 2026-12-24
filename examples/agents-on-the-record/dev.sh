# Source this from examples/agents-on-the-record when WeiStack runs from a
# terminal, with no root (. ./dev.sh). It defines the same functions as
# service.sh. Everything runs as you, so nothing keeps an agent away from
# WeiStack's files: use it to follow the story, not to run real agents.
: "${WEISTACK_BIN:=$(command -v weistack)}"
: "${PYTHON:=python3}"
: "${PORT:=8780}" "${LAN_PORT:=8781}"
STATE="$PWD/state"
export WEISTACK_BIN PYTHON

# An operator command takes the flags the server was started with.
ws() { "$WEISTACK_BIN" "$@" -tls-dir "$STATE/tls" -port "$PORT" -lan -lan-port "$LAN_PORT"; }

as_agent() {
	_home="$STATE/agents/$1"
	shift
	(cd / && env HOME="$_home" WEISTACK_BIN="$WEISTACK_BIN" "$@")
}

new_agent() {
	(umask 077 && mkdir -p "$STATE/agents/$1")
	ws agent create "$@" -out "$STATE/agents/$1/agent.json"
}

agent() {
	as_agent "$1" sh -c 'exec "$0" - "$@" -use-lan -agent-file "$HOME/agent.json"' "$PYTHON" "$@" <agent.py
}
