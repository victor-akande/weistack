# shellcheck shell=bash disable=SC2016
# Run this in your terminal, from examples/approve-before-delete:
#
#   . ./use.sh service       WeiStack is installed as a service
#   . ./use.sh terminal      WeiStack runs in another terminal, without sudo
#
# It defines these commands, the same for both. It works in bash and zsh.
#
#   ws ...        WeiStack's own command, as its administrator (you)
#   tf ...        terraform, with the administrator's keys
#   new_agent     makes the agent, and gives it its key file
#   agent TASK    the agent does a task: look, restart, delete, approve ID
#   as_agent ...  (service only) runs a command as the agent's own user
#
# The administrator's keys never stay in your shell and never go to a file.

# An alias with one of these names would change the definitions below.
unalias ws tf new_agent agent as_agent 2>/dev/null || true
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

	agent() { as_agent sh -c 'exec /usr/bin/python3 - "$HOME/agent.json" "$@"' agent "$@" <agent.py; }
	;;
terminal)
	WEISTACK_BIN="$PWD/weistack"
	: "${WEISTACK_PORT:=8780}"

	ws() { "$WEISTACK_BIN" "$@" -tls-dir state/tls -data-dir state/data -port "$WEISTACK_PORT"; }
	new_agent() { ws agent create builder -policy-file policy.json -out state/agent.json; }
	agent() { WEISTACK_BIN="$WEISTACK_BIN" python3 agent.py state/agent.json "$@"; }
	;;
*)
	echo "usage: . ./use.sh service|terminal" >&2
	false
	;;
esac && {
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
	echo "ready: ws, tf, new_agent and agent"
}
