#!/usr/bin/env bash
# Makes or removes the agent's own user on this computer, agent-builder.
#
#   sudo ./user.sh add
#   sudo ./user.sh remove
#
# It is an ordinary user with a home of its own, no password and no extra
# group. The script refuses a user or a home that it did not make. `remove`
# works from any half-finished state, and twice.
set -euo pipefail
user=agent-builder
note="WeiStack example approve-before-delete"
case "${1:-}" in add | remove) ;; *) echo "usage: sudo ./user.sh add|remove" >&2; exit 2 ;; esac
[ "$(id -u)" = 0 ] || { echo "user.sh: run it with sudo" >&2; exit 1; }
if [ "$(uname -s)" = Darwin ]; then home=/Users/$user; else home=/home/$user; fi

exists() { id "$user" >/dev/null 2>&1; }
ours() {
	if [ "$(uname -s)" = Darwin ]; then
		dscl . -read "/Users/$user" RealName 2>/dev/null | grep -qF "$note"
	else
		[ "$(getent passwd "$user" | cut -d: -f5)" = "$note" ]
	fi
}
add() {
	if [ "$(uname -s)" = Darwin ]; then
		local id=5010
		while dscl . -list /Users UniqueID | awk '{print $2}' | grep -qx "$id"; do id=$((id + 1)); done
		dscl . -create "/Users/$user"
		dscl . -create "/Users/$user" RealName "$note"
		dscl . -create "/Users/$user" UserShell /bin/bash
		dscl . -create "/Users/$user" UniqueID "$id"
		dscl . -create "/Users/$user" PrimaryGroupID 20
		dscl . -create "/Users/$user" NFSHomeDirectory "$home"
		mkdir -m 700 "$home"
		chown "$id:20" "$home"
	else
		useradd --create-home --shell /bin/bash --comment "$note" "$user"
		chmod 700 "$home"
	fi
}
# The home goes first: while the user exists, a second run knows it is ours.
remove() {
	rm -rf "$home"
	if [ "$(uname -s)" = Darwin ]; then dscl . -delete "/Users/$user" || true; else userdel "$user" || true; fi
	if exists || [ -e "$home" ]; then
		echo "user.sh: $user is LEFT: stop its programs, then run: sudo ./user.sh remove" >&2
		return 1
	fi
}

if exists; then
	ours || { echo "user.sh: this script did not make the user $user; nothing was changed" >&2; exit 1; }
	if [ "$1" = add ]; then echo "$user exists"; else remove && echo "$user removed"; fi
elif [ -e "$home" ]; then
	echo "user.sh: $home is there without its user; nothing was changed" >&2
	exit 1
elif [ "$1" = add ]; then
	trap 'echo "user.sh: failed; removing what this run made" >&2; remove || true' ERR
	set -E
	add
	echo "$user added"
else
	echo "$user is not there"
fi
