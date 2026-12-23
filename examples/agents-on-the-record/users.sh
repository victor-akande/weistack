#!/usr/bin/env bash
# Makes or removes the agents' OS users, ws-builder and ws-reviewer.
#
#   sudo ./users.sh add
#   sudo ./users.sh remove
#
# Each is an ordinary user with a home of its own, no password and no
# extra group. It refuses to touch a user it did not make.
set -euo pipefail
users=(ws-builder ws-reviewer)
note="WeiStack example agent"
[ "$(id -u)" = 0 ] || { echo "users.sh: run it with sudo" >&2; exit 1; }

exists() { id "$1" >/dev/null 2>&1; }
ours() {
	case "$(uname -s)" in
	Darwin) dscl . -read "/Users/$1" RealName 2>/dev/null | grep -qF "$note" ;;
	*) [ "$(getent passwd "$1" | cut -d: -f5)" = "$note" ] ;;
	esac
}

add() {
	if [ "$(uname -s)" = Darwin ]; then
		local id=5010
		while dscl . -list /Users UniqueID | awk '{print $2}' | grep -qx "$id"; do id=$((id + 1)); done
		dscl . -create "/Users/$1"
		dscl . -create "/Users/$1" RealName "$note"
		dscl . -create "/Users/$1" UserShell /bin/bash
		dscl . -create "/Users/$1" UniqueID "$id"
		dscl . -create "/Users/$1" PrimaryGroupID 20
		dscl . -create "/Users/$1" NFSHomeDirectory "/Users/$1"
		mkdir -m 700 "/Users/$1"
		chown "$id:20" "/Users/$1"
	else
		useradd --create-home --shell /bin/bash --comment "$note" "$1"
		chmod 700 "/home/$1"
	fi
}

remove() {
	if [ "$(uname -s)" = Darwin ]; then
		dscl . -delete "/Users/$1"
		rm -rf "/Users/${1:?}"
	else
		userdel --remove "$1" 2>/dev/null || ! exists "$1"
	fi
}

for u in "${users[@]}"; do
	if exists "$u" && ! ours "$u"; then
		echo "users.sh: a user $u exists that this script did not make; leaving it alone" >&2
		exit 1
	fi
	case "${1:-}" in
	add) if exists "$u"; then echo "$u exists"; else add "$u" && echo "$u added"; fi ;;
	remove) if exists "$u"; then remove "$u" && echo "$u removed"; else echo "$u is not there"; fi ;;
	*) echo "usage: sudo ./users.sh add|remove" >&2; exit 2 ;;
	esac
done
