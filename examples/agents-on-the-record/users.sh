#!/usr/bin/env bash
# Makes or removes the agents' OS users, ws-builder and ws-reviewer.
#
#   sudo ./users.sh add
#   sudo ./users.sh remove
#
# Each is an ordinary user with a home of its own, no password and no
# extra group. It checks both names before it changes anything, and refuses
# a user or a home it did not make. When `add` fails, it removes what that
# run made. `remove` works from any half-finished state, and twice.
set -euo pipefail
users=(ws-builder ws-reviewer)
note="WeiStack example agent"
case "${1:-}" in add | remove) ;; *) echo "usage: sudo ./users.sh add|remove" >&2; exit 2 ;; esac
[ "$(id -u)" = 0 ] || { echo "users.sh: run it with sudo" >&2; exit 1; }
if [ "$(uname -s)" = Darwin ]; then homes=/Users; else homes=/home; fi

exists() {
	if [ $homes = /Users ]; then dscl . -read "/Users/$1" >/dev/null 2>&1; else id "$1" >/dev/null 2>&1; fi
}
ours() {
	if [ $homes = /Users ]; then
		dscl . -read "/Users/$1" RealName 2>/dev/null | grep -qF "$note"
	else
		[ "$(getent passwd "$1" | cut -d: -f5)" = "$note" ]
	fi
}

add() {
	if [ $homes = /Users ]; then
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

# The home goes first: while the user exists, a second run knows it is ours.
remove() {
	if rm -rf "$homes/${1:?}"; then
		if [ $homes = /Users ]; then dscl . -delete "/Users/$1" || true; else userdel --remove "$1" 2>/dev/null || true; fi
	fi
	if exists "$1" || [ -e "$homes/$1" ]; then
		echo "users.sh: $1 is LEFT: stop its programs, then run: sudo ./users.sh remove" >&2
		return 1
	fi
	echo "$1 removed"
}

for u in "${users[@]}"; do
	if exists "$u"; then
		ours "$u" || { echo "users.sh: this script did not make the user $u; nothing was changed" >&2; exit 1; }
	elif [ "$1" = add ] && [ -e "$homes/$u" ]; then
		echo "users.sh: $homes/$u is there without its user; nothing was changed" >&2
		exit 1
	fi
done

made=()
undo() {
	[ ${#made[@]} -gt 0 ] || return 0
	echo "users.sh: failed; removing what this run made" >&2
	for u in "${made[@]}"; do remove "$u" >&2 || true; done
}
trap undo EXIT
failed=0
for u in "${users[@]}"; do
	if [ "$1" = remove ]; then
		if exists "$u"; then remove "$u" || failed=1; else echo "$u is not there"; fi
	elif exists "$u"; then
		echo "$u exists"
	else
		made+=("$u")
		add "$u"
		echo "$u added"
	fi
done
made=()
exit $failed
