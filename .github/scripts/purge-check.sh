#!/usr/bin/env bash
# Runs `service uninstall -purge -yes` and checks that everything it
# promises to remove is gone. The list is written out here, not read from
# the service marker, so a path the marker forgets is still checked. Each
# path must exist before the purge, or its absence would prove nothing.
set -euo pipefail

bin="${WEISTACK_BIN:-/usr/local/bin/weistack}"
fail() { echo "::error::$1"; exit 1; }
exists() { sudo test -e "$1" || sudo test -L "$1"; }

case "$(uname -s)" in
Linux)
	user=weistack
	units=/etc/systemd/system
	# No log directory: on Linux the service logs to the journal.
	paths=(
		"$units/weistack.service"
		"$units/weistack.socket"
		"$units/weistack-lan.socket"
		"$units/weistack-approvals.socket"
		"$units/multi-user.target.wants/weistack.service"
		"$units/sockets.target.wants/weistack.socket"
		"$units/sockets.target.wants/weistack-lan.socket"
		"$units/sockets.target.wants/weistack-approvals.socket"
		/etc/weistack/service.json
		/var/lib/weistack
	)
	has_user() { getent passwd "$user" >/dev/null; }
	has_group() { getent group "$user" >/dev/null; }
	running() { systemctl is-active --quiet weistack.service || systemctl is-active --quiet weistack.socket || systemctl is-active --quiet weistack-lan.socket || systemctl is-active --quiet weistack-approvals.socket; }
	;;
Darwin)
	user=_weistack
	# macOS makes a private folder per user, /var/folders/xx/yyyy/0; the
	# purge removes the service user's xx/yyyy.
	user_dir=$(sudo -n -u "$user" -- /usr/bin/getconf DARWIN_USER_DIR)
	paths=(
		/Library/LaunchDaemons/com.weistack.weistack.plist
		/etc/weistack/service.json
		"/Library/Application Support/WeiStack"
		/Library/Logs/WeiStack
		"$(dirname "$user_dir")"
	)
	has_user() { dscl . -read "/Users/$user" >/dev/null 2>&1; }
	has_group() { dscl . -read "/Groups/$user" >/dev/null 2>&1; }
	running() { sudo launchctl print system/com.weistack.weistack >/dev/null 2>&1; }
	;;
*) fail "unsupported OS $(uname -s)" ;;
esac

for p in "${paths[@]}"; do exists "$p" || fail "$p is missing before the purge"; done
has_user || fail "user $user is missing before the purge"
has_group || fail "group $user is missing before the purge"
running || fail "the service is not running before the purge"

sudo "$bin" service uninstall -purge -yes

left=()
for p in "${paths[@]}"; do if exists "$p"; then left+=("$p"); fi; done
if has_user; then left+=("user $user"); fi
if has_group; then left+=("group $user"); fi
if running; then left+=("the running service"); fi
if [[ ${#left[@]} -gt 0 ]]; then
	printf 'left behind: %s\n' "${left[@]}"
	fail "the purge left ${#left[@]} thing(s) behind"
fi
exists "$bin" || fail "the purge removed the binary, which it must leave"
echo "pass: ${#paths[@]} paths, the user, the group and the service are gone"
