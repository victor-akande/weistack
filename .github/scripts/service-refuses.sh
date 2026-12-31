#!/usr/bin/env bash
# Runs a command that starts the installed service, and checks that the
# service refuses to run: it never answers, and it says TEXT in its log.
# Usage: service-refuses.sh TEXT COMMAND [ARGUMENT...]
set -euo pipefail

text="$1"
shift
fail() { echo "::error::$1"; exit 1; }
health() { curl -fsS -m 1 http://127.0.0.1:8780/_weistack/health >/dev/null 2>&1; }

# Only what is logged from now on counts.
case "$(uname -s)" in
Linux)
	cursor="$(sudo journalctl -n 1 --show-cursor --no-pager | sed -n 's/^-- cursor: //p')"
	test -n "$cursor" || fail "the journal has no cursor"
	new_log() { sudo journalctl -u weistack.service --after-cursor "$cursor" --no-pager; }
	;;
Darwin)
	log=/Library/Logs/WeiStack/weistack.log
	size="$(sudo stat -f %z "$log")"
	new_log() { sudo tail -c "+$((size + 1))" "$log"; }
	;;
*)
	fail "unsupported system $(uname -s)"
	;;
esac

"$@" || echo "exit $? (the service does not start, so the command may fail)"

# Longer than the pause before the next start: 2 s with systemd, 10 s with
# launchd.
end=$((SECONDS + 15))
while [ "$SECONDS" -lt "$end" ]; do
	if health; then
		new_log || true
		fail "the service answers, and must not"
	fi
	sleep 0.2
done

out="$(new_log)"
printf '%s\n' "$out" | tail -n 20
grep -qF -- "$text" <<<"$out" || fail "the service does not say: $text"
