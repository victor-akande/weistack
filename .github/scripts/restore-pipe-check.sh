#!/usr/bin/env bash
# Runs `backup - -service | restore - -service` through a live pipe on an
# installed service, then proves the restore happened. The archive is a
# copy of what the service already holds, so equal data alone would prove
# nothing: the check is that the service now serves a new data directory,
# that the old one was kept, and that the data in the new one is complete.
set -euo pipefail

bin="${WEISTACK_BIN:-/usr/local/bin/weistack}"
agent=pipe-proof
case "$(uname -s)" in
Linux) state=/var/lib/weistack; inode() { sudo stat -c '%i' "$1"; } ;;
Darwin) state="/Library/Application Support/WeiStack"; inode() { sudo stat -f '%i' "$1"; } ;;
*) echo "unsupported OS $(uname -s)" >&2; exit 1 ;;
esac

fail() { echo "::error::$1"; exit 1; }
kept() { sudo find "$state" -maxdepth 1 -name 'data.before-restore-*'; }
project() { sudo "$bin" admin GET services -service | jq -er .project_id; }

# Something only the data directory holds, made after any earlier backup.
# (Through cat: the command takes /dev/null for a terminal and refuses it.)
sudo "$bin" agent create "$agent" -service -policy readonly | cat >/dev/null
project_before=$(project)
data_before=$(inode "$state/data")
kept_before=$(kept)

sudo "$bin" backup - -service | sudo "$bin" restore - -service

data_after=$(inode "$state/data")
[[ $data_after != "$data_before" ]] || fail "the service still has the data directory it had before the restore"
new=""
while IFS= read -r dir; do
	if [[ -n $dir ]] && ! grep -Fqx -- "$dir" <<<"$kept_before"; then new=$dir; fi
done < <(kept)
[[ -n $new ]] || fail "the restore kept no data.before-restore directory"
[[ $(inode "$new") == "$data_before" ]] || fail "$new is not the data directory from before the restore"
sudo test -f "$state/review-pending.json" || fail "the restore left no review"
sudo test ! -e "$state/restore.json" || fail "the restore did not finish: restore.json is still there"

[[ $(project) == "$project_before" ]] || fail "the project ID changed"
agents=$(sudo "$bin" agent list -service)
grep -qw -- "$agent" <<<"$agents" || fail "agent $agent did not come through the pipe"
sudo "$bin" audit verify -service
sudo "$bin" agent revoke "$agent" -now -service
echo "pass: restored through a pipe into a new data directory"
