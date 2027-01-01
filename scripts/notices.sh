#!/usr/bin/env bash
# Writes THIRD_PARTY_NOTICES: the licences of what is linked into the released
# binaries. With -check it changes nothing, and fails if the file is not
# current. It names no versions, so an update only shows here when a licence
# or the list of modules changes.
set -euo pipefail
cd "$(dirname "$0")/.."
out=THIRD_PARTY_NOTICES
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do
	CGO_ENABLED=0 GOOS="${target%/*}" GOARCH="${target#*/}" go list -deps \
		-f '{{with .Module}}{{if not .Main}}{{.Path}}{{"\t"}}{{.Dir}}{{"\t"}}{{$.Dir}}{{end}}{{end}}' ./cmd/weistack
done | sed '/^$/d' | LC_ALL=C sort -u >"$tmp/packages"

# A package can have a licence of its own, below that of its module.
while IFS=$'\t' read -r module root dir; do
	while :; do
		for f in "$dir"/*; do
			case "$(basename "$f" | tr '[:lower:]' '[:upper:]')" in
			LICENSE* | LICENCE* | COPYING* | NOTICE* | PATENTS*) [ ! -f "$f" ] || printf '%s\t%s\t%s\n' "$module" "${f#"$root"/}" "$f" ;;
			esac
		done
		[ "$dir" != "$root" ] || break
		dir="$(dirname "$dir")"
	done
done <"$tmp/packages" | LC_ALL=C sort -u >"$tmp/files"

while IFS= read -r module; do
	cut -f1 "$tmp/files" | grep -qxF "$module" || { echo "notices: $module has no licence file" >&2; exit 1; }
done < <(cut -f1 "$tmp/packages" | sort -u)

{
	echo "WeiStack contains the software below. Each part is under its own licence."
	echo "The Geist fonts of the approval page are under the SIL Open Font License."
	entry() { # NAME FILE
		printf '\n%s\n%s\n\n' "================================================================================" "$1"
		tr -d '\r' <"$2"
	}
	entry "The Go standard library and runtime: LICENSE" "$(go env GOROOT)/LICENSE"
	entry "Geist fonts: LICENSE" internal/server/page/geist-LICENSE.txt
	while IFS=$'\t' read -r module name file; do entry "$module: $name" "$file"; done <"$tmp/files"
} >"$tmp/new"

if [ "${1:-}" = -check ]; then
	cmp -s "$tmp/new" "$out" || { echo "$out is not current: run make notices" >&2; exit 1; }
else
	cat "$tmp/new" >"$out"
fi
