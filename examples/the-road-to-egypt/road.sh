# Source this from examples/the-road-to-egypt (. ./road.sh) while WeiStack
# runs. It works in bash and zsh, makes this terminal the administrator's,
# and defines:
#
#   ws ...                                    weistack's own command
#   cloud REGION METHOD SERVICE PATH [BODY]   one signed request (road.py)
#   house NAME REGION                         a house: a key, and a bucket it locks
#   see NAME                                  prints the record kept in a house
#   keep NAME                                 puts what it reads into a house
#   key NAME                                  the ID of a house's key
# The program is the one in this directory, unless WEISTACK_BIN names another.
: "${PYTHON:=python3}" "${PORT:=8780}"
ws() { "${WEISTACK_BIN:-$PWD/weistack}" "$@" -tls-dir state/tls -port "$PORT"; }
cloud() { "$PYTHON" road.py "$@"; }

# Egypt is in one region, Bethlehem and Nazareth are in the other.
region() { if [ "$1" = egypt ]; then echo af-north-1; else echo ap-southeast-1; fi; }

house() {
	local id
	id="$(cloud "$2" POST kms '/v1.0/{project}/kms/create-key' "{\"key_alias\": \"$1\"}" | jq -r .key_info.key_id)"
	[ -n "$id" ] || return 1
	cloud "$2" PUT obs "/house-in-$1" -key "$id" && echo "the house in $1 is ready: $2, key $id"
}
see() { cloud "$(region "$1")" GET obs "/house-in-$1/child.json"; }
keep() { cloud "$(region "$1")" PUT obs "/house-in-$1/child.json" @-; }
# A house's bucket knows its key: the last part of <region>:<account>:key/<id>.
key() { cloud "$(region "$1")" HEAD obs "/house-in-$1/child.json" | sed -n 's|.*:key/||p'; }

eval "$(ws credentials)"
export WEISTACK="http://127.0.0.1:$PORT"
