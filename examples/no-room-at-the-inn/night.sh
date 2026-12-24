# Source this from examples/no-room-at-the-inn (. ./night.sh) while WeiStack
# runs. It makes this terminal the administrator's, and defines:
#
#   ws ...                                        weistack's own command
#   cloud [-as NAME] METHOD SERVICE PATH [BODY]   one signed request (night.py)
#   room NAME NUMBER                              takes a room at the inn
# The program is the one in this directory, unless WEISTACK_BIN names another.
: "${PYTHON:=python3}" "${PORT:=8780}"
ws() { "${WEISTACK_BIN:-$PWD/weistack}" "$@" -tls-dir state/tls -port "$PORT"; }
cloud() { "$PYTHON" night.py "$@"; }

# A room is a subnet: 32 of the 256 addresses of the network "bethlehem".
room() {
	cloud POST vpc '/v1/{project}/subnets' "{\"subnet\": {
	  \"name\": \"$1\", \"vpc_id\": \"$BETHLEHEM\",
	  \"cidr\": \"10.25.12.$(($2 * 32))/27\", \"gateway_ip\": \"10.25.12.$(($2 * 32 + 1))\"}}" |
		jq -r '.subnet | "\(.name) has a room: \(.cidr)"'
}

# The topic of step 5. night.py fills in {project}.
TOPIC='/v2/{project}/notifications/topics/urn:smn:ap-southeast-1:{project}:good-news'

eval "$(ws credentials)"
export WEISTACK="http://127.0.0.1:$PORT"
export PROJECT ACCOUNT BETHLEHEM
PROJECT="$(ws admin GET services | jq -r .project_id)"
ACCOUNT="$(ws admin GET services | jq -r .account_id)"
BETHLEHEM="$(cloud GET vpc '/v1/{project}/vpcs' | jq -r '.vpcs[] | select(.name == "bethlehem").id' || true)"
