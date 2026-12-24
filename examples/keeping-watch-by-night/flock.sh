# Source this from examples/keeping-watch-by-night (. ./flock.sh) while
# WeiStack runs. It works in bash and zsh, needs curl and jq, and defines:
#
#   cloud METHOD SERVICE PATH [BODY]   one request to the cloud (@FILE: a file)
#   fold                               makes the network and its subnet
#   sheep NAME NUMBER                  brings in a sheep: a server
#   shepherd NAME...                   a load balancer that watches the sheep
#   flock                              counts the flock
#   stray NAME                         a sheep wanders off: its server stops
#   search NAME                        looks for it once: starts its server
CLOUD="http://127.0.0.1:${PORT:-8780}"

# Prints the answer. Fails, and prints it on stderr, if it is an error.
cloud() {
	local answer code url="$CLOUD/$2$3" method="$1"
	if [ -n "${4:-}" ]; then
		set -- -H 'Content-Type: application/json' --data-binary "$4"
	else
		set --
	fi
	answer="$(curl -sS -g --noproxy '*' -X "$method" "$@" -w ' %{http_code}' "$url")" || return 1
	code="${answer##* }"
	answer="${answer% *}"
	if [ "$code" -ge 300 ]; then
		printf '%s %s\n' "$code" "$answer" >&2
		return 1
	fi
	[ -z "$answer" ] || jq . <<<"$answer" 2>/dev/null || printf '%s\n' "$answer"
}

fold() {
	local vpc
	vpc="$(cloud POST vpc "/v1/$PROJECT/vpcs" '{"vpc": {"name": "the-fold", "cidr": "10.25.8.0/24"}}' | jq -r .vpc.id)"
	[ -n "$vpc" ] || return 1
	cloud POST vpc "/v1/$PROJECT/subnets" "{\"subnet\": {
	  \"name\": \"the-fold\", \"vpc_id\": \"$vpc\",
	  \"cidr\": \"10.25.8.0/24\", \"gateway_ip\": \"10.25.8.1\"}}" |
		jq -r '.subnet | "\(.name) is ready: \(.cidr)"'
}
# subnet FIELD: a field of the fold's subnet.
subnet() {
	cloud GET vpc "/v1/$PROJECT/subnets" | jq -r --arg f "$1" '.subnets[] | select(.name == "the-fold")[$f]'
}

sheep() {
	local image
	image="$(cloud GET ims '/v2/cloudimages?__imagetype=gold' | jq -r '[.images[] | select(.name | startswith("Ubuntu 22.04"))][0].id')"
	cloud POST ecs "/v1/$PROJECT/cloudservers" "{\"server\": {
	  \"name\": \"$1\", \"imageRef\": \"$image\", \"flavorRef\": \"s6.small.1\",
	  \"vpcid\": \"$(subnet vpc_id)\", \"root_volume\": {\"volumetype\": \"SAS\"},
	  \"nics\": [{\"subnet_id\": \"$(subnet id)\", \"ip_address\": \"10.25.8.$2\"}]}}" >/dev/null &&
		echo "$1 comes in: 10.25.8.$2"
}
# server NAME: the ID of a sheep's server.
server() {
	cloud GET ecs "/v1/$PROJECT/cloudservers/detail?name=$1" | jq -r '.servers[0].id'
}

shepherd() {
	local size lb pool name address net
	net="$(subnet neutron_subnet_id)"
	size="$(cloud GET elb "/v3/$PROJECT/elb/flavors" | jq -r '[.flavors[] | select(.type == "L7")][0].id')"
	lb="$(cloud POST elb "/v3/$PROJECT/elb/loadbalancers" "{\"loadbalancer\": {
	  \"name\": \"shepherd\", \"vpc_id\": \"$(subnet vpc_id)\", \"vip_subnet_cidr_id\": \"$net\",
	  \"availability_zone_list\": [\"ap-southeast-1a\"], \"l7_flavor_id\": \"$size\"}}" | jq -r .loadbalancer.id)"
	[ -n "$lb" ] || return 1
	pool="$(cloud POST elb "/v3/$PROJECT/elb/pools" "{\"pool\": {
	  \"name\": \"flock\", \"loadbalancer_id\": \"$lb\", \"protocol\": \"HTTP\",
	  \"lb_algorithm\": \"ROUND_ROBIN\"}}" | jq -r .pool.id)"
	cloud POST elb "/v3/$PROJECT/elb/healthmonitors" "{\"healthmonitor\": {
	  \"pool_id\": \"$pool\", \"type\": \"HTTP\", \"delay\": 5, \"timeout\": 3, \"max_retries\": 3}}" >/dev/null
	for name in "$@"; do
		address="$(cloud GET ecs "/v1/$PROJECT/cloudservers/detail?name=$name" |
			jq -r '[.servers[0].addresses[][].addr][0]')"
		cloud POST elb "/v3/$PROJECT/elb/pools/$pool/members" "{\"member\": {
		  \"name\": \"$name\", \"address\": \"$address\", \"protocol_port\": 80,
		  \"subnet_cidr_id\": \"$net\"}}" >/dev/null && echo "the shepherd watches $name"
	done
}

flock() {
	cloud GET elb "/v3/$PROJECT/elb/members" | jq -r '.members | sort_by(.address) |
	  (.[] | "\(.name)\t\(.address)\t\(.operating_status)"),
	  "\(map(select(.operating_status == "ONLINE")) | length) of \(length) are here"'
}

stray() {
	cloud POST ecs "/v1/$PROJECT/cloudservers/action" \
		"{\"os-stop\": {\"type\": \"SOFT\", \"servers\": [{\"id\": \"$(server "$1")\"}]}}" >/dev/null
}
search() {
	cloud POST ecs "/v1/$PROJECT/cloudservers/action" \
		"{\"os-start\": {\"servers\": [{\"id\": \"$(server "$1")\"}]}}" >/dev/null &&
		echo "$1 is found, and on the way home"
}

PROJECT="$(curl -sS --noproxy '*' "$CLOUD/_weistack/services" | jq -r .project_id)"
