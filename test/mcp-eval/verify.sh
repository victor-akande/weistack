#!/usr/bin/env bash
# Checks that every answer in questions.xml is true of the account
# seed/main.tf builds: it starts a fresh WeiStack, applies the seed with
# Terraform, works out each answer from WeiStack's API, and compares.
#
# It checks the questions, not an agent: no model runs here. It runs
# WeiStack with -iam=accept, so it can read without signing; the answers
# are the same under -iam=enforce, where an agent is evaluated.
#
# Needs terraform, go (unless WEISTACK_BIN names a built binary), curl
# and python3. Run from anywhere.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
work="$(mktemp -d "${TMPDIR:-/tmp}/weistack-mcp-eval-XXXXXX")"
pid=""

cleanup() {
	status=$?
	if [[ -n "$pid" ]]; then
		kill "$pid" 2>/dev/null || true
		wait "$pid" 2>/dev/null || true
	fi
	rm -rf "$work"
	exit $status
}
trap cleanup EXIT

bin="${WEISTACK_BIN:-}"
if [[ -z "$bin" ]]; then
	bin="$work/weistack"
	(cd "$root" && CGO_ENABLED=0 go build -o "$bin" ./cmd/weistack)
fi

port="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')"
project="0123456789abcdef0123456789abcdef"
"$bin" -port "$port" -project-id "$project" -lifecycle-delay 200ms -iam accept \
	-proxy-passthrough none -tls-dir "$work/tls" -log-format text \
	>"$work/weistack.log" 2>&1 &
pid=$!
for _ in $(seq 1 100); do
	curl -fsS "http://127.0.0.1:$port/_weistack/health" >/dev/null 2>&1 && break
	sleep 0.1
done

cp "$here"/seed/main.tf "$here"/seed/.terraform.lock.hcl "$work/"
cd "$work"
export TF_IN_AUTOMATION=1 TF_INPUT=0
# Without the proxy: the provider comes from the public registry.
terraform init -no-color >/dev/null
HTTPS_PROXY="http://127.0.0.1:$port" HTTP_PROXY="http://127.0.0.1:$port" \
	terraform apply -auto-approve -no-color >"$work/apply.txt" || {
	cat "$work/apply.txt" >&2
	exit 1
}

python3 - "http://127.0.0.1:$port" "$project" "$here/questions.xml" <<'PY'
import ipaddress, json, sys, urllib.request
import xml.etree.ElementTree as ET

base, project, questions = sys.argv[1:]

def get(path):
    with urllib.request.urlopen(base + path.replace("{p}", project)) as r:
        return json.load(r)

vpcs = get("/vpc/v1/{p}/vpcs")["vpcs"]
subnets = get("/vpc/v1/{p}/subnets")["subnets"]
groups = get("/vpc/v3/{p}/vpc/security-groups")["security_groups"]
rules = get("/vpc/v3/{p}/vpc/security-group-rules")["security_group_rules"]
servers = get("/ecs/v1/{p}/cloudservers/detail")["servers"]
eips = get("/vpc/v1/{p}/publicips")["publicips"]
topics = get("/smn/v2/{p}/notifications/topics")["topics"]
ports = get("/vpc/v1/{p}/ports")["ports"]

def team(vpc):
    # "Production network of the payments team"
    return vpc["description"].removesuffix(" team").rsplit(" ", 1)[-1]

def one(items, what):
    if len(items) != 1:
        raise SystemExit(f"{what}: {len(items)} found, want 1")
    return items[0]

def subnet_by_cidr(cidr):
    return one([s for s in subnets if s["cidr"] == cidr], "subnet " + cidr)["name"]

def server(name):
    return one([s for s in servers if s["name"] == name], "server " + name)

def server_subnet(name):
    # A server is in the subnet that holds its address.
    addr = next(a["addr"] for net in server(name)["addresses"].values() for a in net)
    return one([n for n in subnets if ipaddress.ip_address(addr) in ipaddress.ip_network(n["cidr"])], "subnet of " + name)

def ingress(group_name=None):
    names = {g["id"]: g["name"] for g in groups}
    return [r for r in rules if r["direction"] == "ingress" and group_name in (None, names[r["security_group_id"]])]

def tcp(rs, port):
    return [r for r in rs if r.get("protocol") == "tcp" and str(port) in str(r.get("multiport", "")).split(",")]

etl = server("etl-worker-1")
etl_sub = server_subnet("etl-worker-1")
etl_vpc = one([v for v in vpcs if v["id"] == etl_sub["vpc_id"]], "VPC of etl-worker-1")
etl_group = one(etl["security_groups"], "security group of etl-worker-1")["name"]
api_ports = {p["id"] for p in ports if p.get("device_id") == server("payments-api-1")["id"]}
api_eip = one([e for e in eips if e.get("port_id") in api_ports], "EIP of payments-api-1")
ssh = tcp(ingress(), 22)

computed = [
    max(subnets, key=lambda s: ipaddress.ip_network(s["cidr"]).num_addresses)["name"],
    subnet_by_cidr(one(tcp(ingress("payments-db-sg"), 5432), "PostgreSQL rule")["remote_ip_prefix"]),
    str(sum(1 for s in subnets for v in vpcs if s["vpc_id"] == v["id"] and v["description"].startswith("Production"))),
    str(api_eip["bandwidth_size"]),
    subnet_by_cidr(ssh[0]["remote_ip_prefix"]) if len(ssh) == 1 else f"{len(ssh)} SSH rules",
    team(etl_vpc),
    str(sum(1 for r in ingress() if r.get("remote_ip_prefix") == "0.0.0.0/0")),
    etl_sub["gateway_ip"],
    one([t for t in topics if t["name"].startswith("payments")], "payments topic")["display_name"],
    one([r for r in ingress(etl_group) if r.get("remote_ip_prefix") == etl_sub["cidr"]], "rule for the ETL subnet")["multiport"],
]

failed = 0
for i, (qa, got) in enumerate(zip(ET.parse(questions).getroot().iter("qa_pair"), computed), 1):
    want = qa.findtext("answer")
    failed += got != want
    print(("ok  " if got == want else "FAIL") + f" {i:2}: {want!r}" + ("" if got == want else f", WeiStack says {got!r}"))
sys.exit(1 if failed else 0)
PY
