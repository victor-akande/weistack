#!/usr/bin/env bash
# Runs the Terraform scenario in main.tf against a fresh WeiStack:
#
#   apply  -> every resource is created and reaches its final state
#   plan   -> no changes: every read matches what was written
#   destroy-> everything is deleted and the emulator is empty again
#
# Terraform reaches WeiStack only through HTTPS_PROXY, with passthrough
# off, so a request for anything WeiStack does not emulate fails instead
# of reaching the real cloud.
#
# With WEISTACK_TF_IAM=enforce the emulator runs with -iam=enforce and
# Terraform signs with the administrator's keys, which it gets as a user
# would, from `weistack credentials`; the scenario's IAM 5.0 user, signing
# with its own key, must then be denied what its policy does not allow.
#
# Needs terraform, go (unless WEISTACK_BIN names a built binary), curl
# and python3. Run from anywhere: make test-terraform.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
work="$(mktemp -d "${TMPDIR:-/tmp}/weistack-tf-XXXXXX")"
pid=""
smn_pid=""

cleanup() {
	status=$?
	if [[ -n "$smn_pid" ]]; then
		kill "$smn_pid" 2>/dev/null || true
		wait "$smn_pid" 2>/dev/null || true
	fi
	if [[ -n "$pid" ]]; then
		kill "$pid" 2>/dev/null || true
		wait "$pid" 2>/dev/null || true
	fi
	if [[ $status -ne 0 && -f "$work/weistack.log" ]]; then
		echo "--- emulator log (warnings and errors) ---" >&2
		grep -E 'level=(WARN|ERROR)' "$work/weistack.log" | tail -n 50 >&2 || true
	fi
	rm -rf "$work"
	exit $status
}
trap cleanup EXIT

step() { printf '\n==> %s\n' "$*"; }

bin="${WEISTACK_BIN:-}"
if [[ -z "$bin" ]]; then
	step "Building WeiStack"
	bin="$work/weistack"
	(cd "$root" && CGO_ENABLED=0 go build -o "$bin" ./cmd/weistack)
fi

iam="${WEISTACK_TF_IAM:-accept}"
port="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')"
project="0123456789abcdef0123456789abcdef"
admin="http://127.0.0.1:$port/_weistack"

step "Starting WeiStack on port $port (-iam=$iam)"
"$bin" -port "$port" -project-id "$project" -lifecycle-delay 200ms -iam "$iam" \
	-proxy-passthrough none -tls-dir "$work/tls" -log-format text \
	>"$work/weistack.log" 2>&1 &
pid=$!
for _ in $(seq 1 100); do
	curl -fsS "$admin/health" >/dev/null 2>&1 && break
	sleep 0.1
done
curl -fsS "$admin/health" >/dev/null

# The module is copied so that .terraform and the state stay out of the
# repository. The lock file pins the provider's checksums.
cp "$here"/*.tf "$here/.terraform.lock.hcl" "$work/"
mkdir "$work/assume"
cp "$here"/assume/*.tf "$here/.terraform.lock.hcl" "$work/assume/"
mkdir "$work/restricted"
cp "$here"/restricted/*.tf "$here/.terraform.lock.hcl" "$work/restricted/"
mkdir "$work/cts"
cp "$here"/cts/*.tf "$here/.terraform.lock.hcl" "$work/cts/"
cd "$work"
export TF_IN_AUTOMATION=1 TF_INPUT=0 TF_VAR_project_id="$project"
# The admin API is called with `weistack admin`, which signs as the
# administrator, as -iam=enforce requires.
admin_api() { "$bin" admin "$@" -port "$port" -tls-dir "$work/tls"; }
TF_VAR_account_id="$(admin_api GET services | python3 -c 'import json, sys; print(json.load(sys.stdin)["account_id"])')"
export TF_VAR_account_id
# A second account, which the scenario's agencies delegate to.
partner="$(admin_api POST accounts '{"name":"tf-partner"}')"
partner_field() { python3 -c 'import json, sys; d = json.load(sys.stdin); print(d[sys.argv[1]][sys.argv[2]])' "$1" "$2" <<<"$partner"; }
TF_VAR_partner_id="$(partner_field account id)" TF_VAR_partner_name="$(partner_field account name)"
export TF_VAR_partner_id TF_VAR_partner_name
partner_ak="$(partner_field credentials access_key)" partner_sk="$(partner_field credentials secret_key)"
# Fresh passwords per run, for the RDS root user and the IAM user. Each
# has the four character kinds RDS requires: an upper-case letter, a
# symbol, a digit, and lower-case hex.
fresh_secret() { python3 -c 'import secrets; print("Ws-1" + secrets.token_hex(8))'; }
TF_VAR_db_password="$(fresh_secret)"
TF_VAR_iam_password="$(fresh_secret)"
TF_VAR_csms_secret_text="$(fresh_secret)"
TF_VAR_csms_binary_payload="$(fresh_secret)"
export TF_VAR_db_password TF_VAR_iam_password TF_VAR_csms_secret_text TF_VAR_csms_binary_payload
# Ephemeral self-signed certificate for ELB HTTPS listener (never committed).
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
	-keyout "$work/elb.key" -out "$work/elb.crt" \
	-subj "/CN=tf-elb.example.com" >/dev/null 2>&1
TF_VAR_elb_certificate="$(cat "$work/elb.crt")"
TF_VAR_elb_private_key="$(cat "$work/elb.key")"
export TF_VAR_elb_certificate TF_VAR_elb_private_key
# Ephemeral SSH key pair for KPS/Nova import (never committed).
ssh-keygen -t ed25519 -N "" -f "$work/tf_imported" >/dev/null
TF_VAR_kps_public_key="$(cat "$work/tf_imported.pub")"
export TF_VAR_kps_public_key
if [[ $iam == enforce ]]; then
	# Exports HW_ACCESS_KEY and HW_SECRET_KEY, among others.
	eval "$("$bin" credentials -tls-dir "$work/tls" 2>/dev/null)"
	export TF_VAR_access_key="$HW_ACCESS_KEY" TF_VAR_secret_key="$HW_SECRET_KEY"
fi

step "terraform init"
# Without the proxy: the provider comes from the public registry.
terraform init -no-color >/dev/null
terraform -chdir=assume init -no-color >/dev/null
terraform -chdir=restricted init -no-color >/dev/null
terraform -chdir=cts init -no-color >/dev/null

# From here on every request goes through WeiStack.
export HTTPS_PROXY="http://127.0.0.1:$port" HTTP_PROXY="http://127.0.0.1:$port"

step "Starting SMN loopback receiver"
python3 - "$work/smn_receiver.url" "$work/smn_received.jsonl" >"$work/smn_receiver.log" 2>&1 <<'PY' &
import http.server, json, sys, threading, urllib.request

url_file, log_file = sys.argv[1], sys.argv[2]
lock = threading.Lock()
confirmed = threading.Event()
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/wait-confirmed":
            ok = confirmed.wait(10)
            self.send_response(200 if ok else 504)
            self.end_headers()
            return
        self.send_response(404)
        self.end_headers()

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        msg = json.loads(body.decode("utf-8"))
        with lock:
            with open(log_file, "a", encoding="utf-8") as f:
                f.write(json.dumps(msg) + "\n")
        self.send_response(200)
        self.end_headers()
        if msg.get("type") == "SubscriptionConfirmation":
            sub_url = msg.get("subscribe_url", "")
            def confirm():
                with opener.open(sub_url, timeout=5) as resp:
                    if resp.status == 200:
                        confirmed.set()
            threading.Thread(target=confirm, daemon=True).start()

    def log_message(self, fmt, *args):
        pass

srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
with open(url_file + ".tmp", "w", encoding="utf-8") as f:
    f.write(f"http://127.0.0.1:{srv.server_address[1]}")
import os
os.replace(url_file + ".tmp", url_file)
srv.serve_forever()
PY
smn_pid=$!
for _ in $(seq 1 50); do
	[[ -f "$work/smn_receiver.url" ]] && break
	sleep 0.1
done
TF_VAR_smn_receiver_url="$(cat "$work/smn_receiver.url")"
export TF_VAR_smn_receiver_url

step "terraform apply"
terraform apply -auto-approve -no-color

step "Checking the outputs"
outputs="$(terraform output -json)"
echo "$outputs"
python3 - "$outputs" <<'PY'
import json, sys
out = {k: v["value"] for k, v in json.loads(sys.argv[1]).items()}
want = {"server_status": "ACTIVE", "rds_status": "ACTIVE",
        "bucket_domain": "tf-assets-bucket.obs.ap-southeast-1.myhuaweicloud.com",
        "vpc_tags": {"vpc": {"env": "tf", "owner": "weistack"},
                     "subnet": {"env": "tf", "owner": "weistack"},
                     "secgroup": {"env": "tf", "owner": "weistack"}},
        "ims_image_tags": {"env": "tf", "owner": "weistack"},
        "kms": {"key_state": "2", "rotation": True, "data_key_chars": 128, "grant_creator": True},
        "eip": {"attached_port_match": True, "eips_count": 2,
                "shared_bw_type": "WHOLE", "shared_bw_size": 5, "shared_bw_eips": 1,
                "edge_status": "ACTIVE", "edge_has_public_ip": True},
        "iam": {"v5_policy_type": "custom", "access_key_status": "active",
                "v5_policy_version": "v1", "v5_key_status": "active"},
        "nat": {"public_gw_status": "ACTIVE", "public_snat_status": "ACTIVE",
                "public_dnat_status": "ACTIVE", "private_gw_status": "ACTIVE",
                "transit_subnet_status": "ACTIVE", "transit_ip_snat_status": "ACTIVE",
                "transit_ip_dnat_status": "ACTIVE", "private_dnat_type": "COMPUTE",
                "public_gateways_count": 1, "snat_rules_count": 1,
                "dnat_rules_count": 1, "private_gateways_count": 1,
                "gateway_specs_count": 4, "private_snat_assoc_count": 1},
        "elb": {"lb_name": "tf-elb", "member_status": "ONLINE",
                "flavors_l4_count": 2, "flavors_l7_count": 2,
                "loadbalancers_cnt": 1, "listeners_cnt": 1,
                "pools_cnt": 1, "l7rule_value": "/api",
                "cert_domain": "tf-elb.example.com"},
        "evs": {"attached_status": "in-use", "encrypted_status": "available",
                "snapshot_status": "available", "web_volumes_count": 3,
                "snapshots_count": 1, "has_azs": True, "volume_types_count": 7},
        "kps": {"generated_name": "tf-kps-generated", "generated_managed": False,
                "imported_name": "tf-kps-imported", "kms_managed": True,
                "nova_name": "tf-nova-keypair", "keypairs_count": 4,
                "web_key_pair": "tf-kps-generated"},
        "csms": {"text_status": "ENABLED", "text_default_key": True,
                 "text_latest_version": "v1", "binary_status": "ENABLED",
                 "binary_kms_match": True, "stage_name": "deployed",
                 "stage_version_id": "v1", "secrets_count": 2,
                 "read_version": "v1", "version_text_match": True},
        "smn": {"main_name": "tf-smn-main", "main_display_name": "TF Main Topic",
                "main_introduction": "Initial topic introduction",
                "main_tags": {"env": "dev", "team": "platform"},
                "minimal_name": "tf-smn-minimal", "template_protocol": "default",
                "template_tag_names": ["service", "message"],
                "topics_count": 1, "topics_match": True,
                "http_sub_protocol": "http",
                "http_sub_endpoint": "http://127.0.0.1:9/hook",
                "http_sub_remark": "Initial http sub",
                "http_sub_status": 0,
                "email_sub_protocol": "email",
                "email_sub_endpoint": "alerts@example.com",
                "email_sub_status": 0},
        "quotas": {"vpc_quota": 150, "vpc_used": 3,
                   "elb_lb_quota": 50, "elb_listener_quota": 100,
                   "evs_volumes_limit": -1, "evs_volumes_used": 5,
                   "evs_gigabytes_limit": 42790, "evs_gigabytes_used": 120,
                   "evs_snapshots_limit": 10, "evs_snapshots_used": 1,
                   "ecs_instances_quota": 20, "ecs_instances_used": 2,
                   "ims_image_quota": 20, "ims_image_used": 1,
                   "rds_instance_quota": 20, "rds_instance_used": 1,
                   "iam_project_quota": 10, "iam_project_used": 1}}
bad = {k: out.get(k) for k, v in want.items() if out.get(k) != v}
if not out.get("server_ip", "").startswith("192.168.1."):
    bad["server_ip"] = out.get("server_ip")
smn_pub = out.get("smn_publish") or {}
if not smn_pub.get("plain_message_id") or not smn_pub.get("structured_message_id"):
    bad["smn_publish"] = smn_pub
if bad:
    sys.exit(f"unexpected outputs: {bad}")
PY

step "Checking SMN loopback deliveries"
python3 - "$outputs" "$work/smn_received.jsonl" <<'PY'
import json, sys, time
out = {k: v["value"] for k, v in json.loads(sys.argv[1]).items()}
pub = out["smn_publish"]
log_file = sys.argv[2]
want = {
    pub["plain_message_id"]: "Hello from Terraform",
    pub["structured_message_id"]: "HTTP structured message",
}
deadline = time.monotonic() + 10.0
seen_confirm = False
seen_msgs = {}
while time.monotonic() < deadline:
    try:
        with open(log_file, encoding="utf-8") as f:
            for line in f:
                msg = json.loads(line)
                if msg.get("type") == "SubscriptionConfirmation":
                    seen_confirm = True
                elif msg.get("type") == "Notification":
                    seen_msgs[msg.get("message_id")] = msg.get("message")
    except FileNotFoundError:
        pass
    if seen_confirm and all(seen_msgs.get(mid) == text for mid, text in want.items()):
        print("SMN confirmation and both notifications arrived.")
        sys.exit(0)
    time.sleep(0.1)
sys.exit(f"missing SMN deliveries: confirm={seen_confirm} want={want} got={seen_msgs}")
PY

step "Config: a VPC change reaches the recorder's topic"
# The recorder (rms.tf) watches VPCs. Renaming the watched VPC, then
# running a capture, must send Huawei's ResourceChanged notification for
# it to the loopback receiver. The new name stays for later plans.
export TF_VAR_rms_vpc_name="tf-rms-watched-2"
terraform apply -auto-approve -no-color >"$work/rms_apply.txt" 2>&1 || {
	cat "$work/rms_apply.txt"
	exit 1
}
admin_api POST config/capture >/dev/null
python3 - "$(terraform output -json rms)" "$work/smn_received.jsonl" <<'PY'
import json, sys, time
rms = json.loads(sys.argv[1])
if rms["agency_name"] != "rms_tracker_agency" or rms["bucket"] != "tf-rms-archive" or not rms["region"] or not rms["project_id"]:
    sys.exit(f"recorder read back as {rms}")
deadline = time.monotonic() + 10.0
seen = []
while time.monotonic() < deadline:
    seen = []
    with open(sys.argv[2], encoding="utf-8") as f:
        for line in f:
            msg = json.loads(line)
            if msg.get("type") != "Notification":
                continue
            try:
                body = json.loads(msg.get("message", ""))
            except ValueError:
                continue
            if body.get("notification_type") == "ResourceChanged":
                d = body["detail"]
                seen.append((d["resource_id"], d["event_type"], d["resource"]["name"]))
    if (rms["vpc_id"], "UPDATE", "tf-rms-watched-2") in seen:
        print("Config sent the VPC's change to the topic.")
        sys.exit(0)
    time.sleep(0.1)
sys.exit(f"no ResourceChanged for the renamed VPC; got {seen}")
PY

step "Assuming the agencies from the partner account"
# Classic IAM's securitytokens and STS's AssumeAgency, with the
# provider's assume_role; the credentials' security token then goes with
# every request.
TF_VAR_partner_access_key="$partner_ak" TF_VAR_partner_secret_key="$partner_sk" \
	terraform -chdir=assume apply -auto-approve -no-color >"$work/assume.txt" 2>&1 || {
	cat "$work/assume.txt"
	exit 1
}
terraform -chdir=assume output -json vpcs | python3 -c '
import json, sys
vpcs = json.load(sys.stdin)
if vpcs != {"classic": 3, "sts": 3}:
    sys.exit(f"the assumed agencies see these VPCs: {vpcs}")
print("Both agencies read the VPCs.")'

step "Signing as the restricted IAM 5.0 user"
# tf-ops's identity policy allows OBS and VPC reads, and creating volumes
# only when they are encrypted with the scenario's KMS key.
TF_VAR_kms_key_id="$(terraform output -raw ops_kms_key)"
export TF_VAR_kms_key_id
ops_key="$(terraform output -json ops_key)"
ops_field() { python3 -c 'import json, sys; print(json.load(sys.stdin)[sys.argv[1]])' "$1" <<<"$ops_key"; }
restricted() {
	TF_VAR_access_key="$(ops_field access_key)" TF_VAR_secret_key="$(ops_field secret_key)" \
		terraform -chdir=restricted "$@" -auto-approve -no-color >"$work/restricted.txt" 2>&1
}
restricted apply || {
	cat "$work/restricted.txt"
	exit 1
}
vpcs="$(terraform -chdir=restricted output -raw vpcs)"
if [[ $vpcs != 3 ]]; then
	echo "tf-ops sees $vpcs VPCs, not the scenario's 3" >&2
	exit 1
fi
echo "tf-ops reads the VPCs and creates an encrypted volume."
if [[ $iam == enforce ]]; then
	# What the policy does not allow is denied, with the action named.
	denied() {
		local var="$1" action="$2"
		if restricted apply -var "$var=true"; then
			echo "tf-ops was allowed $action" >&2
			exit 1
		fi
		if ! grep -q "Policy doesn't allow $action to be performed" "$work/restricted.txt"; then
			cat "$work/restricted.txt"
			echo "tf-ops's $action failed, but not with a denial" >&2
			exit 1
		fi
		echo "tf-ops is denied $action."
	}
	denied create_vpc vpc:vpcs:create
	denied read_ecs ecs:cloudServers:listServersDetails
	denied create_plain_volume evs:volumes:create
fi
restricted destroy || {
	cat "$work/restricted.txt"
	exit 1
}

step "terraform plan (must show no changes)"
set +e
terraform plan -detailed-exitcode -no-color >"$work/plan.txt" 2>&1
plan=$?
set -e
if [[ $plan -ne 0 ]]; then
	cat "$work/plan.txt"
	echo "plan exited $plan: the second plan must find no changes" >&2
	exit 1
fi
echo "No changes."

step "Expanding EVS volume (evs_size=30)"
terraform apply -auto-approve -no-color -var evs_size=30

step "terraform plan after expand (must show no changes)"
set +e
terraform plan -detailed-exitcode -no-color -var evs_size=30 >"$work/plan_expand.txt" 2>&1
plan=$?
set -e
if [[ $plan -ne 0 ]]; then
	cat "$work/plan_expand.txt"
	echo "plan exited $plan: the post-expand plan must find no changes" >&2
	exit 1
fi
echo "No changes."

step "Updating CSMS secret (csms_secret_text)"
TF_VAR_csms_secret_text="$(fresh_secret)"
export TF_VAR_csms_secret_text
terraform apply -auto-approve -no-color -var evs_size=30
terraform output -json csms | python3 -c '
import json, sys
csms = json.load(sys.stdin)
if (csms.get("text_latest_version") != "v2"
        or csms.get("read_version") != "v2"
        or csms.get("stage_version_id") != "v1"
        or not csms.get("version_text_match")):
    sys.exit(f"unexpected CSMS outputs after secret_text update: {csms}")
print("CSMS secret updated to v2.")'

step "terraform plan after CSMS update (must show no changes)"
set +e
terraform plan -detailed-exitcode -no-color -var evs_size=30 >"$work/plan_csms.txt" 2>&1
plan=$?
set -e
if [[ $plan -ne 0 ]]; then
	cat "$work/plan_csms.txt"
	echo "plan exited $plan: the post-CSMS-update plan must find no changes" >&2
	exit 1
fi
echo "No changes."

step "Updating SMN topic and subscription (smn_introduction, smn_env_tag, smn_sub_remark)"
TF_VAR_smn_introduction="Updated topic introduction"
TF_VAR_smn_env_tag="prod"
TF_VAR_smn_sub_remark="Updated http sub"
export TF_VAR_smn_introduction TF_VAR_smn_env_tag TF_VAR_smn_sub_remark
terraform apply -auto-approve -no-color -var evs_size=30
terraform output -json smn | python3 -c '
import json, sys
smn = json.load(sys.stdin)
if (smn.get("main_introduction") != "Updated topic introduction"
        or smn.get("main_tags") != {"env": "prod", "team": "platform"}
        or smn.get("http_sub_remark") != "Updated http sub"):
    sys.exit(f"unexpected SMN outputs after update: {smn}")
print("SMN topic introduction, tags, and subscription remark updated.")'

step "terraform plan after SMN update (must show no changes)"
set +e
terraform plan -detailed-exitcode -no-color -var evs_size=30 >"$work/plan_smn.txt" 2>&1
plan=$?
set -e
if [[ $plan -ne 0 ]]; then
	cat "$work/plan_smn.txt"
	echo "plan exited $plan: the post-SMN-update plan must find no changes" >&2
	exit 1
fi
echo "No changes."

step "Updating VPC, subnet and security group tags (vpc_env_tag)"
TF_VAR_vpc_env_tag="staging"
export TF_VAR_vpc_env_tag
terraform apply -auto-approve -no-color -var evs_size=30
terraform output -json vpc_tags | python3 -c '
import json, sys
tags = json.load(sys.stdin)
want = {"env": "staging", "owner": "weistack"}
if tags != {"vpc": want, "subnet": want, "secgroup": want}:
    sys.exit(f"unexpected VPC tags after update: {tags}")
print("VPC, subnet and security group tags updated.")'

step "terraform plan after VPC tag update (must show no changes)"
set +e
terraform plan -detailed-exitcode -no-color -var evs_size=30 >"$work/plan_vpc_tags.txt" 2>&1
plan=$?
set -e
if [[ $plan -ne 0 ]]; then
	cat "$work/plan_vpc_tags.txt"
	echo "plan exited $plan: the post-VPC-tag-update plan must find no changes" >&2
	exit 1
fi
echo "No changes."

step "terraform destroy"
terraform destroy -auto-approve -no-color -var evs_size=30

# CTS (cts/main.tf): two passes over the project's one system tracker.
cts() { terraform -chdir=cts "$@" -no-color >"$work/cts.txt" 2>&1 || { cat "$work/cts.txt"; exit 1; }; }
cts_no_changes() {
	set +e
	terraform -chdir=cts plan -detailed-exitcode -no-color "$@" >"$work/cts_plan.txt" 2>&1
	local plan=$?
	set -e
	if [[ $plan -ne 0 ]]; then
		cat "$work/cts_plan.txt"
		echo "CTS plan exited $plan: it must find no changes" >&2
		exit 1
	fi
}
cts_outputs() {
	terraform -chdir=cts output -json cts | python3 -c '
import json, sys
out = json.load(sys.stdin)
want = {"system_status": "enabled", "system_lts": "system-trace", "data_status": "enabled",
        "data_topic": "tf-cts-objects", "notification_on": "enabled"}
if out != want:
    sys.exit(f"unexpected CTS outputs: {out}")'
}

step "CTS, pass 1: apply, plan, import, destroy (the system tracker stays, disabled)"
cts apply -auto-approve
cts_outputs
cts_no_changes
for addr in huaweicloud_cts_tracker.system huaweicloud_cts_data_tracker.objects huaweicloud_cts_notification.changes; do
	cts state rm "$addr"
done
cts import huaweicloud_cts_tracker.system system
cts import huaweicloud_cts_data_tracker.objects tf-cts-objects
cts import huaweicloud_cts_notification.changes tf_cts_changes
cts_no_changes
cts destroy -auto-approve
admin_api GET state | python3 -c '
import json, sys
state = json.load(sys.stdin)["resources"]
trackers = [r["data"] for scope, recs in state.items() if scope.endswith("/cts.tracker") for r in recs]
if [(k["type"], k["status"]) for k in trackers] != [("system", "disabled")]:
    sys.exit(f"after pass 1 the trackers are {trackers}")'
echo "The system tracker is kept, disabled."

step "CTS, pass 2: delete_tracker and tags: apply, plan, destroy (the system tracker goes)"
cts apply -auto-approve -var delete_tracker=true -var with_tags=true
cts_outputs
cts_no_changes -var delete_tracker=true -var with_tags=true
cts destroy -auto-approve -var delete_tracker=true -var with_tags=true

step "Checking that nothing is left"
unset HTTPS_PROXY HTTP_PROXY
admin_api GET state | python3 -c '
import json, sys
state = json.load(sys.stdin)["resources"]
def records(kind):
    return [r["data"] for scope, recs in state.items() if scope.endswith("/" + kind) for r in recs]
# Job history, the seeded public images, KMS keys (pending deletion, as
# in the cloud), the partner account, the
# projects, root users and built-in admin groups of both accounts, and
# the project default security group with its rules outlive the
# scenario, as in the real cloud. Every other IAM record (groups, keys,
# roles, grants, policies, attachments) must be gone.
# CTS's configuration is a setting, and the system tracker's visibility
# windows outlive it, as its historical traces do; so does the history
# that Config recorded.
kept = ("job", "ims.image", "kms.key", "iam.account", "iam.project", "iam.user", "iam.group", "vpc.secgroup", "vpc.secgroup-rule",
        "cts.configuration", "cts.visibility",
        # What Config recorded stays readable after the recorder is
        # deleted, until its retention ends.
        "rms.state", "rms.history", "rms.tombstone", "rms.delivery")
left = {scope: len(recs) for scope, recs in state.items()
        if recs and not scope.endswith(kept)}
users = [u["name"] for u in records("iam.user") if not u.get("root")]
if users:
    left["IAM users"] = users
private_images = [img["name"] for img in records("ims.image") if img.get("visibility") != "public"]
if private_images:
    left["IMS private images"] = private_images
user_groups = [g["name"] for g in records("iam.group") if g["name"] != "admin"]
if user_groups:
    left["IAM user groups"] = user_groups
groups = {g["id"]: g["name"] for g in records("vpc.secgroup")}
if any(name != "default" for name in groups.values()):
    left["security groups"] = sorted(groups.values())
orphans = [r["id"] for r in records("vpc.secgroup-rule") if r.get("security_group_id") not in groups]
if orphans:
    left["rules of deleted groups"] = orphans
for kind in ("kps.keypair", "kps.task", "kps.failed_task", "csms.secret", "csms.version", "smn.topic", "smn.template", "smn.subscription", "smn.delivery"):
    if records(kind):
        left[kind] = len(records(kind))
if left:
    sys.exit(f"resources left after destroy: {left}")
'
echo "Nothing left."

step "Terraform scenario passed"
