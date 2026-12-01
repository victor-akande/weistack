#!/usr/bin/env bash
# Runs the guide's workstation steps, 3 to 6 and 8, end to end, as
# README.md does them, and fails on the first step that does not do what
# the guide says. CI runs it (ci/agent-audit.yml); you can run it on the
# workstation too. Step 7 runs on the cloud machine: cloud.sh.
#
#   WEISTACK=https://192.168.1.20:8781 ADMIN_AK=... ADMIN_SK=... ./test.sh
#
# Needs terraform, python with requirements.txt, curl, jq and openssl.
# KooCLI (hcloud) is used when installed. ADMIN_AK and ADMIN_SK are the
# administrator's keys (`weistack credentials` on the cloud machine). With
# KEEP=1 the IAM setup and secrets/run.json stay, for cloud.sh and a
# second look; run step 8 by hand after.
set -euo pipefail
cd "$(dirname "$0")"
: "${WEISTACK:?}" "${ADMIN_AK:?}" "${ADMIN_SK:?}"
export TF_IN_AUTOMATION=1 TF_INPUT=0
step() { printf '\n== %s\n' "$*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }
as_admin() { (export HW_ACCESS_KEY="$ADMIN_AK" HW_SECRET_KEY="$ADMIN_SK" HTTPS_PROXY="$WEISTACK"; "$@"); }

step "3. The administrator creates the agent and the reviewer, and sets up CTS"
install -d -m 700 secrets
[ -s secrets/agent-password ] || (umask 077; echo "Agent-1$(openssl rand -hex 8)" >secrets/agent-password)
env -u HTTPS_PROXY -u https_proxy terraform -chdir=iam init >/dev/null
TF_VAR_agent_password="$(cat secrets/agent-password)" as_admin terraform -chdir=iam apply -auto-approve >/dev/null
TF_VAR_agent_password="$(cat secrets/agent-password)" as_admin terraform -chdir=iam plan -detailed-exitcode >/dev/null ||
	fail "a second plan found changes"
PROJECT="$(terraform -chdir=iam output -raw project_id)"
export PROJECT
[ -s secrets/reviewer.csv ] || fail "no access key for the reviewer"
echo "the agent (password only), the reviewer (an access key), CTS's configuration and notification"

step "4. An agent session gets temporary credentials"
. ./use.sh agent
AGENT_PASSWORD="$(cat secrets/agent-password)" agent/session.sh
jq -e '.securitytoken and .access and .secret' secrets/session.json >/dev/null || fail "no temporary credentials"

step "5. The agent works"
python agent/agent.py
AK="$(jq -r .access_key secrets/run.json)"
[ "$(jq -r .denied.status secrets/run.json)" = 403 ] || fail "the public IP was not denied"

step "6. The reviewer reconstructs the session from CTS"
. ./use.sh reviewer
python review/review.py
if command -v hcloud >/dev/null; then
	hcloud configure set --cli-agree-privacy-statement=true >/dev/null
	hcloud configure set --cli-profile=audit-reviewer --cli-mode=AKSK --cli-region="$HW_REGION_NAME" \
		--cli-access-key="$HW_ACCESS_KEY" --cli-secret-key="$HW_SECRET_KEY" --cli-project-id="$PROJECT" >/dev/null
	from="$(jq -r '.started_ms - 1000' secrets/run.json)"
	to="$(($(date +%s) * 1000 + 1000))"
	# KooCLI exits 0 on an API error too: the answer is in what it prints.
	hcloud CTS ListTraces --cli-profile=audit-reviewer --trace_type=system --access_key_id="$AK" \
		--from="$from" --to="$to" --trace_name=deleteVpc | jq -e '.traces | length == 1' >/dev/null ||
		fail "KooCLI does not find the session's deleteVpc"
	hcloud CTS ListNotifications --cli-profile=audit-reviewer --notification_type=smn \
		--notification_name=audit_vpc_deleted | jq -e '.notifications[0].operations[0].trace_names == ["deleteVpc"]' >/dev/null ||
		fail "KooCLI does not list the deleteVpc notification"
	echo "KooCLI finds the session's deleteVpc, and the notification that watches for it"
else
	echo "KooCLI not installed: skipped"
fi
# The session's credentials are spent; nothing should keep them.
rm -f secrets/session.json

if [ -n "${KEEP:-}" ]; then
	echo
	echo "PASS: steps 3 to 6 work; KEEP is set, so step 8 is left to you (session $AK)"
	exit 0
fi

step "8. Tear down"
TF_VAR_agent_password="$(cat secrets/agent-password)" as_admin terraform -chdir=iam destroy -auto-approve >/dev/null
[ -z "$(terraform -chdir=iam state list)" ] || fail "resources are left in the state"
rm -rf secrets
echo "the agent, the reviewer and the CTS settings are gone; the session's traces stay, as on Huawei Cloud"
echo
echo "PASS: the guide's steps 3 to 6 and 8 work"
