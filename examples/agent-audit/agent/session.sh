#!/usr/bin/env bash
# Step 4: start an agent session. Signs in as audit-agent with its password,
# trades the token for temporary credentials that expire in 15 minutes,
# and writes them to secrets/session.json, the only credentials the agent
# is given. Prints the session's access key ID: CTS finds every request of
# the session by it (step 6).
#
#   AGENT_PASSWORD=... PROJECT=... agent/session.sh
#
# Needs curl and jq, and HTTPS_PROXY pointing at WeiStack (use.sh sets it).
set -euo pipefail
cd "$(dirname "$0")/.."
: "${AGENT_PASSWORD:?}" "${PROJECT:?}"
region="${HW_REGION_NAME:-ap-southeast-1}"
iam="https://iam.$region.myhuaweicloud.com"

# The token stays in this script: it would let its holder mint more
# sessions, so the agent never sees it.
token="$(jq -n --arg pw "$AGENT_PASSWORD" --arg p "$PROJECT" '{auth: {
  identity: {methods: ["password"], password: {user: {name: "audit-agent", password: $pw, domain: {name: "weistack"}}}},
  scope: {project: {id: $p}}}}' |
	curl -sS --fail-with-body -D - -o /dev/null "$iam/v3/auth/tokens" -H 'Content-Type: application/json' -d @- |
	tr -d '\r' | sed -n 's/^[Xx]-[Ss]ubject-[Tt]oken: //p')"
[ -n "$token" ] || { echo "session.sh: audit-agent could not sign in" >&2; exit 1; }

install -d -m 700 secrets
(umask 077; curl -sS --fail-with-body "$iam/v3.0/OS-CREDENTIAL/securitytokens" \
	-H 'Content-Type: application/json' -H "X-Auth-Token: $token" \
	-d '{"auth": {"identity": {"methods": ["token"], "token": {"duration_seconds": 900}}}}' |
	jq --arg p "$PROJECT" --arg started "$(date -u +%s)000" \
		'.credential + {project_id: $p, started_ms: ($started | tonumber)}' >secrets/session.json)
jq -r '"session \(.access), expires \(.expires_at)"' secrets/session.json
