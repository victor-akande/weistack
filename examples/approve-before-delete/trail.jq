# Turns WeiStack's audit log into a short list: every call of the agent that
# changes something, each attempt to look at an approval that was refused,
# and what became of each approval. use.ps1 does the same in PowerShell.
def short: sub("^weistack-agent-"; "the agent ");
def approval_in_path: capture("approvals/(?<id>ap-[a-z2-9]+)").id;
def who: .actor.agency_name // .actor.user_name // .actor.principal_urn // "somebody unknown" | sub(".*:user:"; "");
# The passkey is in the record of the use too, but the agent used it.
def who_decided: if .approval.passkey_label and .op.operation != "approval.used" then "the passkey \(.approval.passkey_label) of \(.approval.passkey_user)" else who | short end;
(.time[11:19]) as $at
| if .approval then
    select(.op.operation == "approval.approved" or .op.operation == "approval.denied" or .op.operation == "approval.used")
    | "\($at)  \(.approval.id)  \(.op.operation | sub("approval."; "")) by \(who_decided)"
  elif .decision.approval or (.actor.agency_name and .agent and (.op.read_only | not)) then
    "\($at)  \(.decision.approval // "(no approval)      ")  \(who | short) calls \(.op.operation): \(.result.status) \(.result.code // "accepted")\n            its reason: \(.agent.reason)"
  elif .op.operation == "ShowApproval" and .decision.outcome == "denied" then
    "\($at)  \(.op.path | approval_in_path)  \(who | short) tries to approve it: \(.result.status)"
  else empty end
