# Turns WeiStack's audit log into a short list: every call that an approval
# rule held back or let through, each attempt to look at an approval that
# was refused, and what became of each approval. For step 12.
def short: sub("^weistack-agent-"; "the agent ");
def approval_in_path: capture("approvals/(?<id>ap-[a-z2-9]+)").id;
(.time[11:19]) as $at
| if .approval then
    select(.op.operation == "approval.approved" or .op.operation == "approval.denied" or .op.operation == "approval.used")
    | "\($at)  \(.approval.id)  \(.op.operation | sub("approval."; "")) by \(.actor.user_name | short)"
  elif .decision.approval then
    "\($at)  \(.decision.approval)  \(.actor.agency_name | short) calls \(.op.operation): \(.result.status) \(.result.code // "accepted")\n            its reason: \(.agent.reason)"
  elif .op.operation == "ShowApproval" and .decision.outcome == "denied" then
    "\($at)  \(.op.path | approval_in_path)  \(.actor.user_name // .actor.principal_urn | sub(".*:user:"; "") | short) tries to approve it: \(.result.status)"
  else empty end
