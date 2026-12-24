# Reads the audit log (weistack audit tail -output json) and prints who
# changed what since the last fault was added: when it first happened, who
# asked, in which region, what the answer was, and how often. Requests that
# only read are left out.
def pad($n): . + " " * ([$n - length, 0] | max);

[inputs | select(.kind != "system")]
| (map(select(.op.operation == "AddFault")) | last | .seq // 0) as $start
| map(select(.seq >= $start and .op.method != "GET" and .op.method != "HEAD" and (.op.read_only | not))
      | {time: .time[11:19], who: (.actor.user_name // "unknown"), what: (.op.operation // .op.method),
         where: (if .kind == "admin" then "WeiStack" else .region end), answer: .decision.outcome})
| group_by([.who, .what, .where, .answer])
| map(.[0] + {times: length})
| sort_by(.time)[]
| "\(.time)  \(.who | pad(13))  \(.what | pad(13))  \(.where | pad(14))  \(.answer)  \(.times)x"
