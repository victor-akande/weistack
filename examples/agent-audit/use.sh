# Source from examples/agent-audit on the workstation to act as a role:
#
#   export WEISTACK=https://192.168.1.20:8781   # the cloud machine's -lan address
#   . ./use.sh reviewer                       # or: agent
#
# It sets what each tool reads: the region, the proxy (the tools keep Huawei
# Cloud's real endpoints), the system CA bundle, which holds WeiStack's CA,
# and for the reviewer its keys. The agent gets no keys here: its session's
# temporary credentials are in secrets/session.json (step 4).
: "${WEISTACK:?set WEISTACK to the cloud machine, for example https://192.168.1.20:8781}"
role="${1:?usage: . ./use.sh reviewer|agent}"
unset HW_ACCESS_KEY HW_SECRET_KEY HUAWEICLOUD_SDK_AK HUAWEICLOUD_SDK_SK
case "$role" in
reviewer)
	if [ ! -r secrets/reviewer.csv ]; then
		echo "use.sh: no secrets/reviewer.csv; run step 3 first" >&2
		return 1
	fi
	IFS=, read -r _ ak sk < <(tail -n 1 secrets/reviewer.csv | tr -d '\r')
	export HW_ACCESS_KEY="$ak" HW_SECRET_KEY="$sk" HUAWEICLOUD_SDK_AK="$ak" HUAWEICLOUD_SDK_SK="$sk"
	echo "acting as audit-reviewer ($ak) through $WEISTACK"
	;;
agent)
	echo "acting as the agent through $WEISTACK: its credentials are the session's"
	;;
*)
	echo "use.sh: unknown role $role" >&2
	return 1
	;;
esac
export HW_REGION_NAME=ap-southeast-1

# Every *.myhuaweicloud.com request goes to WeiStack. Over -lan WeiStack
# answers only the hosts it emulates, so KooCLI's metadata downloads go
# direct.
export HTTPS_PROXY="$WEISTACK" https_proxy="$WEISTACK"
host="${WEISTACK#https://}"; host="${host%%:*}"
export NO_PROXY="$host,apiexplorer.ap-southeast-1.myhuaweicloud.com,apiexplorer.ap-southeast-3.myhuaweicloud.com,ap-southeast-1-hwcloudcli.obs.ap-southeast-1.myhuaweicloud.com,ap-southeast-3-hwcloudcli.obs.ap-southeast-3.myhuaweicloud.com,localhost,127.0.0.1"
export no_proxy="$NO_PROXY"

# Python brings its own CA list; point it at the system's.
export REQUESTS_CA_BUNDLE="${REQUESTS_CA_BUNDLE:-/etc/ssl/certs/ca-certificates.crt}"

# `direct terraform init`: downloads from the internet skip WeiStack, which
# answers only Huawei Cloud's hosts over -lan. Both spellings of the proxy
# variable must go: tools fall back from one to the other.
direct() { env -u HTTPS_PROXY -u https_proxy "$@"; }

unset ak sk role host
