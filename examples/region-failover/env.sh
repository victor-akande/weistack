# Run this in each terminal, from examples/region-failover:
#
#   . ./env.sh operator      or: admin, app
#
# It sets what the tools read: whose keys to use, and WeiStack as the proxy
# that answers for Huawei Cloud. It works in bash and zsh.
STATE="$PWD/state"
: "${WEISTACK_BIN:=$PWD/weistack}" "${PORT:=8780}"
export WEISTACK_BIN PORT

# WeiStack's own commands, for the administrator of this WeiStack.
ws() { "$WEISTACK_BIN" "$@" -tls-dir "$STATE/tls" -port "$PORT"; }

# Every request to *.myhuaweicloud.com goes to WeiStack, whose certificates
# are signed by its own CA.
export HTTPS_PROXY="http://127.0.0.1:$PORT" https_proxy="http://127.0.0.1:$PORT"
export WEISTACK_CA="$STATE/ca.pem"
if [ "$(uname -s)" = Darwin ]; then
	# Terraform's provider reads only the keychain on macOS, so it does not
	# check the certificate. Its requests still go to this machine only.
	export HW_INSECURE=true
else
	export SSL_CERT_FILE="$WEISTACK_CA"
fi

case "${1:-}" in
admin) creds="$(ws credentials)" && eval "$creds" && unset creds ;;
operator | app)
	if [ -r "$STATE/$1.csv" ]; then
		IFS=, read -r user HW_ACCESS_KEY HW_SECRET_KEY <<-KEYS
			$(tail -n 1 "$STATE/$1.csv" | tr -d '\r')
		KEYS
		export HW_ACCESS_KEY HW_SECRET_KEY
		unset user
	else
		echo "env.sh: no state/$1.csv: do step 3 first, and stay in examples/region-failover" >&2
		false
	fi
	;;
*)
	echo "usage: . ./env.sh admin|operator|app" >&2
	false
	;;
esac && echo "acting as ${1}"
