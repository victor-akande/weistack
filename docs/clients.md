# Connecting clients

WeiStack speaks the real APIs, so Huawei's own tools work against it
unchanged. There are two ways to point a client at it.

- **As an HTTPS proxy (recommended).** The client keeps Huawei Cloud's real
  endpoints and sends its traffic through WeiStack, which answers for every
  host under `myhuaweicloud.com`. Nothing is configured per service, and
  nothing reaches the real cloud by mistake.
- **By endpoint.** The client sends its requests to WeiStack directly, with
  plain HTTP and a path prefix such as `http://127.0.0.1:8780/vpc`. This is
  for clients that let you override endpoints but not set a proxy.

Every client needs a few values. **Credentials** can be anything: WeiStack
reads the access key, to tell owners apart, but checks no signatures. The
**region** is `ap-southeast-1` unless you started WeiStack with `-region`.
The **project ID** comes from WeiStack itself:

```bash
curl -s http://localhost:8780/_weistack/services
```

On Windows PowerShell:

```powershell
Invoke-RestMethod http://localhost:8780/_weistack/services | ConvertTo-Json -Depth 10
```

## Trusting WeiStack's certificate

Through the proxy, HTTPS to `*.myhuaweicloud.com` is answered with
certificates from WeiStack's own certificate authority. Either trust that
CA, or tell the client to skip certificate verification. Every client below
can do one or the other. To fetch the CA:

```bash
curl -s -o ~/weistack-ca.pem http://localhost:8780/_weistack/ca
```

On Windows PowerShell:

```powershell
Invoke-WebRequest -UseBasicParsing -Uri http://localhost:8780/_weistack/ca -OutFile "$HOME\weistack-ca.pem"
Import-Certificate -FilePath "$HOME\weistack-ca.pem" -CertStoreLocation Cert:\CurrentUser\Root
```

The CA is created once and kept in `~/.config/weistack/tls`
(`%AppData%\weistack\tls` on Windows, `~/Library/Application Support/weistack/tls`
on macOS; `-tls-dir` changes it; `/data/tls` in the image), with or
without `-persist`, so you only fetch it once. `weistack ca` prints it too. Its key never leaves that
directory and is readable only by you.

When you no longer use WeiStack as a proxy, stop trusting its CA. On
Windows, that is:

```powershell
Get-ChildItem Cert:\CurrentUser\Root | Where-Object Subject -like '*WeiStack local CA*' | Remove-Item
```

On Linux, delete the file you added to the trust store (for example
`/usr/local/share/ca-certificates/weistack.crt`) and run
`sudo update-ca-certificates --fresh`; on macOS, delete "WeiStack local
CA" in Keychain Access. Deleting the `tls` directory as well makes
WeiStack create a new CA at its next start.

A new CA can sign only for the names WeiStack answers:
`myhuaweicloud.com` and the other `-proxy-domains` it was created with,
`localhost`, and loopback addresses. Clients refuse its certificates for
any other site or intranet service, so even its key could not be used to
impersonate one. [`-lan`](lan.md) has a CA of its own, for this machine's
names and addresses only.

A CA created by an earlier release can sign for more and still works:
- before v0.3, for any name;
- from v0.3 to v0.6, also for every `.local`, `.lan`, `.internal` and
  `.home.arpa` name and every private address.

WeiStack warns about such a CA at start. To replace it, run
`weistack ca rotate`, restart, and trust the new CA in place of the old
one. Do the same after adding a `-proxy-domains` domain the CA was not
created with.

Through the proxy, requests to hosts outside `myhuaweicloud.com` are
relayed unchanged, but only for clients on the loopback interface;
`-proxy-passthrough` changes that. The same goes for the few hosts under
`myhuaweicloud.com` that Huawei's tools download from before calling any
API (KooCLI's metadata and API Explorer's catalogue, see `-proxy-bypass`),
so those tools start normally. No API request is ever passed on.

## How each guide was checked

| Client | Setup | Checked |
| --- | --- | --- |
| [Terraform](#terraform) | Proxy | Applied, re-planned and destroyed in CI (`test/terraform`) |
| [Go SDK](#go-sdk) | Proxy | In CI (`test/sdk`, `TestHTTPSProxy`) |
| [OBS SDK for Go](#obs-sdk-for-go) | Proxy, trusting the CA | In CI (`TestOBSThroughProxyTrustingTheCA`) |
| [AWS CLI and S3 SDKs](#aws-cli-and-s3-sdks) | Endpoint | Request shape in CI with the AWS SDK for Go (`TestS3OverPathPrefix`); by hand with AWS CLI 1.46.3 |
| [Python SDK](#python-sdk) | Proxy, trusting the CA | By hand with huaweicloudsdkcore 3.1.221 |
| [OBS SDK for Python](#obs-sdk-for-python) | Proxy, trusting the CA | By hand with esdk-obs-python 3.26.6 |
| [KooCLI](#koocli) | Proxy, trusting the CA | By hand with KooCLI 7.3.12 |

Every guide uses any keys by default. With `-iam=enforce`, give each client
the administrator's keys (`weistack credentials`) or an IAM user's instead;
see [Checking credentials](enforce.md).

"By hand" means run exactly as written here, on openEuler 24.03 (x86_64)
against WeiStack v0.1.0, except where a section says it needs a later
version. If a guide does not work for you, please open an issue.

## Terraform

See [getting started](getting-started.md#4-use-huaweis-terraform-provider)
for a complete example. In short, set `project_id` in the provider block
(with v0.1.x, also any `domain_id` of 32 hex characters; later versions
find the account through IAM), add `skip_check_website_type = true` and
`skip_check_upgrade = true`, and then:

```bash
export HTTPS_PROXY=http://127.0.0.1:8780 SSL_CERT_FILE=~/weistack-ca.pem
terraform apply
```

On Windows PowerShell:

```powershell
Import-Certificate -FilePath "$HOME\weistack-ca.pem" -CertStoreLocation Cert:\CurrentUser\Root
$env:HTTPS_PROXY = "http://127.0.0.1:8780"
$env:SSL_CERT_FILE = "$HOME\weistack-ca.pem"
terraform apply
```

[test/terraform/main.tf](../test/terraform/main.tf) is a fuller example
covering VPC, ECS, OBS and RDS, and [test/terraform/iam.tf](../test/terraform/iam.tf)
covers IAM users, groups, roles, grants, identity policies and access keys.

## Go SDK

[huaweicloud-sdk-go-v3](https://github.com/huaweicloud/huaweicloud-sdk-go-v3)
does not read `HTTPS_PROXY`, so set the proxy in code:

```go
hc := config.DefaultHttpConfig().
	WithIgnoreSSLVerification(true). // or trust ~/weistack-ca.pem in your transport
	WithProxy(config.NewProxy().WithSchema("http").WithHost("127.0.0.1").WithPort(8780))

auth := basic.NewCredentialsBuilder().
	WithAk("any-access-key").
	WithSk("any-secret-key").
	WithProjectId(projectID). // from /_weistack/services
	Build()

client := vpc.NewVpcClient(vpc.VpcClientBuilder().
	WithEndpoints([]string{"https://vpc.ap-southeast-1.myhuaweicloud.com"}).
	WithCredential(auth).
	WithHttpConfig(hc).
	Build())
```

## OBS SDK for Go

[huaweicloud-sdk-go-obs](https://github.com/huaweicloud/huaweicloud-sdk-go-obs)
can trust the CA directly:

```go
caPEM, _ := os.ReadFile(filepath.Join(home, "weistack-ca.pem"))
client, err := obs.New("any-access-key", "any-secret-key", "https://obs.ap-southeast-1.myhuaweicloud.com",
	obs.WithProxyUrl("http://127.0.0.1:8780"),
	obs.WithSslVerifyAndPemCerts(true, caPEM),
	obs.WithSignature(obs.SignatureObs),
	obs.WithRegion("ap-southeast-1"),
)
```

Virtual-hosted buckets (`my-bucket.obs.ap-southeast-1.myhuaweicloud.com`)
need no DNS set-up: the proxy sees the bucket in the host name.

## AWS CLI and S3 SDKs

OBS is S3-compatible. Point the client at the `/obs` path prefix and use
path-style addressing, since there is no DNS for virtual-hosted buckets:

```bash
aws configure set default.s3.addressing_style path
export AWS_ACCESS_KEY_ID=any-access-key AWS_SECRET_ACCESS_KEY=any-secret-key AWS_DEFAULT_REGION=ap-southeast-1
aws --endpoint-url http://127.0.0.1:8780/obs s3 mb s3://my-bucket
aws --endpoint-url http://127.0.0.1:8780/obs s3 cp ./file.txt s3://my-bucket/file.txt
aws --endpoint-url http://127.0.0.1:8780/obs s3 ls s3://my-bucket
```

On Windows PowerShell:

```powershell
aws configure set default.s3.addressing_style path
$env:AWS_ACCESS_KEY_ID = "any-access-key"
$env:AWS_SECRET_ACCESS_KEY = "any-secret-key"
$env:AWS_DEFAULT_REGION = "ap-southeast-1"
aws --endpoint-url http://127.0.0.1:8780/obs s3 mb s3://my-bucket
aws --endpoint-url http://127.0.0.1:8780/obs s3 cp .\file.txt s3://my-bucket/file.txt
aws --endpoint-url http://127.0.0.1:8780/obs s3 ls s3://my-bucket
```

The region must be the emulator's: OBS rejects a bucket whose location
does not match the endpoint, as the real service does. In an SDK, set the
base endpoint to `http://127.0.0.1:8780/obs` and enable path style (for
example `UsePathStyle` in the AWS SDK for Go v2, or
`s3={"addressing_style": "path"}` in boto3).

## Python SDK

[huaweicloud-sdk-python-v3](https://github.com/huaweicloud/huaweicloud-sdk-python-v3)
takes the proxy and TLS settings in `HttpConfig`:

```python
import os

from huaweicloudsdkcore.auth.credentials import BasicCredentials
from huaweicloudsdkcore.http.http_config import HttpConfig
from huaweicloudsdkvpc.v2 import VpcClient, ListVpcsRequest
from huaweicloudsdkvpc.v2.region.vpc_region import VpcRegion

config = HttpConfig.get_default_config()
config.proxy_protocol = "http"
config.proxy_host = "127.0.0.1"
config.proxy_port = 8780
config.ssl_ca_cert = os.path.expanduser("~/weistack-ca.pem")  # or: config.ignore_ssl_verification = True

credentials = BasicCredentials("any-access-key", "any-secret-key", project_id=project_id)
client = (VpcClient.new_builder()
          .with_credentials(credentials)
          .with_region(VpcRegion.value_of("ap-southeast-1"))
          .with_http_config(config)
          .build())
print(client.list_vpcs(ListVpcsRequest()))
```

Without `project_id`, the SDK asks IAM for the region's project, and
WeiStack answers (see [IAM](services/iam.md#discovery)).

## OBS SDK for Python

[esdk-obs-python](https://github.com/huaweicloud/huaweicloud-sdk-python-obs):

```python
import os

from obs import ObsClient

client = ObsClient(
    access_key_id="any-access-key",
    secret_access_key="any-secret-key",
    server="https://obs.ap-southeast-1.myhuaweicloud.com",
    proxy_host="127.0.0.1",
    proxy_port=8780,
    ssl_verify=os.path.expanduser("~/weistack-ca.pem"),  # a path trusts that CA
    signature="obs",
    is_signature_negotiation=False,
)
```

`is_signature_negotiation=False` and `signature="obs"` skip the probe
requests the SDK otherwise makes to choose a signature, which only matter
against the real service.

## KooCLI

[KooCLI](https://support.huaweicloud.com/intl/en-us/usermanual-hcli/hcli_22_001.html)
(`hcloud`) reads the lowercase proxy variables. It has no option to trust a
particular CA, but on Linux it reads `SSL_CERT_FILE`. That variable
*replaces* the trusted CAs, and KooCLI also downloads its API metadata from
Huawei Cloud, so give it a bundle of the system's CAs plus WeiStack's:

```bash
# Debian and Ubuntu: /etc/ssl/certs/ca-certificates.crt
# RHEL, Fedora, openEuler: /etc/pki/tls/certs/ca-bundle.crt
cat /etc/pki/tls/certs/ca-bundle.crt ~/weistack-ca.pem > ~/weistack-bundle.pem
export SSL_CERT_FILE=~/weistack-bundle.pem https_proxy=http://127.0.0.1:8780
hcloud VPC ListVpcs --cli-region=ap-southeast-1 --project_id=$PROJECT \
  --cli-access-key=any-access-key --cli-secret-key=any-secret-key
```

On Windows PowerShell:

```powershell
Import-Certificate -FilePath "$HOME\weistack-ca.pem" -CertStoreLocation Cert:\CurrentUser\Root
$env:https_proxy = "http://127.0.0.1:8780"
hcloud VPC ListVpcs --cli-region=ap-southeast-1 --project_id=$PROJECT `
  --cli-access-key=any-access-key --cli-secret-key=any-secret-key
```

Certificates are verified, so KooCLI asks no questions. On other systems,
or without the bundle, add `--cli-skip-secure-verify=true` instead; KooCLI
then asks for confirmation on every command.

Before calling an API, KooCLI downloads its version file and API metadata
from Huawei Cloud hosts under `myhuaweicloud.com`. From v0.1.1, WeiStack
passes those hosts through (see `-proxy-bypass`). With v0.1.0, start
WeiStack with `-proxy-domains` listing only the emulated endpoints, for
example `vpc.ap-southeast-1.myhuaweicloud.com,obs.ap-southeast-1.myhuaweicloud.com`.

KooCLI picks a default version for operations that exist in several, and
says so ("ListVpcs is a multi-version API, where the version (v3) is
default"). WeiStack serves the v3 `ListVpcs` from v0.1.1. If an operation
returns `WeiStack.0501` because WeiStack has only its v1 form, name that
version explicitly, as in `hcloud VPC CreateVpc/v2`; KooCLI calls it v2,
after the SDK package.

To install KooCLI, run Huawei's installer with no proxy variables set: it
downloads from `myhuaweicloud.com` itself.
