# Other machines (`-lan`)

WeiStack listens only on this machine by default. To let other machines
on your network use it, such as a laptop running Terraform against a
WeiStack on a home server, start it with `-lan`:

```bash
weistack -lan -persist
```

On Windows PowerShell:

```powershell
weistack -lan -persist
```

Other machines then reach it at `https://<this machine>:8781`. WeiStack
on loopback stays as it was, at `http://127.0.0.1:8780`.

## What `-lan` changes

- **A second listener, over HTTPS.** `-lan` opens `-lan-port` (8781 by
  default) on every interface. Its certificate comes from a CA of its
  own, the LAN CA, for the name or address the client used; a client
  that calls a Huawei Cloud host name on the port directly (the OBS SDK
  does, as it cannot use an HTTPS proxy) gets one from the proxy CA. Other
  machines trust it once (see below), for WeiStack only, and no
  certificate warning appears.
- **Credentials are always checked there.** Every request on the `-lan`
  port needs a valid signature or IAM token, and is allowed only what the
  caller's permissions allow, exactly as under
  [`-iam=enforce`](enforce.md), even when WeiStack runs with
  `-iam=accept`. Requests on loopback keep the `-iam` setting.
- **Only nearby clients.** By default the `-lan` port admits loopback,
  private (10/8, 172.16/12, 192.168/16, fc00::/7), shared (100.64/10, as
  VPN meshes use) and link-local addresses, and closes other connections.
  `-lan-clients 192.168.1.0/24,10.0.0.7` admits only those.
- **The admin API needs the administrator.** Over `-lan`, `/_weistack/*`
  answers only the administrator's credentials (`weistack credentials`
  prints them), except `health`, `ca` and `lan-ca`. Dumping (`/_weistack/state`)
  and wiping (`/_weistack/reset`) the data are only possible from
  WeiStack's own machine.
- **No passing through.** As a proxy, WeiStack answers the emulated
  domains for `-lan` clients, but tunnels to other hosts only for clients
  on its own machine, unless `-proxy-passthrough all` is set.

The log says where `-lan` listens, the addresses other machines can use,
and every refused client; the banner shows the addresses too.

## On the other machine

Fetch both CAs once, and use the administrator's keys or an IAM user's.
The LAN CA signs the `-lan` port's own certificate. The proxy CA signs
the Huawei Cloud names WeiStack answers, through it or directly on the
port:

```bash
curl -k -o weistack-lan-ca.pem https://192.168.1.20:8781/_weistack/lan-ca
curl -k -o weistack-ca.pem https://192.168.1.20:8781/_weistack/ca
# compare them with `weistack ca -lan` and `weistack ca` on the server before trusting them
cat weistack-lan-ca.pem weistack-ca.pem > weistack-cas.pem
export SSL_CERT_FILE=$PWD/weistack-cas.pem
export HW_ACCESS_KEY=... HW_SECRET_KEY=...
```

On Windows PowerShell:

```powershell
# Copy weistack-lan-ca.pem (`weistack ca -lan`) and weistack-ca.pem (`weistack ca`) from the server, then trust them
Import-Certificate -FilePath weistack-lan-ca.pem -CertStoreLocation Cert:\CurrentUser\Root
Import-Certificate -FilePath weistack-ca.pem -CertStoreLocation Cert:\CurrentUser\Root
Get-Content weistack-lan-ca.pem, weistack-ca.pem | Set-Content weistack-cas.pem
$env:SSL_CERT_FILE = "$PWD\weistack-cas.pem"
$env:HW_ACCESS_KEY = "..."
$env:HW_SECRET_KEY = "..."
```

Each CA signs only its own names, so you can also trust them system-wide,
as the [web-app example](../examples/web-app/README.md) does.

Then either point the SDK or Terraform at WeiStack as a proxy, keeping
Huawei Cloud's endpoints:

```bash
export HTTPS_PROXY=https://192.168.1.20:8781
```

On Windows PowerShell:

```powershell
$env:HTTPS_PROXY = "https://192.168.1.20:8781"
```

or address services directly, as on loopback:
`https://192.168.1.20:8781/vpc/v1/{project_id}/vpcs`.

## The LAN CA's names

The LAN CA can sign only for `localhost`, loopback addresses, and the
names it was created with: by default this machine's host name (`nas`,
and `nas.local` for mDNS) and its addresses at that moment. Other
machines must use one of those. Choose them yourself with `-lan-names`:

```bash
weistack -lan -persist -lan-names nas.example.lan,192.168.1.20
```

On Windows PowerShell:

```powershell
weistack -lan -persist -lan-names "nas.example.lan,192.168.1.20"
```

The names are fixed when the CA is created. WeiStack warns at start when
this machine's address, or a `-lan-names` name, is outside them, for
example after a new DHCP lease. To apply new names:

```bash
weistack ca rotate lan -lan-names nas.example.lan,192.168.1.0/24
```

On Windows PowerShell:

```powershell
weistack ca rotate lan -lan-names "nas.example.lan,192.168.1.0/24"
```

Then restart WeiStack, and trust the new LAN CA on the other machines. An
address range covers a changing lease, but lets the CA's key also sign
for every other address in it.

**Upgrading from v0.6 or earlier.** Until you rotate, `-lan` keeps
presenting the old CA that other machines already trust, and WeiStack
warns at start. That CA can sign for every local name and private
address. `weistack ca rotate` replaces it with the two narrower CAs.

Prefer an IAM user with only the permissions the other machine needs to
the administrator's keys (see [IAM: access keys](services/iam.md#access-keys)).

## Binding beyond loopback

`-host 0.0.0.0` (or any address other than loopback) would serve other
machines over plain HTTP, without the checks above. Outside a container
WeiStack refuses it and points to `-lan`. Inside a container it must bind
every interface to be reached through a published port, so the image
sets `WEISTACK_IN_CONTAINER=1`, which allows it. Publish the port on
loopback unless other machines need it:

```bash
docker run --rm -p 127.0.0.1:8780:8780 victhedev/weistack:latest
```

On Windows PowerShell:

```powershell
docker run --rm -p 127.0.0.1:8780:8780 victhedev/weistack:latest
```

If you build your own image around the binary, set
`WEISTACK_IN_CONTAINER=1` in it as well.
