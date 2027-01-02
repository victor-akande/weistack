# Threat model

What WeiStack protects, from whom, and what it leaves to you. It is a
development emulator: the aim is that running it does not make your
machine or your network less safe, not that it be as hard to break as a
cloud.

## What is worth protecting

- **The data** under `-persist` (`-data-dir`): every resource, object
  bodies, the account, and the vault key that seals stored secret keys,
  KMS key material and servers' user data (unless `-vault-key-file`
  keeps it elsewhere).
- **The local CA's key** (`-tls-dir`, `ca-key.pem`): clients that trust
  the CA accept the certificates it signs.
- **The administrator's keys** (`admin-credentials.json` beside the CA,
  or `-admin-access-key`) and the **approval rules** (`authority/` beside
  them; see [approvals](approvals.md)).
- **AI agents' files** (`agents/NAME.json` beside the CA): each holds the
  agent's bootstrap key, which starts sessions as the agent.
- **The machine and the network** around WeiStack: its disk and memory,
  and the hosts its proxy could reach.

## Who might attack, and what stops them

**Web pages you visit.** A browser lets any page send requests to
`127.0.0.1`.

- The admin API refuses requests a browser sends from a page on another
  site (`Origin` or `Sec-Fetch-Site`), so no page can wipe the data,
  dump it or create accounts.
- While WeiStack listens only on loopback, it answers only `localhost`,
  IP addresses, the proxy domains and `-allowed-hosts`, so a page cannot
  reach it through DNS rebinding.

**Other users of the machine.**

- WeiStack listens on loopback by default, and outside a container it
  refuses `-host` addresses beyond it.
- Its files are readable only by you: the data, the vault key, the CA
  key and the administrator's keys. The data directory and the
  subdirectories under it are mode `0700`, so another user cannot even
  list the file names.
- It refuses a data directory other users can write to.

**Clients on your network (`-lan`).** Off by default.

- The `-lan` port speaks only HTTPS, with the local CA.
- It admits only private, shared and loopback addresses, or `-lan-clients`.
- It checks every request's credentials and permissions as
  `-iam=enforce` does, whatever `-iam` says.
- Its admin API answers only the administrator, and never dumps or wipes
  the data.
- It tunnels to other hosts only for clients on WeiStack's own machine.

**Clients that use WeiStack's APIs**, with or without valid credentials.

- Under `-iam=enforce`, every request needs a valid signature or token
  and the permissions for its operation, and the admin API answers only
  the administrator. The exceptions are those Huawei documents as needing
  no credentials: signing in with a password, and SMN's subscription
  links and certificate downloads (`GET` on exactly those paths), on the
  `-lan` port too.
- Quotas limit what each project holds.
- `-max-data-bytes` caps the data on disk or in memory, and
  `-max-body-bytes` caps JSON request bodies. The database file keeps the
  space of deleted records, so the disk can hold about twice the limit,
  and somewhat more in unfavourable cases.

**AI agents you run** ([agents](agents.md)), through `weistack mcp` or
with their own credentials.

- An agent acts only through its agency's sessions, whose policy is what
  you gave it. `weistack mcp` refuses to start under `-iam=accept`, and
  reads only the agent's file: never the data, the CA key or the
  administrator's keys.
- Its sessions' keys are temporary and live only in `weistack mcp`'s
  memory.
- `-agent-rate` limits its requests, and the breaker suspends it after
  `-agent-trip` denials. `weistack agent suspend` and
  `weistack agent revoke -now` stop it at once.
- The audit log records each of its calls under the agent's name and
  session.
- Optional [approval rules](approvals.md) can hold back selected allowed
  calls until a person approves them: the administrator with
  `weistack approve`, or, once there is one, only a
  [passkey](approvals.md#approve-with-a-passkey). An agent that runs
  commands as you can type `yes` for you; it cannot use your passkey.

**Files you are handed.**

- `weistack restore` writes only regular files, inside a directory that
  was missing or empty.
- It refuses archives of a newer format.
- It checks the whole archive before the data directory appears, and refuses
  one that is damaged or cut off. The check finds accidents. It does not
  prove who made the archive.
- A restore that is refused or fails leaves nothing behind. One that is
  killed can leave a partial copy, `.NAME.restoring-*`, beside the data
  directory, readable by its owner only. It can hold the vault key. The next
  restore to the same place names it and does not remove it.

**Whoever obtains a CA key.** There are two CAs, and clients refuse any
certificate outside a CA's names:
- **The proxy CA**, created since v0.7, can sign only for
  `myhuaweicloud.com` and the proxy domains it was created with,
  `localhost`, and loopback addresses. Its key reaches no intranet
  service.
- **The `-lan` CA** can sign only for `localhost`, loopback addresses, and
  the names and addresses given when it was created (`-lan-names`, or by
  default this machine's host name and addresses). Other machines trust
  it for WeiStack alone.

**Tampered releases.**

- Releases carry signed provenance attestations (see
  [SECURITY.md](../SECURITY.md#verifying-a-release)).
- The GitHub Action checks `checksums.txt`.
- Builds pin every action by commit and every base image by digest.
- Dependabot, govulncheck, CodeQL and fuzzing watch the code and its
  dependencies.

## What WeiStack does not protect against

- **Anyone who reaches it under `-iam=accept`** (the default). Any
  credentials work, so whoever reaches the port can do anything the APIs
  allow. On loopback that is you and your processes. Service APIs answer
  every origin (`Access-Control-Allow-Origin: *`), so **a web page you
  visit can also call them** on `127.0.0.1`: create, change and delete
  resources and objects, though not use the admin API. Use
  `-iam=enforce` if that matters to you.
- **A published container port.** Inside a container WeiStack must bind
  every interface. Publishing the port on all interfaces (`-p 8780:8780`)
  exposes plain HTTP without the `-lan` checks. Publish it on loopback,
  `-p 127.0.0.1:8780:8780`, as the README and `docker-compose.yml` do.
- **Your own account on the machine.** Whoever can act as you can read
  the data, the vault key and the CA key, as with any program's files.
- **What drives an AI agent's credentials.** WeiStack bounds the calls
  made with an agent's credentials, not the program holding them:
  - **An agent's client that can run commands or read files as you** can
    read what your account can: other agents' files, the administrator's
    keys and the data. With them it is no longer bound by its agent's
    policy. Some clients cannot refuse file reads at all.
  - **A client that loads two agents' MCP servers**, for subagents say,
    lets one model act as both. Each call stays within its agent's
    policy, but the two are not separate duties, though the audit log
    shows two agents.

  To keep an agent to its policy, give its client WeiStack's tools only,
  with no shell or file tools, and one agent per client. Or run the
  client as another user, or in a container, that holds only that
  agent's file. `weistack doctor`, run as that user,
  [checks it](isolation.md).
- **A person who approves without reading, or on a page that is not
  WeiStack's.** A passkey proves that somebody touched the sensor. Whoever
  controls your OS account or browser can show you something else.
  So can a program that has the page's port while WeiStack is down, at the
  address of before. The page has a new address after each start, so what
  you sign at an old one approves nothing.
- **A CA created before v0.7.** One created before v0.3 has no name
  constraints. One created from v0.3 to v0.6 can also sign for every
  local name and private address, so its key could impersonate intranet
  services. WeiStack warns at start; replace it with `weistack ca rotate`.
- **Gaps in emulated authentication.** WeiStack checks only the
  signature algorithms listed in [Checking credentials](enforce.md). For
  uploads signed with trailing headers it checks the request's signature,
  not each chunk's. Agency tokens and federation are not emulated.
- **Denial of service on the machine itself.** Request rates are not
  limited, except AI agents' (`-agent-rate`), and the data limit is checked per write, not under one lock,
  so it can be exceeded by about one write per concurrent client.
- **Whoever controls the data directory and the vault key** can rewrite
  the [audit log](audit.md) so that it still verifies; see its threat
  model for what the hash chain does and does not show.
- **The real cloud.** WeiStack never contacts Huawei Cloud. Treat any
  real credentials you use with it as exposed.

## Outbound requests: SMN delivery

SMN `http` and `https` subscriptions cause WeiStack to send outbound HTTP
requests when confirming subscriptions, publishing messages, and
unsubscribing. To limit server-side request forgery (SSRF):

- **Private-by-default endpoint policy.** By default, SMN delivery allows
  only loopback (`127.0.0.0/8`, `::1`) and private (`10.0.0.0/8`,
  `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`) addresses. Public
  addresses are refused (`403 SMN.0069`) unless the endpoint host matches
  a pattern in `-smn-allow`.
- **Always-refused ranges.** Even when `-smn-allow` matches, delivery
  always refuses unspecified addresses (`0.0.0.0/8`, `::`), link-local
  and cloud metadata addresses (`169.254.0.0/16` including
  `169.254.169.254`, `fe80::/10`, `100.100.100.200`, `fd00:ec2::254`,
  `168.63.129.16`), multicast, broadcast and reserved IPv4
  (`255.255.255.255`, `240.0.0.0/4`), IPv4-embedded IPv6 ranges (`::/96`
  except `::1`, `64:ff9b::/96`, `64:ff9b:1::/48`, `2002::/16`;
  IPv4-mapped IPv6 addresses are unmapped first), and WeiStack's own
  listen ports.
- **Resolve once, connect to the checked IP.** Each delivery attempt
  resolves the host name once, picks the first address that passes the
  guard, and dials that IP directly with `Proxy: nil` (ignoring
  environment proxy variables). Redirects are never followed (`3xx` is
  treated as a failed attempt).
- **Resource caps.** Delivery uses a bounded queue (10,000 pending
  deliveries), a 5-second timeout per attempt, at most 3 retries, and caps
  on request bodies (2 MiB), response headers (64 KiB), and response
  bodies read and discarded (64 KiB).
- **Residual risk.** A principal who is allowed both to create
  subscriptions (`smn:topic:subscribe`) and to read CTS or the audit log
  can probe which private hosts and ports answer by observing
  `deliverMessage` system events. This residual risk is accepted: the
  audit event records only the target's scheme, host, port, and outcome
  class, and never records the URL path, query string, body, or headers.

## Reporting

See [SECURITY.md](../SECURITY.md).
