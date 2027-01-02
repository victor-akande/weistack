# Running WeiStack as a system service

`weistack service install` sets up WeiStack as a long-running system service
under its own dedicated operating-system user, on **Linux (systemd 247 or
later)** and **macOS (launchd)**.

Running under a separate OS user keeps WeiStack's state directory,
administrator keys, vault key and CA private keys out of reach of local users
and AI agents running as another account.

To give an AI agent on this machine access to the service, follow
[section 12](#12-set-up-an-ai-agent-on-the-same-machine) from start to
finish.

- **Requires root.** Both `service install` and `service uninstall` run with
  `sudo` (except with `-print`).
- **Not for containers or Windows.** `service install` refuses inside
  containers (`WEISTACK_IN_CONTAINER`, `systemd-detect-virt --container`,
  `/.dockerenv`, `/run/.containerenv`) and on unsupported platforms. On
  Windows, isolate WeiStack by running it under a separate Windows account.

## 1. Place the binary

`service install` never copies the binary. The installed service runs the
exact binary `install` was started from, and refuses unless that file and
every directory above it are owned by `root` and not writable by group or
others.

**Linux:**

```bash
sudo install -m 0755 weistack /usr/local/bin/weistack
```

**macOS:**

On Intel Macs with Homebrew, `/usr/local/bin` is group-writable by the admin
user, so `service install` refuses a binary there. Put the binary in a
root-owned directory such as `/usr/local/libexec/weistack`:

```bash
sudo install -d -o root -g wheel -m 0755 /usr/local/libexec/weistack
sudo install -o root -g wheel -m 0755 weistack /usr/local/libexec/weistack/weistack
```

## 2. Preview with `-print`

Before changing anything on the system, run `-print` without `sudo`:

```bash
/usr/local/bin/weistack service install -print -- -lan
/usr/local/bin/weistack service install -print -output json -- -lan
```

`-print` runs every check that does not require root, lists every file it
would write (path, owner, mode and full content), any file it would remove,
every command it would run (with absolute tool paths), and every preflight
check. It changes nothing and exits `0` so you can read the full plan first.

`weistack service uninstall -print` and `weistack service uninstall -purge -print`
work the same way without root.

## 3. Install or upgrade

**Linux:**

```bash
sudo /usr/local/bin/weistack service install
# or, to serve other machines over HTTPS:
sudo /usr/local/bin/weistack service install -- -lan
```

**macOS:**

```bash
sudo /usr/local/libexec/weistack/weistack service install
# or with -lan:
sudo /usr/local/libexec/weistack/weistack service install -- -lan
```

Every step is idempotent:

- Running `service install` again with the same binary and flags leaves every
  file `unchanged`.
- Replacing the binary and running `service install` again upgrades in place,
  updates the binary SHA-256 recorded in `/etc/weistack/service.json`, and
  restarts the service.
- Adding `-lan` later writes and enables the LAN socket; dropping `-lan`
  disables and removes `/etc/systemd/system/weistack-lan.socket`.
- On Linux, adding `-lan` or changing a port stops the service and its sockets
  for a moment, because systemd starts no socket while its service runs.
- An existing published `examples/web-app/weistack.service` unit is backed up
  (`weistack.service.bak.<UTC timestamp>`) and adopted automatically, keeping
  the `weistack` user, `/var/lib/weistack` and its `-lan` flag when no server
  flags are given. Any other unmanaged unit or plist is refused unless
  `-force` is passed (which backs it up first).

On success, `install` prints the listening addresses, the SHA-256
fingerprints of the proxy CA (and the LAN CA with `-lan`) to verify client
copies against, and the operator commands with the absolute binary path. It
never prints secrets. Add `-output json` for machine-readable output.

## 4. What `service install` changes on the system

### Linux (systemd)

| What | Path / setting | Details |
| --- | --- | --- |
| User and group | `weistack` | Created with `useradd --system --user-group --home-dir /var/lib/weistack --no-create-home --shell /usr/sbin/nologin weistack` |
| Loopback socket | `/etc/systemd/system/weistack.socket` | `root:root`, `0644`; binds `127.0.0.1:<port>` (and `[::1]:<port>` when IPv6 loopback exists), `FileDescriptorName=loopback`, `TriggerLimitIntervalSec=0` |
| LAN socket (`-lan`) | `/etc/systemd/system/weistack-lan.socket` | `root:root`, `0644`; binds `<lan-port>` (`BindIPv6Only=both`), `FileDescriptorName=lan`, `TriggerLimitIntervalSec=0` |
| Approval page's socket (not with `-approvals=deny`) | `/etc/systemd/system/weistack-approvals.socket` | `root:root`, `0644`; binds `127.0.0.1:<approvals-port>` (and `[::1]:<approvals-port>` when IPv6 loopback exists; 8782 unless you set `-approvals-port`), `FileDescriptorName=approvals`, `TriggerLimitIntervalSec=0`. systemd holds the port while the service is down, so no other program can show a page there. When another program has the port, `install` says so and the service runs without the page |
| Service unit | `/etc/systemd/system/weistack.service` | `root:root`, `0644`; runs with `WEISTACK_REQUIRE_SOCKETS=1`, `StateDirectory=weistack` (`0700`), `UMask=0077`, `LimitCORE=0`, `StartLimitIntervalSec=0`, and systemd sandboxing (`ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`, `ProtectClock=yes`, `ProtectHostname=yes`, `ProtectKernelLogs=yes`, `ProtectProc=invisible`, `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK`, `SystemCallFilter=@system-service`, `SystemCallErrorNumber=EPERM`, empty `CapabilityBoundingSet`) |
| State directory | `/var/lib/weistack` | `weistack:weistack`, `0700`; holds `data/`, `tls/` and `agents/` |
| Marker | `/etc/weistack/service.json` | `root:root`, `0644` (directory `0755`); records platform, user/UID/GID, paths, binary path and SHA-256, ports, proxy domains/bypass and server flags. Holds no secrets |

After `systemctl daemon-reload`, `install` enables and starts the socket
unit(s) and `weistack.service`, then runs the **CA-key proof**: it opens an
HTTPS `CONNECT` tunnel through the loopback proxy (on `127.0.0.1` and, if
present, `[::1]`) to an emulated host, completes a TLS handshake trusting
only `tls/ca.pem` read from the state directory, and checks
`/_weistack/health`. Only a process holding the CA private key passes.

### macOS (launchd)

| What | Path / setting | Details |
| --- | --- | --- |
| User and group | `_weistack` | Created via `dscl` with UID/GID 850 (or next free above 850), shell `/usr/bin/false`, home `/var/empty`, `IsHidden 1` |
| LaunchDaemon plist | `/Library/LaunchDaemons/com.weistack.weistack.plist` | `root:wheel`, `0644`; label `com.weistack.weistack`, `RunAtLoad`, `KeepAlive`, `Umask` 63 (`0077`), `Core` resource limit `0`, `WEISTACK_REQUIRE_LOOPBACK=1` |
| State directory | `/Library/Application Support/WeiStack` | `_weistack:_weistack`, `0700` |
| Log directory | `/Library/Logs/WeiStack` | `_weistack:_weistack`, `0700`; stdout and stderr go to `weistack.log` |
| Marker | `/etc/weistack/service.json` | `root:wheel`, `0644` (resolved under `/private/etc`); holds no secrets |

`install` runs `launchctl enable system/com.weistack.weistack` and
`launchctl bootstrap system /Library/LaunchDaemons/com.weistack.weistack.plist`
(after `bootout` on upgrades), then runs the CA-key proof on `127.0.0.1` and
`[::1]`.

**Log rotation on macOS:** WeiStack does not reopen its stdout on a signal,
so rotate the log by hand and restart the daemon:

```bash
sudo mv /Library/Logs/WeiStack/weistack.log /Library/Logs/WeiStack/weistack.log.1
sudo launchctl kickstart -k system/com.weistack.weistack
```

## 5. Server flags (`-- SERVER FLAGS`)

Pass extra server flags after `--`. `service install` ignores `WEISTACK_*`
environment variables and classifies every server flag into three groups:

- **Fixed** (always written by `install`; refused if passed by the operator):
  `-persist`, `-iam=enforce`, `-log-format=json`, `-data-dir=<state>/data`,
  `-tls-dir=<state>/tls`, `-proxy-passthrough=none`.
- **Allowed:** `-lan`, `-lan-port`, `-lan-names`, `-lan-clients`, `-port`,
  `-approvals`, `-approvals-port`,
  `-region`, `-project-id`, `-services`, `-agent-rate`, `-agent-trip`,
  `-audit-retention`, `-audit-sync`, `-config-interval`,
  `-config-retention-max`, `-config-snapshot-interval`,
  `-config-notification-interval`, `-quotas`, `-ecs-max-servers`,
  `-ecs-max-vcpus`, `-eip-max-per-project`, `-rds-max-instances`,
  `-smn-allow`, `-allowed-hosts`, `-proxy-domains`, `-proxy-bypass`,
  `-metrics`, `-log-level`, `-lifecycle-delay`, `-shutdown-timeout`,
  `-max-body-bytes`, `-max-data-bytes`.
- **Refused:** `-host`, `-service-ports`, `-port=0`, `-lan-port=0`,
  `-approvals-port=0`,
  `-admin-access-key`, `-admin-secret-key`, `-vault-key-file`, `-seed-dir`,
  `-audit-accept-loss`, `-output`, and any value containing whitespace,
  control characters, quotes, `\`, `$`, `%` or `;`.

Two notes on service networking:

- `-proxy-passthrough=none` is fixed so local agents cannot tunnel to
  non-emulated hosts as the service user. Configure clients to reach other
  hosts directly (for example via `NO_PROXY`, or by unsetting `HTTPS_PROXY`
  for `terraform init`).
- If you pass `-smn-allow`, outbound SMN HTTP deliveries leave the host as the
  service user.

## 6. Operator commands (`-service`)

Because the state directory is owned by the service user with mode `0700`,
running WeiStack commands directly as your user cannot read it, and running
them directly as root would create root-owned files the service cannot read.

Pass `-service` (with `sudo` and the installed binary's absolute path) so
WeiStack switches to the service user safely:

1. Verifies `/etc/weistack/service.json` is root-owned and untampered, and
   that the running binary matches the marker's resolved path and SHA-256.
2. Clears the caller's environment so no `WEISTACK_*`, `HOME`, `XDG_*` or
   proxy variables leak in, and builds configuration solely from the marker.
3. Spawns a child process as the service user's UID and GID (no supplementary
   groups, non-dumpable, `umask 0077`, working directory `/`).
4. Sends every HTTP request to the server through the loopback proxy over TLS
   trusting only `tls/ca.pem` with keep-alives disabled, proving the server's
   CA key on every connection. If another process holds the port, the command
   exits `5` and reports the failure.

On macOS, replace `/usr/local/bin/weistack` below with
`/usr/local/libexec/weistack/weistack`.

### Supported commands

| Command | Example | Notes |
| --- | --- | --- |
| `credentials` | `sudo /usr/local/bin/weistack credentials -service` | Prints the administrator's keys as shell exports (`-create` creates them if absent) |
| `ca` | `sudo /usr/local/bin/weistack ca -service` | Prints the proxy CA; add `-lan` (`ca -lan -service`) for the LAN CA (refused if the service runs without `-lan`) |
| `ca rotate` | `sudo /usr/local/bin/weistack ca rotate -service` | Rotates both CAs (or `proxy` / `lan`), restarts the service, and proves the new CA |
| `admin` | `sudo /usr/local/bin/weistack admin GET services -service` | Calls the admin API signed as the administrator |
| `approve` | `sudo /usr/local/bin/weistack approve ap-... -service` | Inspects and approves (or with `-deny`, denies) a request waiting for approval; see [approvals](approvals.md) |
| `approvals init` | `sudo /usr/local/bin/weistack approvals init -service` | Initialises the authority directory, or with `-reset` removes every rule after typing `yes` |
| `approvals status` | `sudo /usr/local/bin/weistack approvals status -service` | Shows approval mode, availability, rule count, epoch and waiting requests |
| `approvals rules apply` | `sudo /usr/local/bin/weistack approvals rules apply - -service < rules.json` | Applies approval rules from stdin (file paths are refused under `-service`) |
| `approvals rules show` | `sudo /usr/local/bin/weistack approvals rules show -service` | Prints the active `rules.json` byte for byte |
| `obs adopt` | `sudo /usr/local/bin/weistack obs adopt -dry-run -service` | Says where buckets made without a known key stand, or without `-dry-run` adopts those named |
| `backup` | `sudo /usr/local/bin/weistack backup -service -out backup.tar.gz` | Archives the data directory to `-out FILE` or stdout (`backup - -service`) |
| `restore` | `sudo /usr/local/bin/weistack restore - -service < backup.tar.gz` | Restores an archive from stdin; see [Restore, journal and rollback](#8-restore-journal-and-rollback) |
| `audit verify` | `sudo /usr/local/bin/weistack audit verify -service` | Verifies the service's hash-chained audit log |
| `audit tail` | `sudo /usr/local/bin/weistack audit tail -n 50 -service` | Reads recent audit events (`-follow` and `-output json` supported) |
| `agent create` | `sudo /usr/local/bin/weistack agent create builder -policy operator -service -out builder.json` | Writes the agent file to `-out FILE` or stdout, and the summary to stderr; `-policy-file -` reads stdin |
| `agent list` | `sudo /usr/local/bin/weistack agent list -service` | Lists agents |
| `agent suspend` | `sudo /usr/local/bin/weistack agent suspend builder -service` | Suspends an agent |
| `agent resume` | `sudo /usr/local/bin/weistack agent resume builder -service` | Resumes an agent |
| `agent revoke` | `sudo /usr/local/bin/weistack agent revoke builder -now -service` | Revokes the agent on the server; does not touch files owned by other OS users (remove the agent file from the agent's OS user yourself) |

Under `-service`, WeiStack refuses:

- any server flag except `-output` (and `-lan` for `ca`);
- file paths passed to the service user: `-agents-dir`, `-policy-file` other
  than `-`, `approvals rules apply` FILE other than `-`, `backup` FILE other
  than `-` (unless `-out FILE` is given), and `restore` FILE other than `-`;
- `agent create -service -output json` (stdout carries the agent JSON);
- writing `backup - -service` or `agent create -service` directly to a
  terminal stdout.

### Approvals witness, missing record, and systemd drop-in

If you never use approval rules, the service writes no approvals files. Once `approvals init -service` or
`approvals rules apply - -service` saves an authority record under
`<state>/tls/`:

- **Root's witness (`/etc/weistack/approvals.json`, `0644`, owned by
  root):** records that approvals are in use on this service. The service
  user cannot remove it. If `<state>/tls/authority/` and
  `<state>/tls/authority.created` are removed while this file exists, the
  installed service refuses to start (`the approvals record is missing`).
- **Linux systemd drop-in
  (`/etc/systemd/system/weistack.service.d/approvals.conf`, `0644`, owned
  by root):** runs `ExecStartPre=<binary> approvals check` before starting
  the service (reloaded without restarting the running service).
  WeiStack v0.7 and older do not know `approvals`, so the check fails and
  the service does not start silently without your rules. The check also
  fails when `/etc/weistack/service.json` names another binary than the one
  in the drop-in: then an older version was installed from another path. Its
  message in the journal says how to go on.

`service install` writes the drop-in again when one of the two files is
there. It also looks for a record in `<state>/tls/`, for example after you
copied the state directory to a new machine, and then writes both files. A
service that has a record but no `/etc/weistack/approvals.json` logs a
warning at its start: run `service install` again.

**Repairing a missing approvals record:** if you have your own copy of the
state directory, put `<state>/tls/authority/` and
`<state>/tls/authority.created` back from it, and
`<state>/tls/authority.passkey` if it is there, with their owner and modes.
An old copy also brings back a passkey that you revoked since: look at
`sudo /usr/local/bin/weistack approvals list -service` afterwards, and revoke
it again. An archive of `weistack backup` does not help: it leaves
`authority/` out.
Without a copy, reset the record. This command asks you to type `yes`, so
run it on its own:

```bash
sudo /usr/local/bin/weistack approvals init -reset -service
```

Then apply your rules again, and restart the service:

```bash
sudo /usr/local/bin/weistack approvals rules apply - -service < rules.json
sudo systemctl restart weistack.service
```

On macOS, replace `/usr/local/bin/weistack` with
`/usr/local/libexec/weistack/weistack` and restart with
`sudo launchctl kickstart -k system/com.weistack.weistack`.

**Going back to WeiStack v0.8 or older (Linux):** these versions refuse the
approval page's socket and do not start with it. Uninstall with this version
first, which keeps your data, and then install the older one:

```bash
sudo /usr/local/bin/weistack service uninstall
```

Once `approvals enroll` has run, v0.8 does not start with this data, also when
its code was never used. `approvals init -reset` with this version ends that
as long as there is no passkey, and removes the rules. v0.7 and older would
start and ignore the rules and every passkey; only the drop-in below stops
them.

**Going back to WeiStack v0.7 on purpose (Linux):** to run an older
version without approvals, remove the drop-in and reload systemd:

```bash
sudo rm /etc/systemd/system/weistack.service.d/approvals.conf
sudo systemctl daemon-reload
```

`service uninstall -purge` of v0.7 does not know the two files and leaves
them. If you install this version again after that, the service does not
start, because its record is missing. Before that install, remove both files:

```bash
sudo rm -f /etc/weistack/approvals.json /etc/systemd/system/weistack.service.d/approvals.conf
sudo systemctl daemon-reload
```

On macOS there is only `/etc/weistack/approvals.json`.

See [approvals](approvals.md#going-back-to-v07) for what the drop-in does
and does not cover.

## 7. Secret outputs (`-out FILE` and pipelines)

Backup archives hold the vault key, and agent files hold the agent's
bootstrap key. Keep both as private as the state directory.

Both `backup` and `agent create` accept `-out FILE` (with or without
`-service`):

```bash
sudo /usr/local/bin/weistack backup -service -out before-upgrade.tar.gz
sudo /usr/local/bin/weistack agent create builder -policy operator -service -out builder.json
```

`-out FILE` opens the file with `O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW` and mode
`0600` regardless of your shell `umask`: it refuses if the path already
exists or is a symlink, and removes the file if the command fails. Under
`-service`, the parent opens `-out FILE` before dropping privileges and hands
only the file descriptor to the child, so no privileged process writes into a
path chosen by the service user.

To write an agent file directly into another local user's agents directory
without root writing into that user's home, pipe stdout into a command run as
that user with `umask 077` and atomic replacement:

**Linux** (`$HOME/.config/weistack/agents`):

```bash
sudo /usr/local/bin/weistack agent create builder -service -policy operator |
  sudo -H -u alice sh -c 'umask 077; d="$HOME/.config/weistack/agents"; mkdir -p "$d"; f="$d/builder.json"; cat > "$f.tmp" && [ -s "$f.tmp" ] && python3 -m json.tool "$f.tmp" >/dev/null && mv -f "$f.tmp" "$f" || { rm -f "$f.tmp"; exit 1; }'
```

**macOS** (`$HOME/Library/Application Support/weistack/agents`):

```bash
sudo /usr/local/libexec/weistack/weistack agent create builder -service -policy operator |
  sudo -H -u alice sh -c 'umask 077; d="$HOME/Library/Application Support/weistack/agents"; mkdir -p "$d"; f="$d/builder.json"; cat > "$f.tmp" && [ -s "$f.tmp" ] && python3 -m json.tool "$f.tmp" >/dev/null && mv -f "$f.tmp" "$f" || { rm -f "$f.tmp"; exit 1; }'
```

## 8. Restore, journal and rollback

```bash
sudo sh -c '/usr/local/bin/weistack restore - -service < "$1"' _ backup.tar.gz
```

When a backup was created with `sudo ... backup -service -out`, the archive is
owned by `root` with mode `0600`, so open it inside `sudo` (as shown above)
rather than redirecting `< backup.tar.gz` from an unprivileged shell.

`restore - -service` keeps downtime to the directory rename and recovers from
bad archives or crashes automatically:

1. **Lock:** takes an exclusive lock on `<state>/restore.lock` (`flock`) for
   the whole restore. A second concurrent `restore -service` exits `5`
   (`another restore is running`), and a concurrent daemon start refuses
   until the swap finishes.
2. **Unpack while running:** unpacks stdin as the service user into
   `<state>/data.restoring-<STAMP>` while WeiStack keeps serving. Archives
   made with `-vault-key-file` (no embedded vault key) or corrupt archives
   are refused and cleaned up without stopping the service.
3. **Journal (`prepared`):** writes `<state>/restore.json` (mode `0600`,
   fsynced) with the restore stamp and phase `prepared`.
4. **Stop, swap, start and prove:** stops the service (and sockets on Linux),
   renames `data` to `data.before-restore-<STAMP>` and
   `data.restoring-<STAMP>` to `data`, records phase `swapped`, starts the
   service, and runs the CA-key proof. On a proven start, records phase
   `started`.
5. **Automatic rollback:** if the restored data fails to start or fails the
   proof, `restore -service` stops the service, moves the broken `data` to
   `data.failed-restore-<STAMP>`, moves `data.before-restore-<STAMP>` back to
   `data`, records phase `undone`, restarts and proves the old data, and
   exits `5` naming `data.failed-restore-<STAMP>`.
6. **Crash reconciliation:** if the machine or process crashes mid-swap, the
   next `restore -service` or daemon start reconciles `<state>/restore.json`
   against the directories on disk under `<state>/restore.lock`. Rollback to
   the known-good `data.before-restore-<STAMP>` always beats serving unproved
   data; if the directories cannot be placed safely, the daemon refuses to
   start (exit `5`) rather than creating an empty `data` directory.
7. **Post-restore review:** after a proven start, `restore -service` lists
   every restored account, IAM user, access key, agency and agent (noting any
   additional accounts whose principals the default administrator cannot
   list), writes `<state>/review-pending.json` (mode `0600`), and removes
   `restore.json`. If a crash interrupted the command after `started` before
   the review ran, finish it with:

   ```bash
   sudo /usr/local/bin/weistack restore -service -review <STAMP>
   ```

WeiStack never deletes `data.before-restore-*` or `data.failed-restore-*`.
Remove them once you have verified the restored service.

### Moving a same-user install into the service

Move existing `-persist` data into the service in three steps:

```bash
# 1. Back up as your existing user (creates mode 0600 archive)
weistack backup -out migration.tar.gz

# 2. Install the service
sudo /usr/local/bin/weistack service install -- -lan

# 3. Restore into the service and review the listed principals
sudo /usr/local/bin/weistack restore - -service < migration.tar.gz
```

The database, OBS objects, audit log and vault key carry over. The
administrator keys and both CAs are new (backups do not include the TLS
directory), so clients must trust the new CAs. Approval rules are not in a
backup either: apply them again with `approvals rules apply - -service`.
Because the old data was writable by your regular user, inspect every
principal listed by `restore -service` before resuming work.

## 9. Rotating CAs (`ca rotate -service`) and `ca.prev`

```bash
sudo /usr/local/bin/weistack ca rotate -service          # rotate both proxy and LAN CAs
sudo /usr/local/bin/weistack ca rotate proxy -service    # proxy CA only
sudo /usr/local/bin/weistack ca rotate lan -service      # LAN CA only
```

Rotation uses a staged generation switch so an interrupted rotation never
leaves half a CA:

1. Writes the new key (`0600`) and certificate (`0644`) into `<tls>/ca.next/`
   (or `lan-ca.next/`) and fsyncs them.
2. Moves the previous live pair into `<tls>/ca.prev/` (or `lan-ca.prev/`)
   and moves the new pair into place.
3. Restarts the service (`systemctl restart weistack.service` on Linux,
   keeping sockets open; `launchctl kickstart -k system/com.weistack.weistack`
   on macOS) and runs the CA-key proof against the new CA.

If a crash interrupts the switch, the next start reconciles automatically by
checking pair validity (both files present and matching public/private keys):
it uses the live pair if valid, finishes the switch from `ca.next/` if valid,
or restores `ca.prev/` if valid.

After rotating, distribute the new certificate (`ca -service` / `ca -lan
-service`) to clients and re-create agent files that embed the old CA.

### Rolling back with `ca.prev`

`ca.prev/` (and `lan-ca.prev/`) is kept until the next rotation. If clients
still trust the previous CA and you need to roll back by hand:

**Linux (proxy CA):**

```bash
sudo systemctl stop weistack.service
sudo -u weistack sh -c 'cp -p /var/lib/weistack/tls/ca.prev/ca.pem /var/lib/weistack/tls/ca.pem && cp -p /var/lib/weistack/tls/ca.prev/ca-key.pem /var/lib/weistack/tls/ca-key.pem'
sudo systemctl start weistack.service
```

For the LAN CA, copy `lan-ca.prev/lan-ca.pem` and `lan-ca.prev/lan-ca-key.pem`
instead. On macOS, use `_weistack`,
`/Library/Application Support/WeiStack/tls`, and
`sudo launchctl kickstart -k system/com.weistack.weistack`.

## 10. Uninstalling and `-purge`

Preview any uninstall without root using `-print`:

```bash
/usr/local/bin/weistack service uninstall -print
/usr/local/bin/weistack service uninstall -purge -print
```

### Standard uninstall (keeps data and user)

```bash
sudo /usr/local/bin/weistack service uninstall
```

Stops and disables the service (and sockets on Linux), and removes only the
units or plist recorded in `/etc/weistack/service.json`. The state directory,
log directory (macOS), service user and group, `/etc/weistack/service.json`,
and the binary are kept.

### Full removal (`-purge -yes`)

```bash
sudo /usr/local/bin/weistack service uninstall -purge -yes
```

`-purge` requires `-yes` (without `-yes`, it exits `2` and lists every path
that would be removed). It removes the units or plist, the state directory,
the log directory (macOS), the service user and group,
`/etc/weistack/approvals.json` and `/etc/systemd/system/weistack.service.d/approvals.conf`
(removing `/etc/systemd/system/weistack.service.d` if it is then empty)
when approvals have been used, and finally `/etc/weistack/service.json`.
Removal never follows symlinks, and the binary is always left in place for
you to remove yourself.

### What `-purge` refuses

Before stopping or deleting anything, `-purge` walks every mounted local
filesystem (without crossing filesystems or following symlinks; skipping
virtual mounts such as `proc`, `sysfs`, `devtmpfs` and `/run`, as well as the
managed state and log directories):

- **Files owned by the service user outside its managed directories:** if the
  service user's UID owns any file elsewhere on the system, `-purge` exits
  `5`, lists those paths, and changes nothing. This prevents a future system
  user from inheriting orphaned files if the UID is reused. Remove or
  re-own those files and run `-purge -yes` again.
- **Unreadable directories or unscanned network filesystems:** network mounts
  are not walked (they could hang or reach another host), and some
  directories may not be readable. If either list is non-empty, `-purge`
  exits `5`, reports `unread` and `unscanned`, and changes nothing. After
  checking those locations, pass `-purge-unread-ok` to proceed:

  ```bash
  sudo /usr/local/bin/weistack service uninstall -purge -yes -purge-unread-ok
  ```

## 11. What the service guarantees, and what it does not

### Guaranteed

- **Dedicated non-root account:** WeiStack runs as `weistack` (Linux) or
  `_weistack` (macOS) with no login shell.
- **Private state:** the state directory is mode `0700` and files created
  inside it use `umask 0077` (the public `tls/ca.pem` and `tls/lan-ca.pem`
  certificates are `0644` inside the `0700` tree; private keys stay `0600`).
- **Root-owned chain:** the binary, units/plist, `/etc/weistack/service.json`
  and every directory above them are owned by root and not group- or
  other-writable. `-service` checks the binary's path and SHA-256 on every
  run.
- **Fail-closed defaults:** `-iam=enforce` and `-proxy-passthrough=none` are
  always set.
- **Port ownership:** on Linux, systemd holds the sockets from boot and
  across restarts (and even while the service fails), leaving only three
  one-off gaps (adopting an example install, adding/removing `-lan`, and the
  `restore -service` directory swap), each followed by the CA-key proof. On
  both platforms, every `-service` request proves the CA key on every
  connection.

To check these guarantees from an agent's OS user, run
`sudo -u agentuser weistack doctor -require separated`
([isolation](isolation.md)).

### Not guaranteed

- **Root and `sudo`:** root and any user with `sudo` can read everything. If
  an AI agent runs as a user with passwordless `sudo` (`NOPASSWD`) or can
  reuse an active `sudo` timestamp, it can reach WeiStack's state.
- **System logs:** members of `systemd-journal` (and `adm`/`wheel` where
  configured) can read `journalctl -u weistack`. WeiStack never logs secrets.
- **Agents sharing one OS user:** agents running under the same OS account
  can read each other's agent files.
- **macOS sandboxing and socket activation:** macOS has no supported daemon
  sandbox, so isolation rests on the `_weistack` user and file modes. Without
  launchd socket activation, another local user holding port `8780` at boot
  or during a restart is detected (not prevented): the daemon fails closed
  (`WEISTACK_REQUIRE_LOOPBACK=1` exits rather than serving without `[::1]`)
  and `-service` exits `5` naming the failure (inspect with
  `sudo lsof -nP -iTCP:8780 -sTCP:LISTEN`). On macOS, prefer `127.0.0.1` over
  `localhost` for clients, and verify TLS through the proxy CA.
- **IPv6 enabled after Linux install:** if a Linux host gains IPv6 loopback
  after install, the service refuses to start until you re-run
  `sudo /usr/local/bin/weistack service install`.

## 12. Set up an AI agent on the same machine

This sets up one agent, `builder`, from start to finish. WeiStack runs as
its own OS user, the agent runs as another, `agentuser`, and the agent
reaches WeiStack only through the API, with its own rights. For more
agents, repeat steps 2 to 6 with another agent name and another OS user:
agents that share an OS user can read each other's files.

Run steps 1 to 4 from your own account, which has `sudo`. Run steps 5 and
6 as `agentuser`. The commands are for Linux; see
[on macOS](#on-macos) for what differs.

| The agent's client needs | Where it comes from |
| --- | --- |
| WeiStack's URL | `endpoint` in the agent file: `http://127.0.0.1:8780`, or the `-port` you installed with |
| Credentials | A session, started with the bootstrap key in the agent file. `weistack mcp` starts and renews it for you; for an SDK or a CLI, step 6 starts it |
| WeiStack's CA, for HTTPS through the proxy | `ca` in the agent file |

### Step 1: install the service

```bash
sudo install -m 0755 weistack /usr/local/bin/weistack
sudo /usr/local/bin/weistack service install
```

The service always runs with `-iam=enforce`, so the agent is held to its
rights.

### Step 2: create the agent's OS user

```bash
sudo useradd -m -s /bin/bash agentuser
```

Do not give it a password, `sudo` rules or membership of groups such as
`sudo`, `wheel` or `docker`: doctor fails on each of them.

### Step 3: create the agent and place its file

Your account runs `agent create`; `agentuser` writes the file into its own
home, readable only by itself:

```bash
sudo /usr/local/bin/weistack agent create builder -service -policy operator |
  sudo -H -u agentuser sh -c 'umask 077; d="$HOME/.config/weistack/agents"; mkdir -p "$d"; f="$d/builder.json"; cat > "$f.tmp" && [ -s "$f.tmp" ] && python3 -m json.tool "$f.tmp" >/dev/null && mv -f "$f.tmp" "$f" || { rm -f "$f.tmp"; exit 1; }'
```

`operator` allows everything but IAM. Use `readonly`, or your own policy,
for an agent that needs less: see [rights](agents.md#rights).

### Step 4: check the separation, before the agent starts

```bash
(cd / && sudo -u agentuser -H /usr/local/bin/weistack doctor -require separated)
```

A good result says `level: Checked, separated`, shows `pass` on every line
and exits `0`. On any `fail`, fix what the line names and run it again.
[Isolation](isolation.md) explains each check.

### Step 5: connect an MCP client

Open a shell as the agent's user:

```bash
sudo -iu agentuser
```

First check that the agent can start a session:

```bash
/usr/local/bin/weistack mcp builder </dev/null
```

It prints nothing and exits `0`. If it cannot reach WeiStack, or the agent
is suspended or revoked, it says so.

Then give your MCP client that command. It needs no URL and no keys:
`weistack mcp` finds both in `~/.config/weistack/agents/builder.json`. In
Claude Code, for one:

```bash
claude mcp add --scope user weistack -- /usr/local/bin/weistack mcp builder
```

Other clients take the same thing as JSON:

```json
{"mcpServers": {"weistack": {"command": "/usr/local/bin/weistack", "args": ["mcp", "builder"]}}}
```

Install and start the client as `agentuser`, not from your own account.
Ask it to call `weistack_whoami`: a good result names the agent `builder`,
its policy `operator`, and when its session expires.

### Step 6: or use an SDK or Terraform

The keys in the agent file cannot call services: their only right is to
start a session. This script starts one with Huawei's Python SDK and
prints the environment that clients read. Still as `agentuser`, save it as
`~/weistack-session.py`:

```python
import json, os, pathlib, shlex, sys

from huaweicloudsdkcore.auth.credentials import BasicCredentials
from huaweicloudsdkcore.http.http_config import HttpConfig
from huaweicloudsdksts.v1 import AssumeAgencyReqBody, AssumeAgencyRequest, StsClient

path = pathlib.Path(sys.argv[1]).resolve()
agent = json.loads(path.read_text())
ca = path.with_suffix(".ca.pem")
ca.write_text(agent["ca"])

proxy = agent["endpoint"]  # http://127.0.0.1:8780
config = HttpConfig.get_default_config()
config.proxy_protocol = "http"
config.proxy_host, port = proxy.removeprefix("http://").rsplit(":", 1)
config.proxy_port = int(port)
config.ssl_ca_cert = str(ca)

sts = (StsClient.new_builder()
       .with_credentials(BasicCredentials(agent["access_key"], agent["secret_key"], agent["project_id"]))
       .with_endpoint(f"https://sts.{agent['region']}.myhuaweicloud.com")
       .with_http_config(config).build())
session = sts.assume_agency(AssumeAgencyRequest(body=AssumeAgencyReqBody(
    agency_urn=agent["agency_urn"], agency_session_name=agent["name"],
    duration_seconds=agent["ttl_seconds"]))).credentials

for name, value in {
    # Every *.myhuaweicloud.com request goes to WeiStack, trusting its CA.
    "HTTPS_PROXY": proxy, "https_proxy": proxy, "SSL_CERT_FILE": ca, "REQUESTS_CA_BUNDLE": ca,
    # Huawei's SDKs.
    "HUAWEICLOUD_SDK_AK": session.access_key_id,
    "HUAWEICLOUD_SDK_SK": session.secret_access_key,
    "HUAWEICLOUD_SDK_SECURITY_TOKEN": session.security_token,
    "HUAWEICLOUD_SDK_PROJECT_ID": agent["project_id"],
    # The Terraform provider.
    "HW_ACCESS_KEY": session.access_key_id,
    "HW_SECRET_KEY": session.secret_access_key,
    "HW_SECURITY_TOKEN": session.security_token,
    "HW_REGION_NAME": agent["region"],
    "HW_PROJECT_ID": agent["project_id"],
}.items():
    print(f"export {name}={shlex.quote(str(value))}")
```

Install the SDK (on Debian and Ubuntu, `python3 -m venv` needs the
`python3-venv` package), then load the session into the shell:

```bash
python3 -m venv ~/venv
~/venv/bin/pip install huaweicloudsdksts huaweicloudsdkvpc
eval "$(~/venv/bin/python ~/weistack-session.py ~/.config/weistack/agents/builder.json)"
```

Check it with a call that reads the environment and nothing else:

```bash
~/venv/bin/python -c '
from huaweicloudsdkvpc.v2 import ListVpcsRequest, VpcClient
from huaweicloudsdkvpc.v2.region.vpc_region import VpcRegion
vpc = VpcClient.new_builder().with_region(VpcRegion.value_of("ap-southeast-1")).build()
print(vpc.list_vpcs(ListVpcsRequest()))'
```

On a new service it prints `{"vpcs": []}`.

Terraform's `huaweicloud` provider reads the same shell. Its provider
block needs only the two `skip_check_...` lines from
[getting started](getting-started.md#4-use-huaweis-terraform-provider). Run
`terraform init` without the proxy, because the service passes no other
hosts through:

```bash
env -u HTTPS_PROXY -u https_proxy -u SSL_CERT_FILE terraform init
terraform plan
```

- The session lasts as long as the agent's `-ttl`, an hour by default. When
  it ends, calls fail with `401`: run the `eval` line again.
- Keep this shell for work with WeiStack. For anything else, open another:
  here every HTTPS request goes to WeiStack and only its CA is trusted.
- For other tools, see [connecting clients](clients.md), and use the
  session's keys **and its security token** in place of the example keys.

### What a good setup looks like

From your own account, look at what the agent did:

```bash
sudo /usr/local/bin/weistack agent list -service
sudo /usr/local/bin/weistack audit tail -n 20 -service
```

- `agent list` shows `builder` as `active`.
- `audit tail` shows the agent's calls under
  `assumed-agency:weistack-agent-builder`, not under the administrator.
- `doctor`, run as in step 4, still exits `0`. Run it again whenever
  `agentuser`'s groups, `sudo` rules or installed programs change.

To remove the agent, revoke it, then delete its user and home:

```bash
sudo /usr/local/bin/weistack agent revoke builder -now -service
sudo userdel -r agentuser
```

### On macOS

- The binary is `/usr/local/libexec/weistack/weistack`
  ([step 1](#1-place-the-binary)).
- In step 3, use the macOS pipeline in
  [section 7](#7-secret-outputs--out-file-and-pipelines), with `agentuser`
  in place of `alice`. The agent file is then
  `~/Library/Application Support/weistack/agents/builder.json`: quote that
  path in step 6.
- Create the user with `dscl`, with a `UniqueID` no other user has
  (`dscl . -list /Users UniqueID` lists them):

  ```bash
  sudo dscl . -create /Users/agentuser
  sudo dscl . -create /Users/agentuser UserShell /bin/bash
  sudo dscl . -create /Users/agentuser UniqueID 5011
  sudo dscl . -create /Users/agentuser PrimaryGroupID 20
  sudo dscl . -create /Users/agentuser NFSHomeDirectory /Users/agentuser
  sudo mkdir -p /Users/agentuser
  sudo chown 5011:20 /Users/agentuser
  ```

  To delete it, run `sudo dscl . -delete /Users/agentuser` and
  `sudo rm -rf /Users/agentuser`.
