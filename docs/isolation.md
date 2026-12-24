# Isolation: keeping an AI agent away from WeiStack's secrets

WeiStack holds secrets: its CA key, the vault key that seals stored
secrets, and the database. When an AI agent works on the same machine,
it should reach WeiStack **only through the API**, signed as the agent
and checked under `-iam=enforce`, never by reading those files or the
server's memory.

Two things make that possible:

1. **WeiStack runs as its own OS user,** installed with
   `sudo weistack service install` ([running as a service](service.md)).
   Its files belong to that user and nobody else can read them.
2. **The agent runs as a different, unprivileged OS user,** and
   `weistack doctor`, run as that user, checks that it really cannot get
   in.

[Set up an AI agent on the same machine](service.md#12-set-up-an-ai-agent-on-the-same-machine)
does both, step by step, and connects the agent's client.

## The check

Run doctor **as the agent's OS user**, on the machine that runs WeiStack:

```sh
sudo -u agentuser weistack doctor -require separated
```

On success it prints a report and exits 0:

```text
WeiStack isolation for user agentuser, checked 2026-12-19T10:30:00Z
level: Checked, separated
scope: direct access and the listed privilege routes
  pass  ca-key-open        cannot open /var/lib/weistack/tls/ca-key.pem
  ...
doctor checks direct routes. It cannot rule out a kernel exploit, a root
compromise or a misconfigured backup. See docs/isolation.md.
```

Put this step in the agent's setup, before the agent starts. Any failing
check makes it exit 1 and names the problem and the fix.

- **`-require`** takes `checked` (the server enforces signatures) or
  `separated` (that, and every check below passes).
- **`-output json`** prints the same report as JSON, for scripts.
- **`-url`** points at another server. By default doctor reads the port
  from the service marker, or uses 8780.
- **An unreachable server** makes every check fail and doctor exit 1.

## What the levels mean

| Level | Meaning |
|---|---|
| `Open` | The server runs with `-iam=accept`: any caller can do anything. Nothing about isolation holds. |
| `Checked` | The server runs with `-iam=enforce`: every request is signed and checked against the caller's policies. |
| `Checked, separated` | Checked, and the user doctor ran as **cannot reach WeiStack's files or process directly, and holds none of the privilege routes doctor checks** (listed below). |

`separated` means exactly that sentence, and nothing more. In
particular, it is **not** a proof that the user has no way to become
root. No list of checks can prove that. An unlisted route to root (a
kernel exploit, a root compromise, a misconfigured backup) defeats
separation. That is why every report repeats it.

## What doctor checks

Every check runs as the invoking user. **Pass always means "this user
cannot".** A check whose command is missing, times out or answers
unexpectedly fails as "cannot run", so an unknown is never a pass.

**Direct access** to WeiStack's files and process:

| Check | Passes when |
|---|---|
| `ca-key-open`, `lan-ca-key-open` | the CA keys cannot be opened |
| `admin-credentials-open` | the administrator's access keys (`admin-credentials.json`) cannot be opened |
| `vault-key-open`, `db-open` | the vault key and the database cannot be opened |
| `data-list` | the data directory cannot be listed |
| `state-write` | the state directory cannot be written |
| `server-environ` | the server's environment cannot be read |
| `server-ptrace` | the server cannot be traced or its memory read |
| `core-dumps` | the server cannot leave a core dump the user can read (with systemd-coredump, Ubuntu's Apport or a file path as the crash handler) |
| `server-process` | the server runs as the service user, not as this user, and confirms that its data is under the service's state directory |

Paths come from the service marker. Every path is opened without
following symlinks, one component at a time. A symlink anywhere in it
fails the check, and so does a state directory replaced while doctor
runs.

**Privilege routes,** ways the user could become root or the service
user:

Give the agent a user with **no usable password**: `useradd` creates one
with a locked password, and a macOS user created with `dscl` and no
`passwd` has none. Older sudo (Ubuntu 22.04) and macOS ask for a password
before saying a user has no rules, so doctor can only rule out a
password-guarded sudo rule when there is no password to give it. If you
later set a password or add a sudo rule, run doctor again.

| Route | Fails when |
|---|---|
| `sudo` | `sudo -n true` succeeds, or `sudo -n -l` lists rules, or it asks for a password while the user is in a privileged group or has a usable password (`passwd -S` on Linux, the account's `AuthenticationAuthority` on macOS). If the password state cannot be read, the check cannot run |
| `doas` | `doas -n true` succeeds (no `doas` installed passes) |
| `polkit` | `pkcheck` allows running programs as root or managing systemd units (no polkit installed passes) |
| `container-sockets` | the user can connect to Docker, Podman, containerd, CRI-O, LXD or Incus (no socket passes) |
| `groups` | the user is in `docker`, `lxd`, `incus`, `disk`, `wheel`, `sudo` or `admin` (on macOS, `admin` or `wheel`) |
| `file-capabilities` | a file the user can run grants a capability that reaches the service's files or process (`cap_sys_ptrace`, `cap_dac_override`, `cap_setuid` and others). One exception: snapd's `snap-confine`, at its packaged path, passes when the package manager confirms it is the package's own, unmodified file (`dpkg --verify snapd`, `rpm -V snap-confine`) |
| `setid-binaries` | a setuid or setgid file belongs to no package (on macOS: any outside the sealed system volume) |
| `service-account` | the service user has a login shell, or its `authorized_keys` is readable |

`file-capabilities` and `setid-binaries` look in `/usr`, `/bin`, `/sbin`,
`/opt` and (for capabilities) the user's home directory. They skip
filesystems mounted `nosuid`, where the kernel ignores set-ID bits and
file capabilities. A run usually takes a few seconds; on a large or
slow disk it can take a minute, and doctor says so on a terminal before
it starts.

`groups-note` never fails: it notes membership of `systemd-journal`,
`adm` and `kvm`, which can read logs or use virtualisation but do not
reach WeiStack's secrets.

The JSON report lists every route checked in `routes_checked`, with
`routes_version`, so a script can tell which list a report used.

## What doctor does not check

- **Whether the agent knows root's password.** A sudo policy with
  `rootpw` or `targetpw` asks for root's (or the target user's) password
  instead of the user's, so a user with a locked password can still be
  prompted. Doctor cannot tell those policies apart without root. Anyone
  who knows root's password is root anyway, through `su`, so separation
  assumes the agent does not know it; the service user has no password.

- **The service user's password.** Reading `/etc/shadow` needs root.
  `service install` creates the account with no password and a no-login
  shell, and re-checks that on every upgrade. Doctor checks only the
  shell, which any user can read.
- **Kernel exploits, a root compromise, backups** of WeiStack's data
  readable by the user, and other routes not in the lists above.
- **Other agents under the same OS user.** Two agents that share an OS
  user can read each other's agent files. Give each agent its own user
  for full separation.

## Windows

Doctor runs the server checks only, and prints "separated needs a
separate Windows account; planned after v1.0". `separated` is always
`false` on Windows.

## See also

- [Running WeiStack as a system service](service.md), including what the
  service guarantees and what it does not.
- [AI agents](agents.md): agent identities, rights and sessions.
- [Threat model](threat-model.md).
