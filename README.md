<div align="center">
<img src="https://raw.githubusercontent.com/alterway/sshportal/master/.assets/bastion.jpg" width="20%">

# sshportal
[![GoDoc](https://godoc.org/github.com/alterway/sshportal?status.svg)](https://godoc.org/github.com/alterway/sshportal)
[![Go Report Card](https://goreportcard.com/badge/alterway/sshportal)](https://goreportcard.com/report/alterway/sshportal)
[![License](https://img.shields.io/github/license/alterway/sshportal.svg)](https://github.com/alterway/sshportal/blob/master/LICENSE)
[![GitHub release](https://img.shields.io/github/v/release/alterway/sshportal.svg)](https://github.com/alterway/sshportal/releases)

A transparent SSH bastion: users reach the servers behind it with a plain `ssh` command, without a jump.
</div>

> [!IMPORTANT]
> The [original project](https://github.com/moul/sshportal) is no longer maintained. This fork adds security fixes, bug fixes and a few features, but it is in maintenance mode: only security issues and major bugs are fixed. For a new setup, consider [Teleport](https://github.com/gravitational/teleport) or [Warpgate](https://github.com/warp-tech/warpgate).

---

![Flow Diagram](https://raw.githubusercontent.com/alterway/sshportal/master/.assets/flow-diagram.png)

---

- [How it works](#how-it-works)
- [Installation](#installation)
- [Quick start](#quick-start)
- [Server options](#server-options)
- [Access rules (ACLs)](#access-rules-acls)
- [Session recording and retention](#session-recording-and-retention)
- [Shell commands](#shell-commands)
- [Backup and restore](#backup-and-restore)
- [Healthcheck](#healthcheck)
- [Several instances](#several-instances)
- [SSH client alias](#ssh-client-alias)
- [Features](#features)
- [Limitations](#limitations)
- [Development](#development)

---

## How it works

sshportal is an SSH server. What happens when you connect depends on the user name you give:

| User name | What happens |
|---|---|
| Your own user name or email | You get the administration shell (see [Shell commands](#shell-commands)). |
| The name of a host | sshportal checks the access rules, then connects you to that host. |
| `invite:<token>` | Your public key is linked to the account that received this invitation (refused when the invitations are disabled, see `--disable-invite`). |
| `healthcheck` | sshportal replies `OK` and closes the connection, without authentication. |

So `ssh -p 2222 web1@portal` opens a session on the host named `web1`, and `ssh -p 2222 alice@portal` opens the shell of the user `alice`.

Only the keys of the users are accepted. Any other key is rejected at authentication, so the SSH client tries its next key, and sees `Permission denied` if none is known. An invitation is accepted with the first key offered that doesn't already belong to a user; an invalid or used invitation also gives `Permission denied`. The reason of each rejection is logged by the server (see [Authentication failures](#authentication-failures)).

The main objects, all stored in the database:

- Users are identified by their SSH public keys (user keys). A user can have several keys.
- Hosts are the servers behind the bastion. Each host has a connection URL and a key that sshportal uses to log in to it (password authentication to the hosts is not supported).
- Keys are the private keys sshportal uses to log in to the hosts. Two keys are created with a new database: `default`, used for the hosts, and `host`, the identity of the sshportal server itself.
- User groups and host groups gather users and hosts. Everything starts in a group named `default`.
- ACLs link user groups to host groups and allow or deny access.
- Roles give rights in the shell: `admin` for everything, `listhosts` to list and inspect hosts.

### Default objects

When the database is new (it has no user yet), sshportal creates:

- the `default` key, user group and host group;
- an ACL allowing the `default` user group to reach the `default` host group;
- the first user. It is named after the system user running the server (`root` if it can't be found, `sshportal` with the packages), it has the `admin` role, and its invitation token is printed in the logs. To choose this token, for an automated installation for example, set the `SSHPORTAL_DEFAULT_ADMIN_INVITE_TOKEN` environment variable before the first start. Keep it secret: it gives the admin account to whoever uses it first. To give it a public key instead, without invitation, set `SSHPORTAL_DEFAULT_ADMIN_KEY` to this key (`ssh-ed25519 AAAA... comment`); this is required when the invitations are disabled (`--disable-invite`), otherwise the first start fails.

These objects are not created again afterwards: you can remove or rename them. Without the `default` key, `host create` needs `--key`. Without the `default` groups, `host create`, `user create` and `user invite` without `--group` create the host or the user in no group, so without any access.

The `host` key is the exception: sshportal can't start without it. If it is missing, a new one is generated at startup, with a warning in the logs, and the SSH clients see a changed host key. Don't remove it.

---

## Installation

### Debian and RedHat packages

The packages are the recommended way: they install a hardened systemd service, a SELinux module when SELinux is enforced, a logrotate rule that keeps the audit logs for one year, and a systemd timer that deletes session recordings older than one year. See [`packaging`](packaging).

Download them from the [releases page](https://github.com/alterway/sshportal/releases).

By default the data is stored in a SQLite database (`/var/lib/sshportal/sshportal.db`). The package can instead create a `sshportal` MariaDB database, if `mariadb-server` is installed first (it is not a hard dependency).

Debian-based distributions:

```bash
# with SQLite
DEBIAN_FRONTEND=noninteractive apt install -y ./sshportal_x.x.x_xxx.deb

# with MariaDB (the question is also asked when installing interactively)
apt install --no-install-recommends -y mariadb-server
DEBIAN_FRONTEND=noninteractive SSHPORTAL_MARIADB_SETUP=true apt install --no-install-recommends -y ./sshportal_x.x.x_xxx.deb
```

RedHat-based distributions:

```bash
# with SQLite
dnf install -y ./sshportal_x.x.x_xxx.rpm

# with MariaDB
dnf install -y --setopt=install_weak_deps=False mariadb-server
SSHPORTAL_MARIADB_SETUP=true dnf install --setopt=install_weak_deps=False ./sshportal_x.x.x_xxx.rpm
```

The service listens on port 2222. Its settings are in `/etc/systemd/system/sshportal.service.d/custom.conf`, as environment variables (see [Server options](#server-options)). The audit logs go to `/var/log/sshportal/audit/audit.log` and the session recordings to `/var/log/sshportal/session/`.

### Docker

An image is built for each release on the [GitHub registry](https://github.com/alterway/sshportal/pkgs/container/sshportal).

```bash
# start a server in the background; the current directory is mounted to keep the SQLite database
docker run -p 2222:2222 -d --name=sshportal -v "$(pwd):$(pwd)" -w "$(pwd)" ghcr.io/alterway/sshportal:latest

# read the logs to get the invitation token of the first user
docker logs -f sshportal
```

Nothing deletes the old session recordings in a container: clean up the `--logs-location` directory yourself.

A Helm chart is available in [`helm/sshportal`](helm/sshportal).

### From the sources

```bash
go build -o sshportal .
./sshportal server
```

---

## Quick start

1. Start the server and read the invitation token in its output (or in `/var/log/sshportal/audit/audit.log` with the packages):

   ```console
   2023/09/01 15:03:18 info: system migrated
   2023/09/01 15:03:18 info: 'sshportal' user created. Run 'ssh localhost -p 2222 -l invite:6tUguNFYxeOxdx0N' to associate your public key with this account
   2023/09/01 15:03:18 info: SSH Server accepting connections on :2222, idle-timout=0s
   ```

2. Link your SSH public key to this first user, which is the administrator:

   ```console
   $ ssh localhost -p 2222 -l invite:6tUguNFYxeOxdx0N
   Welcome sshportal!

   Your key is now associated with the user "sshportal@localhost".
   ```

3. Open the shell. Without a command you get an interactive prompt; with a command, it runs and exits:

   ```console
   $ ssh sshportal@localhost -p 2222
   config>
   ```

4. Add a host. Unless you give a name with `--name`, it is named after the first part of its host name (`foo` here), or after its IP address:

   ```console
   config> host create bart@foo.example.org
   1
   ```

5. Allow sshportal on this host, by adding its `default` key to the `authorized_keys` of `bart`. `key setup` prints the command to do it:

   ```console
   ssh bart@foo.example.org "$(ssh sshportal@localhost -p 2222 key setup default)"
   ```

6. Connect to the host through sshportal:

   ```console
   $ ssh localhost -p 2222 -l foo
   bart@foo>
   ```

7. Add other users. This creates an account in sshportal only, not on the hosts. Either with their public key:

   ```console
   config> user create --key "ssh-ed25519 AAAAC3Nza... bob@laptop" bob@example.com
   User 2 created, with 1 key(s).
   ```

   or with an invitation, the user then links their own key:

   ```console
   config> user invite bob@example.com
   User 2 created.
   To associate this account with a key, use the following SSH user: 'invite:NfHK5a84jjJkwzDk'.
   ```

Demo:
![sshportal demo](https://github.com/alterway/sshportal/raw/master/.assets/demo.gif)

---

## Server options

`sshportal server` takes these options. Each one can also be set with its environment variable.

| Option | Environment variable | Default | Description |
|---|---|---|---|
| `--bind-address`, `-b` | `SSHPORTAL_BIND` | `:2222` | Address and port the SSH server listens on. |
| `--db-driver` | `SSHPORTAL_DB_DRIVER` | `sqlite3` | Database type: `sqlite3`, `mysql` (also for MariaDB) or `postgres`. |
| `--db-conn` | `SSHPORTAL_DATABASE_URL` | `./sshportal.db?_fk=1` | Database connection string. With MySQL or MariaDB, add `parseTime=true`, for example `user:pass@tcp(host:3306)/sshportal?charset=utf8&parseTime=true&loc=Local`. |
| `--aes-key` | `SSHPORTAL_AES_KEY` | none | Key used to encrypt the private keys stored in the database. 16, 24 or 32 characters. The keys saved while it is set are encrypted; those saved before stay in clear. Keep it safe: without it, the encrypted data can't be read. A warning is logged at startup when it is not set. |
| `--aes-key-file` | `SSHPORTAL_AES_KEY_FILE` | none | Reads the AES key from this file instead (trailing newline ignored), to keep it out of the environment and the process list. Exclusive with `--aes-key`. A warning is logged if the file is accessible by other users. |
| `--logs-location` | `SSHPORTAL_LOGS_LOCATION` | `./log` | Directory of the session recordings. |
| `--node-name` | `SSHPORTAL_NODE_NAME` | the host name | Name of this instance, recorded with its sessions. See [Several instances](#several-instances). |
| `--idle-timeout` | none | `0` | Closes the connections inactive for this long, for example `30m`. `0` disables it. |
| `--acl-check-cmd` | `SSHPORTAL_ACL_CHECK_CMD` | none | External command that makes the final access decision. See [Access rules](#access-rules-acls). |
| `--disable-invite` | `SSHPORTAL_DISABLE_INVITE` | `false` | Disables the invitations on this instance: `user invite`, `user update --gen_invite` and the `invite:<token>` logins are refused, the users are created with `user create --key`. The pending invitations stay in the database, unusable on this instance. With a new database, set `SSHPORTAL_DEFAULT_ADMIN_KEY` (see [Default objects](#default-objects)). |
| `--auth-max-failures` | `SSHPORTAL_AUTH_MAX_FAILURES` | `20` | Authentication failures after which an address is banned. `0` disables the ban. See [Authentication failures](#authentication-failures). |
| `--auth-ban-duration` | `SSHPORTAL_AUTH_BAN_DURATION` | `15m` | How long an address is banned, and the period over which its failures are counted. |
| `--access-check-interval` | `SSHPORTAL_ACCESS_CHECK_INTERVAL` | `1m` | How often the access of the open sessions to the hosts is checked again. `0` disables the checks. See [Open connections](#open-connections). |
| `--session-retention-duration` | `SSHPORTAL_SESSION_RETENTION_DURATION` | `240h` (10 days) | How long the closed sessions are kept in the database. |
| `--session-cleanup-interval` | `SSHPORTAL_SESSION_CLEANUP_INTERVAL` | `12h` | How often the old sessions are deleted from the database. `0` disables the cleanup. |
| `--session-cleanup-batch-size` | `SSHPORTAL_SESSION_CLEANUP_BATCH_SIZE` | `5000` | Sessions deleted per transaction. `0` deletes them all in one transaction. |
| `--session-cleanup-batch-pause` | `SSHPORTAL_SESSION_CLEANUP_BATCH_PAUSE` | `200ms` | Pause between two batches, to spare the database and its replication. |

Durations are written like `90s`, `30m` or `240h`.

The `SSHPORTAL_DEFAULT_ADMIN_INVITE_TOKEN` and `SSHPORTAL_DEFAULT_ADMIN_KEY` environment variables set the invitation token or the public key of the first user, when the database is new (see [Default objects](#default-objects)).

The program has two other commands: `sshportal healthcheck` (see [Healthcheck](#healthcheck)) and `sshportal --version`.

---

## Access rules (ACLs)

When a user connects to a host, sshportal looks for the ACLs that are linked both to one of the user's groups and to one of the host's groups, and that are currently valid (between their optional start and end dates).

- If there are none, access is denied.
- Otherwise, the ACL with the smallest weight decides: `allow` or `deny`. At equal weight, `deny` wins.

With a new database, an ACL allows the `default` user group to reach the `default` host group. As new users and hosts go to these groups by default, everyone can reach every host until you change this ACL or the groups.

Dates are written `YYYY-MM-DD HH:MM`, in the server's time zone, for example `acl create --ug interns --hg web --inception "2026-01-05 08:00" --expiration "2026-03-31 18:00"`.

### External check command

With `--acl-check-cmd`, sshportal runs this command after its own decision, and the command has the last word. It receives three arguments:

1. the decision of sshportal: `allow` or `deny`;
2. the user, as JSON;
3. the host, as JSON.

It must print `allow` or `deny`. If it fails, takes more than 2 seconds or prints anything else, the decision of sshportal is kept.

### Open connections

The access is checked again while a connection is open:

- In the shell, the user is loaded again before each command: a role removed (`user update --unassign-role admin`) applies to the next command, and the shell is closed if the user or the key of the connection was removed.
- The sessions to the hosts are checked every `--access-check-interval` (1 minute by default): the connection is closed, and the reason recorded with the session, if the user or its key was removed, the host or one of its hops removed, or the ACLs no longer allow the host or one of its hops (ACL expired, changed or removed, user or host out of the groups). `--acl-check-cmd` runs at each check. A check that fails because of the database (unavailable...) is logged and keeps the session.

---

## Authentication failures

Each rejected authentication is logged, in a format usable by fail2ban:

```text
Auth failed: sshUser="alice" remote="192.0.2.10" reason="unknown key"
Auth failed: sshUser="invite:abc" remote="192.0.2.10" reason="invalid invitation token"
Auth ban: remote="192.0.2.10" failures=20 duration=15m0s
```

The failures are unknown keys, invalid or disabled invitations, invitations with a key already associated with a user, and passwords (only the `healthcheck` user logs in with a password). After `--auth-max-failures` failures within `--auth-ban-duration`, the address is banned for `--auth-ban-duration`: its connections are closed at once. A successful login resets the count of its address, so that the keys an SSH agent offers before the right one don't ban their user. The counts are kept in memory, per instance.

Behind a load balancer or a NAT that doesn't keep the client address, all the clients share one address, and a few failures would ban them all: disable the ban (`--auth-max-failures 0`) there and rely on the load balancer.

The invitation tokens are stored hashed (SHA-256) in the database: they are only shown when they are created (`user invite`, `user update --gen_invite`, and the first admin's in the logs). `user ls` only tells whether a user has a pending invitation. The tokens in clear of an older database or backup are hashed by the upgrade or the restore.

## File permissions

At startup, sshportal restricts its umask (`027`): the files it creates, the SQLite database and the session recordings, are not readable by the other users of the system. It logs a warning when the session recordings directory, the SQLite database or the AES key file are accessible by every user (the AES key file: by anyone but its owner).

## Session recording and retention

Each connection to a host creates a session, listed by `session ls`. What is recorded depends on the logging mode of the host (`host create --logging` or `host update --logging`):

| Mode | Recorded |
|---|---|
| `everything` (default) | The whole terminal session, in [ttyrec](https://en.wikipedia.org/wiki/Ttyrec) format. Replay it with `ttyplay`. |
| `input` | Only what the user types. |
| `disabled` | Nothing. |

Tunnels (port forwarding) are logged too. The files are written in `--logs-location`, one per channel, named `<host>-<user>-<channel type>-<session ID>-<date>`.

Retention:

- In the database, the closed sessions are deleted after `--session-retention-duration` (10 days by default). The audit events (`event ls`) are not deleted.
- The recording files are not deleted by sshportal. With the packages, a systemd timer deletes those older than one year. Elsewhere, delete them yourself.

---

## Shell commands

Run `help` in the shell, or add `--help` to any command, to get its options.

Most commands need the `admin` role. Users with the `listhosts` role can run `host ls` and `host inspect`. Everyone can run `version`, `help` and `exit`.

Objects are designated by their ID or their name (or email, for users). Every action in the shell is recorded as an event.

The `ls` commands share these options: `--latest` (`-l`) shows only the most recent item, `--quiet` (`-q`) shows only the IDs, `--limit` (`-n`) sets how many items are shown (250 by default, `0` for no limit). The `inspect` commands print the full objects as JSON.

### host

| Command | Description |
|---|---|
| `host create [options] [ssh://]<user>@<host>[:<port>]` | Adds a host. Only the `ssh` scheme is accepted, and no password in the URL. Options: `--name`, `--key` (key to use, `default` if not set), `--hop` (another host to go through to reach this one), `--logging` (see [Session recording](#session-recording-and-retention)), `--group` (host groups, repeatable), `--comment`. |
| `host update [options] HOST...` | Changes hosts. Options: `--name`, `--url`, `--key`, `--hop`, `--unset-hop`, `--logging`, `--assign-group`, `--unassign-group`, `--comment`, and `--reset` to forget the host key learned at the first connection (needed after the host's key changed). |
| `host ls`, `host inspect HOST...`, `host rm HOST...` | Lists, shows or removes hosts. |

The SSH key of a host is learned at the first connection, then checked at the next ones, for all users.

### hostgroup and usergroup

| Command | Description |
|---|---|
| `hostgroup create --name NAME [--comment TEXT]` | Adds a host group. |
| `hostgroup update [--name NAME] [--comment TEXT] HOSTGROUP...` | Renames or comments host groups. |
| `hostgroup ls`, `hostgroup inspect`, `hostgroup rm` | Lists, shows or removes host groups. |

`usergroup` has the same commands, for user groups.

### acl

| Command | Description |
|---|---|
| `acl create [options]` | Adds an ACL. Options: `--usergroup` (`--ug`) and `--hostgroup` (`--hg`), repeatable; `--action allow` (default) or `deny`; `--weight` (priority, the smallest wins, default 0); `--inception` and `--expiration` (validity dates); `--comment`. |
| `acl update [options] ACL...` | Changes ACLs. Options: `--action`, `--weight`, `--inception`, `--unset-inception`, `--expiration`, `--unset-expiration`, `--assign-usergroup`, `--unassign-usergroup`, `--assign-hostgroup`, `--unassign-hostgroup`, `--unset-pattern`, `--comment`. |
| `acl ls`, `acl inspect`, `acl rm` | Lists, shows or removes ACLs. |

Host patterns are not implemented yet: `acl create` and `acl update` refuse the `--pattern` option. ACLs created with a pattern by an older version still only apply to their host groups; a warning lists them at startup, and `acl update --unset-pattern` removes their pattern.

### user

| Command | Description |
|---|---|
| `user create [--name NAME] [--group USERGROUP...] [--key KEY...] [--comment TEXT] <email>` | Creates a user without invitation. `--key` (repeatable) gives a public key in the authorized_keys format; a key already used by a user is refused. Without key, add one later with `userkey create`. The name defaults to the part of the email before `@`. An unknown `--group` is refused. |
| `user invite [--name NAME] [--group USERGROUP...] [--comment TEXT] <email>` | Creates a user and prints its invitation (`invite:<token>`). The user connects once with it to link a public key: the first key offered that doesn't belong to a user yet, linked once the connection is authenticated. An unknown `--group` is refused. Refused with `--disable-invite`. |
| `user update [options] USER...` | Changes users. Options: `--name`, `--email`, `--assign-role` and `--unassign-role` (`admin`, `listhosts`), `--assign-group` and `--unassign-group`, `--gen_invite` (new invitation token, printed once, refused with `--disable-invite`), `--remove_invite`. Removing the admin role of the last admin is refused. |
| `user ls`, `user inspect`, `user rm` | Lists, shows or removes users. Removing the last admin is refused. |

Outside the interactive shell, the remote command is split again by sshportal: quote the key twice, for example `ssh -p 2222 admin@portal user create --key "'$(cat bob.pub)'" bob@example.com`.

### userkey

| Command | Description |
|---|---|
| `userkey create [--comment TEXT] <user ID or email>` | Adds public keys to a user. Paste them, one per line, and end with an empty line. |
| `userkey ls`, `userkey inspect`, `userkey rm` | Lists (with their SHA256 fingerprint), shows or removes user keys. |

### key

| Command | Description |
|---|---|
| `key create [--name NAME] [--type ed25519\|ecdsa\|rsa] [--length BITS] [--comment TEXT]` | Creates a key that sshportal can use to log in to hosts. |
| `key import [--name NAME] [--type ed25519\|rsa] [--comment TEXT]` | Imports an existing private key, pasted in the shell. |
| `key setup KEY` | Prints a shell command that adds this key to the `authorized_keys` of a host. |
| `key show KEY` | Shows the public key. |
| `key ls`, `key inspect [--decrypt] KEY...`, `key rm KEY...` | Lists, shows or removes keys. `--decrypt` shows the private key in clear. |

### session, event, node

| Command | Description |
|---|---|
| `session ls [--active]` | Lists the sessions, with their user, host, instance, status, start, duration and error. `--active` shows only the open ones. The duration is unknown for a session closed by the restart or the removal of its instance: its real end isn't known. |
| `session inspect SESSION...` | Shows sessions, including the client address. |
| `event ls`, `event inspect EVENT...` | Lists or shows the audit events: every shell command, and system events such as the startup of an instance. |
| `node ls [--quiet]` | Lists the sshportal instances using the database. See [Several instances](#several-instances). |
| `node rm NODE...` | Removes stopped instances from the list, and closes the sessions they left open. |

### config and others

| Command | Description |
|---|---|
| `config backup`, `config restore` | See [Backup and restore](#backup-and-restore). |
| `info` | Shows information on the server: instance name, version, database, migrations, running instances. |
| `version` | Shows the version. |
| `exit` | Leaves the interactive shell. |

---

## Backup and restore

The shell can export and import the whole configuration as JSON:

```sh
# backup
ssh -p 2222 sshportal@portal config backup > sshportal.bkp

# restore: replaces everything in the database
ssh -p 2222 sshportal@portal config restore --confirm < sshportal.bkp
```

Options of `config backup`: `--indent` for readable JSON, `--decrypt` to export the private keys in clear, `--ignore-events` to leave out the audit events. `config restore` shows what the backup contains and changes nothing without `--confirm`; `--decrypt` restores the private keys without encrypting them. The host passwords of an older backup are dropped, with a warning.

Also back up the database itself, for example:

```sh
# SQLite
sqlite3 sshportal.db .dump > sshportal.sql.bkp

# MariaDB or MySQL
mysqldump sshportal > sshportal.sql.bkp
```

---

## Healthcheck

Anyone connecting with the `healthcheck` user gets `OK`, without authentication:

```console
$ ssh healthcheck@localhost -p 2222
OK
```

The program can also run this check itself, without an SSH client or key. It needs the database options, to read the server's public key:

```console
$ sshportal healthcheck --addr=localhost:2222; echo $?
0
```

Options: `--addr` or `-a` (default `localhost:2222`), `--db-driver`, `--db-conn`, `--quiet` or `-q` (no error message), `--wait` or `-w` (retries every second until the server answers).

```console
$ sshportal healthcheck --wait && ssh sshportal@localhost -p 2222
config>
```

---

## Several instances

Several sshportal instances can share one MariaDB, MySQL or PostgreSQL database, behind a load balancer for example. They keep no other state, except the session recordings, written on each instance's own disk.

![sshportal cluster with MySQL backend](https://raw.github.com/alterway/sshportal/master/.assets/cluster-mysql.png)

Give each instance a stable name with `--node-name` (by default, the host name). In a container, the host name changes with each new container, so set the name explicitly. This name is used to:

- record which instance handled each session (`session ls`, `session inspect`): this is where its recording file is;
- at startup, close only the sessions this instance left open, not those of the other instances;
- list the instances with `node ls`: version, last database migration known, start date, last time seen. Each instance updates its entry every minute, and is shown as stopped after 3 minutes without an update.

When the running instances don't all have the same version, `node ls` and `info` show a warning, and a message is logged. This is expected during an upgrade, one instance after the other. To check it from monitoring, query the database, for example with MariaDB:

```sql
SELECT COUNT(DISTINCT CONCAT(version, ' (', git_sha, ')'))
FROM nodes WHERE last_seen_at > NOW() - INTERVAL 3 MINUTE;
```

A result greater than 1 for more than a few minutes means that the versions differ. `NOW()` uses the time zone of the database; adapt the query if sshportal writes its dates in another one.

An instance that no longer exists stays in the list as stopped, and the sessions it left open stay open. Remove it with `node rm`: this also closes its sessions.

The instances compare the dates written by each other: keep their clocks in sync (NTP), and give them the same time zone. With MariaDB or MySQL and `loc=Local` in the connection string, as the packages do, the dates are stored without time zone. An instance whose clock or time zone differs can be shown as stopped while it runs.

`--disable-invite` only applies to the instance it is set on: set it on all of them to disable the invitations.

At startup, each instance applies the database migrations it knows. Upgrade one instance first, let it migrate the database, then upgrade the others.

---

## SSH client alias

To type less, add the bastion to your `~/.ssh/config`:

```ini
Host portal
  HostName  portal.example.org
  Port      2222
  User      sshportal
```

Then:

```bash
# open the shell
ssh portal

# connect to the host named web1
ssh web1@portal
```

---

## Features

- A single static binary, with no runtime dependency.
- Data stored in SQLite, MariaDB, MySQL or PostgreSQL.
- Several instances can share one database.
- Unknown keys rejected at authentication, ban of the addresses with too many failures, invitation tokens stored hashed.
- Connection to the hosts with a key, directly or through another host (hop). A connection is refused, and logged, when a hop of the chain can't be found or the hops form a loop (instead of going on directly to the host, bypassing the hop). Deleting a host removes it as hop of the others (foreign key `ON DELETE SET NULL`). When upgrading, the hops of an older database that designate no host are removed, with a warning in the logs for each host, which is then reached directly: set its hop again with `host update --hop` if needed.
- Users, user keys (several per user), hosts, keys, groups, ACLs with validity dates, roles.
- Users created with their public key, or invited to link it themselves (invitations can be disabled).
- Generation of the command that installs a key on a host.
- Private keys encrypted in the database.
- Host keys learned at the first connection and shared by all users.
- Session list, audit log of every shell command, recording of the terminal sessions and tunnels.
- Administration from an interactive shell, or one command at a time.
- Works with any SSH client, without a special configuration: IPv4 and IPv6, `scp`, `rsync`, `sftp`, port forwarding (local, remote, dynamic), `ssh-agent`, X11 forwarding, Git.

## Limitations

- Does not work with [mosh](https://mosh.org/).
- A user can't reach a host that has the same name as the user: the shell opens instead. Rename the user or the host.
- A host can't be named `healthcheck`.
- Only the `ssh` scheme is supported in the host URLs (telnet was removed).
- No password authentication to the hosts: a key only. When upgrading, the passwords stored for the hosts (`--password` or in the URL) are deleted from the database, with a warning in the logs for each host; a host without key can't be reached until one is set with `host update --key`.
- ACL host patterns are not implemented.
- An open session can't be closed from the shell.

---

## Development

Unit tests:

```bash
go test ./...
```

Lint, with [golangci-lint](https://golangci-lint.run/usage/install/#local-installation):

```bash
golangci-lint run
```

Integration tests:

```bash
cd ./examples/integration && make
```
