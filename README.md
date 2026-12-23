<h1><img src="docs/logo.svg" alt="" height="44" align="top"> MDShield</h1>

[![Build and release](https://github.com/mendark123/mdshield/actions/workflows/ci.yml/badge.svg)](https://github.com/mendark123/mdshield/actions/workflows/ci.yml)

**MDShield** (MenDark Shield) is an nftables firewall and intrusion
prevention system for Enterprise Linux 9 and 10 (RHEL, AlmaLinux, Rocky,
Oracle Linux), modeled on ConfigServer Security & Firewall (CSF/LFD). CSF was
discontinued in August 2025.

It runs on plain servers and on hosting control panels (cPanel, DirectAdmin,
Plesk, CyberPanel, CWP, InterWorx, Hestia, Webuzo, aaPanel, ISPConfig,
CloudPanel), with Docker and Podman,
and an optional central panel manages several servers from one place.

> Status: stable (0.5.24). It replaces CSF, APF and BFD on
> production servers; as with any firewall, use testing mode for the first
> start and keep console access at hand.

## Why

- **nftables-native.** One `inet` table covers IPv4 and IPv6. Rules load
  atomically, so the server is never left without rules during a reload.
  Temporary bans expire in the kernel through set timeouts, with no cron jobs.
- **CSF concepts admins already know:** allow/deny/ignore lists, temporary
  bans, `LF_PERMBLOCK`-style escalation, `CONNLIMIT`, `PORTFLOOD`,
  `SYNFLOOD`, `SMTP_BLOCK`, `LF_SELECT` (bans on the attacked service's
  ports only), `LF_DISTATTACK` / `LF_DISTSMTP` (distributed attacks and
  compromised accounts), `DYNDNS`, testing mode and custom regex log rules.
- **Hard to break:**
  - Written in Go with **no third-party dependencies**: memory-safe, with no
    supply chain to compromise.
  - Rule regexes use RE2, which runs in linear time, so a hostile log line
    cannot cause catastrophic backtracking (ReDoS).
  - Every value that reaches the ruleset is parsed and validated (addresses
    with `net/netip`, ports as integers), so log or user input cannot inject
    nft syntax.
  - The shipped rules are written so attacker-controlled text (user names,
    HELO strings, URLs) cannot redirect a ban to someone else. Tests cover
    these cases.
- **Safe changes.** Testing mode restores the previous rules unless you run
  `mdshield confirm`. MDShield refuses to block the address of your current SSH
  session, and it validates every ruleset with `nft -c` before loading it.

## CSF to mdshield

| CSF | mdshield |
|---|---|
| `csf.conf` | `/etc/mdshield/mdshield.toml` (TOML, strict: unknown keys are errors) |
| `csf.allow` / `csf.deny` / `csf.ignore` | `allow.list` / `deny.list` / `ignore.list` (same line format) |
| `csf -r`, `csf -ra` | `mdshield -r` (or `restart`): firewall **and** daemon |
| `csf -x` / `csf -e` | `mdshield -x` / `-e` (or `stop` / `start`) |
| `csf -a` / `csf -d` / `csf -ar` / `csf -dr` | `mdshield -a` / `-d` / `-ar` / `-dr` |
| `csf -td <ip> 3600` / `csf -ta` / `csf -tr` | `mdshield -td <ip> 3600` (or `1h`) / `-ta` / `-tr` |
| `csf -g` / `csf -t` | `mdshield -g <ip>` / `-t` |
| `TESTING = 1` | `testing = true` plus `mdshield confirm` (automatic rollback) |
| `TCP_IN`, `UDP_OUT`, ... | `[ports] tcp_in = [...]` |
| `CONNLIMIT`, `PORTFLOOD`, `SYNFLOOD` | `[protection]` |
| `SMTP_BLOCK` | `protection.smtp_block` |
| `LF_PERMBLOCK` | `[ban] perm_after`, `perm_window` |
| `LF_SELECT`, `PORTS_*` | `[ban] port_only` + `ports` in each rule |
| `LF_DISTATTACK`, `LF_DISTATTACK_UNIQ`, `LF_DISTFTP`, `LF_DISTSMTP` | `[distributed]` + `accounts` / `logins` in the rules |
| `DYNDNS`, `DYNDNS_IGNORE`, `csf.dyndns` | `[dyndns] interval`, `ignore`, `dyndns.list` (`mdshield dyndns add`) |
| `csf.blocklists` | `/etc/mdshield/blocklists.toml` |
| advanced filters `tcp\|in\|d=22\|s=1.2.3.4` | the same syntax in `allow.list` / `deny.list` |
| `LF_SSH_EMAIL_ALERT`, `LF_SU_EMAIL_ALERT`, `LF_CONSOLE_EMAIL_ALERT` | `rules.d/alerts.toml` (`ssh-login`, `su-root`, `console-login`, plus `sudo-root`), `[alerts] on_login` |
| `PT_USERPROC`, `PT_USERMEM`, `PT_USERTIME`, `PT_USERKILL`, suspicious processes | `[process_tracking]` |
| `LF_DIRWATCH`, `LF_DIRWATCH_DISABLE` | `[dir_watch]` (`quarantine = true`) |
| `CT_LIMIT`, `CT_PORTS`, `CT_BLOCK_TIME` | `[connection_tracking]` |
| `LF_INTEGRITY` | `[integrity]` (with RPM verification: no alerts after OS updates) |
| `AT_ALERT` | `[accounts]` |
| `PORTKNOCKING` | `[[port_knocking]]` + `mdshield knock` |
| `CC_DENY`, `CC_ALLOW_FILTER`, `CC_ALLOW_PORTS` | `[countries] deny`, `allow_only`, `allow_only_ports` |
| lfd + `regex.custom.pm` / `CUSTOM*_LOG` | `mdshield daemon` + `/etc/mdshield/rules.d/*.toml` |
| `PS_*` port scan tracking | `portscan` rule + `log_dropped = true` |

## APF and BFD to mdshield

| APF / BFD | mdshield |
|---|---|
| `IG_TCP_CPORTS`, `IG_UDP_CPORTS` (`conf.apf`) | `[ports] tcp_in`, `udp_in` (ranges as `49160:49200`) |
| `EGF`, `EG_TCP_CPORTS`, `EG_UDP_CPORTS` | `egress_filtering`, `tcp_out`, `udp_out` |
| `allow_hosts.rules` / `deny_hosts.rules` | `allow.list` / `deny.list` |
| advanced rules `tcp:in:d=22:s=1.2.3.4` | `tcp\|in\|d=22\|s=1.2.3.4` (also for published container ports) |
| `ipset.rules` | `blocklists.toml` |
| `hook_post.sh` with `DOCKER-USER` rules | `[docker] restrict_published` plus allow-list entries |
| BFD rules (`/usr/local/bfd/rules`) | `rules.d/*.toml` (sshd, webmin, vaultwarden, mail, FTP, panels...) |
| `BAN_TTL`, `BAN_ESCALATION="double"`, `BAN_ESCALATION_CAP` | per-rule `ban`, `[ban] escalation`, `escalation_cap` |
| BFD e-mail through `SMTP_RELAY` | `[alerts] smtp`, `smtp_user`, `mdshield smtp-password` |

Stopping APF flushes every iptables table, Docker's included: restart
Docker after `systemctl disable --now apf`, then start MDShield.

## Install (RPM)

Add the signed repository (the package installs the same file, so this is
needed only the first time) and install:

```sh
cat > /etc/yum.repos.d/mdshield.repo <<'REPO'
[mdshield]
name=MDShield - EL$releasever
baseurl=https://mendark123.github.io/mdshield/stable/el$releasever/
enabled=1
gpgcheck=1
gpgkey=https://mendark123.github.io/mdshield/RPM-GPG-KEY-mdshield
metadata_expire=6h
REPO
dnf install mdshield
```

The packages are also on
[Releases](https://github.com/mendark123/mdshield/releases) (`el9`, `el10`).
Optional: `dnf install mdshield-selinux` confines the daemon in its own
SELinux domain (see [SELinux](#selinux)).

First start:

```sh
vi /etc/mdshield/mdshield.toml        # open the ports you need ([ports] tcp_in)
mdshield allow 203.0.113.10 my-ip     # your own address, or your network/VPN
mdshield check
mdshield start                        # testing mode: rolls back unless confirmed
mdshield confirm                      # from a NEW ssh session, to prove access works
systemctl enable --now mdshield mdshield-daemon
```

**firewalld.** MDShield replaces it. Installing the package disables and
masks firewalld, so it cannot start again at boot next to MDShield (with two
firewalls, a packet must pass both and ports open in MDShield would stay
closed). firewalld keeps running until `mdshield start` loads MDShield's
rules, so the server is never left unfiltered; then MDShield stops it (in
testing mode, at `mdshield confirm`). ufw is handled the same way.
CSF, APF and SecLayer are full security suites: MDShield does not turn them
off itself, but warns while they run next to it and shows how to stop them. If
another firewall is running or enabled anyway, `mdshield status`,
`mdshield check`, the web interface and the central panel say so. To go
back: `systemctl unmask firewalld && systemctl enable --now firewalld`.

### Updates

The package adds the signed MDShield dnf repository
(`/etc/yum.repos.d/mdshield.repo`), so later versions come with:

```sh
dnf upgrade mdshield
```

Your configuration files are kept on upgrade. Settings that a new version
adds are written into them, each with its explanation, next to the related
settings (`mdshield config-update`, run by the package; `--dry-run` shows
what it would add). They get their default value, so nothing behaves
differently, and no value you set is changed. The previous file is in the
configuration history.

To try a single beta without switching the server to betas:
`dnf --enablerepo=mdshield-testing upgrade mdshield`. To have a server take
betas from now on, use "Take test versions" on its overview page (also
from the central panel); its checks and updates then include the testing
repository.

Betas are published only to the `mdshield-testing` repository:
`dnf config-manager --set-enabled mdshield-testing`. To stay on final
releases only (after running betas), turn it off again; the next final
release replaces the beta:

```sh
dnf config-manager --set-disabled mdshield-testing
# without dnf-plugins-core:
sed -i '/^\[mdshield-testing\]/,/^\[/ s/^enabled=1/enabled=0/' /etc/yum.repos.d/mdshield.repo
```

With the central panel, servers update from the panel (overview: Update
all); the changes of each version are in `CHANGELOG.md`.

For automatic updates, use the standard EL tool:

```sh
dnf install dnf-automatic
# /etc/dnf/automatic.conf: apply_updates = yes (install) or no (download and notify)
systemctl enable --now dnf-automatic.timer
```

An update restarts the detection daemon and the web interface. The loaded
firewall rules stay in the kernel the whole time, so the server is never
left unprotected during an upgrade.

## Install (from source)

```sh
dnf install -y golang nftables git make
git clone https://github.com/mendark123/mdshield && cd mdshield
make test && make install           # or download the RPMs from GitHub Releases
systemctl disable --now firewalld   # mdshield replaces it
vi /etc/mdshield/mdshield.toml          # open the ports you need!
mdshield check
mdshield start                        # testing mode: you have 5 minutes
mdshield confirm                      # from a NEW ssh session, to prove access works
systemctl enable --now mdshield mdshield-daemon
```

On a control panel, add the panel ports first (the config file lists them
per panel).

**Go version.** Building needs Go 1.24 or newer; there are no other
dependencies to download. The release RPMs are built with AlmaLinux's own
`golang` package, so each release picks up the Go security fixes that
AlmaLinux ships. The tests run with the two Go versions that still get
security fixes. Once a month a check compares the latest release with the
newest Go of AlmaLinux 9 and 10 and runs `govulncheck` on the released
binaries; if the release is behind or affected, it opens an issue asking
for a patch release (a rebuild is enough).

## Usage

As with CSF: edit any file in `/etc/mdshield`, then reload everything
(firewall, detection rules, lists) with one command:

```sh
mdshield -r          # same as: mdshield restart
```

```
mdshield status                       firewall state, lists, temporary bans
mdshield allow 192.0.2.10 office      permanent allow
mdshield deny 198.51.100.0/24 spam    permanent block
mdshield tempdeny 203.0.113.9 2h      temporary block
mdshield remove 203.0.113.9           remove from every list
mdshield grep 203.0.113.9             where is this address listed?
mdshield detect                       detected panel and which rules are active
mdshield test-rule sshd /var/log/secure   try a rule against a real log
mdshield test-rule ssh-login /var/log/secure   alert rules: what would be reported
mdshield test-alert                   send a test e-mail
mdshield config-update --dry-run      settings a new version would add
mdshield render                       show the generated nftables ruleset
mdshield ignore 192.0.2.40 proxy      never ban this address (opens no port)
mdshield unignore 192.0.2.40          remove it from the ignore list
mdshield weblogs                     the websites' access logs the web rules read
mdshield dyndns add home.ddns.net     allow a dynamic DNS name (follows its address)
```

### Allow, ignore or a filter: which one?

Three ways to trust an address, which do different things:

| Where | Ports it reaches | Can it be banned? |
|---|---|---|
| `allow.list`, plain address | **every port**: the server's and the ports containers publish | no, never |
| `allow.list`, filter such as `tcp\|in\|d=22\|s=IP` | **that port only** | yes, like any visitor |
| `ignore.list` | no extra port: the same as any visitor | no, never |

- A plain address in `allow.list` is accepted before any other rule. It is
  the CSF meaning of `csf.allow`: full trust. Use it only for addresses you
  trust with everything, containers included. It is already never banned,
  so it needs no entry in `ignore.list` as well.
- A filter opens one port for one address and is checked **before** bans,
  blocklists and country blocking. The address keeps that port even while it
  is banned; a ban closes only the other ports. It can be banned by any
  rule, the connection limit included.
- `ignore.list` opens nothing; it only stops the daemon from banning the
  address (detection rules and the connection limit).

**A home connection with a changing address**: put its dynamic DNS name in
`dyndns.list` instead of an address (CSF `csf.dyndns`):

```sh
mdshield dyndns add home.ddns.net "my home"   # looked up now and every 10 minutes
mdshield dyndns                               # names and their current addresses
mdshield dyndns remove home.ddns.net
```

The name's current address is treated like a plain address in
`allow.list`; with `ignore = true` in `[dyndns]` like one in `ignore.list`.
When the address changes, the firewall follows within `dyndns.interval`
(default `10m`); if a lookup fails, the previous address stays, so a
DNS hiccup does not lock you out. Answers like `127.0.0.1`, `0.0.0.0` or a
private range are ignored. The names are also on the Allowed page of the
web interface.

For SSH from your own computer without giving it your containers too, use
a filter plus the ignore list:

```sh
mdshield allow 'tcp|in|d=22|s=198.51.100.7' laptop
mdshield ignore 198.51.100.7 laptop
```

**Behind a reverse proxy or load balancer** (Cloudflare, HAProxy, a proxy on
another server), every visitor arrives from a few addresses. Put those in
`ignore.list`, not `allow.list`: with the default connection limit (300
connections per address on every port), a traffic peak would otherwise
ban the proxy and with it every visitor. Or count only the ports the
proxy does not use (`connection_tracking.ports`). The Connections page
marks an address near the limit and has an Ignore button for it.

## Detection rules

Rules are TOML files in `/etc/mdshield/rules.d/`. This is the equivalent of
CSF's custom_log and `regex.custom.pm`:

```toml
[[rule]]
name        = "myapp"
description = "MyApp login failures"
files       = ["/var/log/myapp/auth.log", "/home/*/logs/myapp.log"]  # globs allowed
journal     = ["myapp.service"]          # used if none of the files exist
patterns    = [
  'login failed for user .* from %IP%$',  # %IP% captures IPv4 or IPv6
]
ignore      = ['from 10\.']              # skip matching lines
threshold   = 5                           # 5 matches ...
window      = "10m"                       # ... within 10 minutes
ban         = "1h"                        # or "perm"
panels      = []                          # e.g. ["cpanel"]; empty = everywhere
ports       = ["8080"]                    # the service's ports, for ban.port_only
```

**Banning only the attacked service** (CSF `LF_SELECT`): with
`port_only = true` in `[ban]`, a temporary ban blocks the address only on
the ports in the rule's `ports`. A customer who mistypes the mail password
in a phone loses mail for the length of the ban, not the websites, FTP or
SSH. The bundled rules list their ports (`"ssh"` means the ports in
`sshd_config`, so SSH on 2222 is covered); a rule without `ports`, a
`ban = "perm"` rule, an escalation to a permanent ban (`perm_after`) and
bans you add yourself still block every port. `mdshield bans`, the
Temporary page and the panel show which ports a ban covers. It is off by
default, as in CSF.

Bundled rules: sshd, sshd-preauth, postfix-sasl, dovecot, exim-auth,
pure-ftpd, vsftpd, proftpd, cpanel-login, directadmin-login, plesk-login,
webmin, axigen, wordpress-login, modsecurity, http-auth, vaultwarden, mdshield-web,
mdshield-central and portscan (disabled by default), plus the login alerts
ssh-login, console-login, su-root, sudo-root and web-login. The web and mail rules know the log paths
of the common panels, Webuzo's per-domain Apache logs included. A rule whose
log file is missing falls back to the journal only if that service is
installed; otherwise it stays inactive.

**Websites' access logs.** A rule with `files = ["%WEBLOGS%"]` (the
WordPress rule, for example) reads the access log of every site, wherever
the panel keeps them:

| Panel | Logs read |
|---|---|
| cPanel | `/usr/local/apache/domlogs/` (Apache has the visitor's address also behind ea-nginx) |
| DirectAdmin | `/var/log/nginx/domains/` with CustomBuild `webserver=nginx` or `nginx_apache`, otherwise `/var/log/httpd/domains/` |
| Plesk | per site `proxy_access*_log` (nginx in front), or `access*_log` where nginx is off |
| Webuzo | `/usr/local/apps/nginx/var/log/` (or OpenResty) when nginx runs in front, as Apache then sees only 127.0.0.1; otherwise `/usr/local/apps/apache2/logs/` |
| CyberPanel | `/home/<site>/logs/<site>.access_log` |
| CWP | `/usr/local/apache/domlogs/*.log` |
| HestiaCP | `/var/log/nginx/domains/`, otherwise `/var/log/httpd/domains/` |
| aaPanel | `/www/wwwlogs/` |
| ISPConfig | `/var/log/ispconfig/httpd/<site>/access.log` |
| InterWorx | `/home/<user>/var/<site>/logs/transfer.log` |
| CloudPanel | `/home/<user>/logs/nginx/access.log` |
| none | `/var/log/nginx/`, otherwise `/var/log/httpd/` or `/var/log/apache2/` |

When nginx is in front of Apache every request is written twice; only one
of the two logs is read, so an attempt is never counted twice. Error logs,
byte counters, FTP logs and rotated copies are left out. A site added later
is picked up within 5 minutes, without a reload. `mdshield weblogs` shows
what is read; `[weblogs] files` in `mdshield.toml` replaces the choice.

Reload rules without touching the firewall: `systemctl reload mdshield-daemon`.

## Web interface

A CSF-style web interface: overview with the firewall state, block/allow/
ignore lists, temporary bans, address lookup, live connections (who is
connected right now, to which service, and which program connects out),
detection rules with a regex
tester and rule editor, blocklists and countries, the configuration editor
(validated, with testing mode and a confirm button), the history of every
edited file, MDShield updates and an activity log. With the central panel,
the same pages are available for every server there, and the local
interface can stay off.

```sh
mdshield web-user add admin          # password + authenticator app (2FA)
                                     # or: mdshield web-user add admin --no-2fa
                                     # view-only account: --viewer
mdshield allow 203.0.113.10 my-ip    # your own IP
vi /etc/mdshield/mdshield.toml       # [web] enabled = true
                                     #       listen = "0.0.0.0:8443"
                                     #       allow_from = ["203.0.113.10"]
systemctl enable --now mdshield-web
```

Then open `https://<server>:8443`. As with CSF, the web port is **not**
added to `tcp_in`: only addresses in the allow list get through the
firewall, and `allow_from` checks again inside the web server. Remember that
the allow list opens every port for that address. Without a fixed IP, keep
`listen = "127.0.0.1:8443"` and use an SSH tunnel:
`ssh -L 8443:127.0.0.1:8443 root@server`, then https://127.0.0.1:8443.

Security design:

- **Privilege separation.** The interface runs as the unprivileged
  `mdshield-web` user in a hardened systemd sandbox. It has no
  capabilities and talks to the daemon only through
  `/run/mdshield/api.sock`, which accepts root and `mdshield-web` only
  (checked with `SO_PEERCRED`). Every change goes through the same
  validation as the CLI and appears in the activity log with the user's name.
- **Authentication.** Password (PBKDF2-SHA256, 600,000 iterations) plus,
  by default, a TOTP code from an authenticator app (`web-user add` shows
  a QR code to scan), with code-reuse protection. 2FA can be turned off per user (`--no-2fa`,
  `mdshield web-user 2fa <name> off`). After 5
  failures an address is locked out for 15 minutes. The bundled
  `mdshield-web` rule also bans brute-force attempts at the firewall.
- **Browser protection.** HTTPS only (a self-signed certificate is created
  if you set none; its SHA-256 fingerprint is logged at start). Session
  cookies are HttpOnly, Secure and SameSite=Strict. Every form carries a CSRF
  token, plus an Origin check. A strict Content-Security-Policy allows no
  inline scripts and no external resources.
- **No dependencies.** Templates, CSS and the small script are embedded in
  the binary.

## Central panel (optional)

One place to watch and manage several MDShield servers: the state of every
firewall at a glance, bans from all servers, looking up an address
everywhere, and blocking or allowing an address on one server, a group or
all of them. Each server also has its **full interface** inside the panel,
the same pages as its local web interface (lists, temporary bans, lookup,
detection rules with the editor and tester, blocklists and countries,
configuration, activity, firewall start/stop/confirm), so day-to-day work
needs no login on the server and no local web interface. It is optional: a server
that never joins a panel works exactly as before.

The overview is built for many servers: large tiles only for the servers
that need a look (firewall off, offline, testing, another firewall active,
an update waiting), then every server in a table grouped by group, with
search and sorting. The server list on the left is grouped the same way,
with folding groups and a search box. The other pages follow: Blocklists
lists the servers by group with a sum per group, Look up shows only the
servers where an address was found, and Shared lists only the servers that
are not up to date.

**Servers connect to the panel, never the other way around.** They need no
extra open port and can sit behind NAT. Only the panel opens two ports: the
web interface (8444) and the agent port the servers connect to (8445).

The panel can run on one of your MDShield servers or on a machine of its
own; it is the same package, with its own service and files in
`/etc/mdshield-central/`.

On the panel machine:

```sh
mdshield central-user add admin                 # administrator, with 2FA
mdshield central-user add ana --viewer          # can see everything, change nothing
vi /etc/mdshield-central/central.toml           # ports, public_url, allow_from
systemctl enable --now mdshield-central
```

If the panel machine runs MDShield too, let the servers reach port 8445
(their addresses in `allow.list`, or `8445` in `tcp_in`) and keep 8444 for
your own address, as with the local web interface.

Open `https://<panel>:8444`, choose **Add a server** and create a join token
(or run `mdshield central token`). On the server, as root, run the command
it shows:

```sh
mdshield join https://panel.example.com:8445 <token>
mdshield join https://panel.example.com:8445 <token> --read-only   # panel may only look
```

`join` writes the server's certificate to `/etc/mdshield/central/`, sets
`[central] enabled = true` and the panel's address in `[central] url`, and
reloads the daemon, which connects within seconds. `mdshield leave`
disconnects it. With `egress_filtering = true`, a joined server opens the
panel's port by itself (to the panel's address when `url` holds an IP, to
the port only when it holds a host name), so it never loses the panel;
`join` itself opens the way to the panel for the join, so nothing has to be
allowed by hand first.

**Shared lists.** Addresses allowed or blocked on all servers, or on one
group, with exceptions for single servers, are managed once in the panel
(Shared lists; Edit changes where an entry goes and its note). Each server keeps them
in `/etc/mdshield/central/shared-*.list`, apart from its own lists, and shows
them marked "central panel". Offline servers catch up when they reconnect;
servers with `read_only = true` refuse them.

**Blocklists.** Blocklists can be managed in the panel too (Blocklists):
each one applies to all servers, groups or single servers (several at
once), and can be turned off on single servers. The panel downloads each
list once and hands it to the servers over their panel connection; a list
set to "each server itself" is downloaded by every server instead (for
lists given only to registered addresses or with a per-server key). The
country data is downloaded once by the panel the same way. Servers keep
their copies in `/etc/mdshield/central/blocklists.toml` and their feed
cache, so they stay protected if the panel is unreachable; after two
intervals without the panel they download the lists themselves until it is
back. A panel list replaces a server's own list with the same name or URL
(turning it off on a server turns off its own copy too). The page shows
every list on every server, and the panel's own download: entries,
download errors, servers that refused it. "Start from a server's
blocklists" brings the lists a server already uses into the panel.
`mdshield leave` moves the panel's lists into the server's own
`blocklists.toml`, so they stay in use.

**Updates.** Every server checks for a new MDShield package every 6 hours
(and on request, from its overview page). The panel marks servers with a
new version and updates them one by one or all at once. The update runs
`dnf upgrade` in its own systemd unit (`mdshield-update`), because upgrading
the package restarts the daemon; the firewall rules stay in place meanwhile.
Its output is kept in `/var/lib/mdshield/update.log`. Servers set to take
test versions (marked "beta" in the panel) get betas too, so "Update all"
installs a beta only on them and final versions everywhere.

**Alerts.** The panel e-mails you when a server goes offline or comes back,
its firewall is off, new rules wait for confirmation, another firewall runs
next to MDShield, or an update fails: one e-mail per check (every 30
seconds) with all changes. Set it up under Manage > Settings: address, SMTP
server, user and password, which of these events to e-mail about, and a
test button. Everything also shows in Activity. Once saved there, the
settings are kept in `/var/lib/mdshield-central/settings.json` and replace
`[alerts]` and `[backup]` of `central.toml`; without the web interface, set
them in `central.toml` (password: `mdshield central smtp-password`, test:
`mdshield central test-alert`).

**Backup.** The panel's certificate authority is what servers trust: losing
it means joining every server again. The panel makes a backup every day
(`/var/lib/mdshield-central/backups`, 14 kept), and an administrator can
download one, encrypted with a passphrase, under Manage > Backup. From the
command line: `mdshield central backup` and, with the panel stopped,
`mdshield central restore <file>`.

**Bans.** Each server keeps banning attackers by itself. Its bans appear in
the panel (Bans, Activity) within seconds. In a group with **Share bans**
turned on, an address banned on one server is also blocked on the other
servers of the group, for the same time (permanent bans stay permanent).

Security design:

- **Enrollment.** A join token works once and expires (1 hour to 7 days).
  It also contains the fingerprint of the panel's own certificate authority,
  so the server checks it is talking to the right panel before sending
  anything. The server then gets its own client certificate; only its hash
  is stored in the panel, and removing the server in the panel revokes it at
  once.
- **Mutual TLS.** Every request from a server is authenticated by its
  certificate, and the server verifies the panel's certificate against the
  pinned authority.
- **The server decides.** The panel cannot run commands on a server: it
  queues requests for the server's local API, and the server checks them
  against its own `[central]` policy before running them. With
  `read_only = true` it refuses every change; with `allow_config = false` it
  refuses configuration, rule and blocklist edits. Each change appears in
  the server's own log as `central:<panel user>`.
- **Panel users.** Same protections as the local web interface (password
  plus optional 2FA, lockout, CSRF, strict CSP), plus roles: administrators,
  and viewers who can only look. The bundled `mdshield-central` rule bans
  brute-force attempts on the panel login and on enrollment.
- **Unprivileged.** The panel runs as the `mdshield-central` user in a
  hardened systemd sandbox, with no access to the local firewall.

## Configuration history

Every version of `mdshield.toml`, `blocklists.toml` and the files in
`rules.d/` is kept on the server (the last 50 of each, in
`/var/lib/mdshield/history/`) with who saved it: a web or panel user, the
command line, or "on the server" for hand edits, noticed at the next start
or reload. The History link on the configuration, blocklists and rule pages
shows what restoring a version would change, and restores it in one click.

## Alerts by e-mail

Alerts go through the local MTA (`sendmail`), or straight to a mail server
when the server has none:

```toml
[alerts]
email     = "admin@example.com"
from      = "MDShield web1 <noreply@example.com>"  # optional; a name helps
smtp      = "smtps://mail.example.com:465"   # or smtp://...:587 (STARTTLS)
smtp_user = "noreply@example.com"
```

Store the password with `mdshield smtp-password` (it goes to
`/etc/mdshield/smtp.secret`, readable by root only, not in `mdshield.toml`)
and check everything with `mdshield test-alert`. Only encrypted connections
are used: a server that does not offer TLS gets no password. The address in
`from` must be one the mail server lets you send as (often only the
`smtp_user` address); the name before it may hold diacritics.

## Distributed attacks and compromised accounts

The rules count failures per address. Two attacks slip past that, and
`[distributed]` (on by default) watches the **account** instead:

- **distributed attack** (CSF `LF_DISTATTACK`): one account, say
  `office@example.ro` or `root`, fails from many addresses, each staying
  under its rule's threshold. When it fails from `addresses` (default 10)
  distinct addresses within `window` (1h), all of them get a temporary ban
  (`ban`, 1h), and so does every further address that tries the account
  while the attack lasts.
- **compromised account** (CSF `LF_DISTSMTP`, `LF_DISTFTP`): one account
  logs in **successfully** from that many addresses: its password is most
  likely stolen (a mailbox sending spam). The addresses are banned and the
  alert says to change the password.

Repeat offenders become permanent through `perm_after` in `[ban]`, as for
any ban; with `port_only` the bans cover only the service's ports.
Allow-listed and ignored addresses are never counted. Accounts that really
are used from many places go in `ignore_users`. Each attack or compromised
account is e-mailed once (`alert`).

The bundled rules tell the accounts of SSH, Dovecot, Exim, Axigen,
Pure-FTPd, vsftpd, ProFTPD, cPanel, DirectAdmin, Webmin, HTTP basic auth
and Vaultwarden failures, and the successful logins of SSH (passwords only:
keys are often shared by automation), Dovecot, Postfix SMTP AUTH, Exim,
Axigen, the FTP servers and Webmin. In your own rules, `accounts` capture
the account of a failure line with `(?P<user>...)`, and `logins` capture
the account and `%IP%` of a successful login. `mdshield test-rule <rule>
<log>` lists the accounts seen from the most addresses.

## Repeat offenders

Besides `perm_after` (CSF LF_PERMBLOCK), bans can grow like BFD's
escalation: with `escalation = "double"` in `[ban]`, every ban of the same
address within `perm_window` lasts twice as long as the previous one
(4h, 8h, 16h...), up to `escalation_cap`. Set `perm_after = 0` to never
block permanently.

Permanent bans made by the daemon can expire: `perm_expire = "30d"` (any
length, from `1h`) lifts them after that long, so an address that changes
hands (a dynamic IP) is not blocked forever; if it attacks again, it is
banned again. The default `"0"` keeps them forever, as in CSF. Only entries
the daemon added (comment `mdshield: <rule>, ...`) expire, never the
addresses you blocked yourself. Unlike CSF's `DENY_IP_LIMIT`, no size limit
is needed: the deny list is an nftables set, as fast with 100,000 entries as
with 10.

## Advanced filters

`allow.list` and `deny.list` accept CSF's advanced syntax as well as plain
addresses, so an entry can be limited to a protocol, direction and port:

```
tcp|in|d=22|s=203.0.113.10       # this address may reach SSH only
tcp|in|d=3306|s=10.0.0.0/24      # MySQL from the internal network
udp|in|d=161|s=10.0.0.5          # SNMP from the monitoring server
tcp|out|d=3306|d=10.0.0.5        # outgoing, to one database server
tcp|out|d=80,443|u=48            # outgoing web traffic for one user id
tcp|in|d=25|s=198.51.100.0/24    # (in deny.list) block SMTP from a range
```

Protocol defaults to `tcp` and direction to `in`. Ports may be lists
(`22,80`), ranges (`30000_35000`) or both (`22,443,8000_8010`); TCP and UDP
need one filter each. In the web interface, Edit next to an entry changes
its address, ports or note in place, with a single reload. Use `mdshield -a`, `-d`, `-ar` and
`-dr` with filters, as with addresses.

## Login alerts, process tracking, directory watching

**Login alerts.** `rules.d/alerts.toml` reports every SSH login
(`ssh-login`), console login on the local screen, a KVM/VNC console or a
serial line (`console-login`), `su` to root (`su-root`), `sudo` to root
(`sudo-root`: `sudo -i`, `sudo su -`, `sudo command`) and web interface
login (`web-login`), with user, address and reverse DNS. Root switching to
root is not reported. They show in the activity log and are e-mailed when
`[alerts] email` is set (`on_login = true`). Logins of the same user from
the same address within two minutes give one e-mail (SSH clients often open
a second connection for their file browser); the activity log lists them
all. The SSH rules match both `sshd[pid]` and `sshd-session[pid]` (OpenSSH
9.8 and newer, EL10 and recent EL9). Rules with `action = "alert"` work like
detection rules, so you can add your own; `mdshield test-rule` shows what
they would report from a log file.

**Process tracking** (`[process_tracking]`) reports:
- programs running from `/tmp`, `/var/tmp`, `/dev/shm`, or from memory
  only (memfd);
- programs deleted from disk outside system directories;
- non-root script interpreters (perl, python, php, nc…) and non-system
  programs listening on a port: the classic backdoor;
- optional per-user limits on process count, memory and run time.

**Directory watching** (`[dir_watch]`) reports executables, `#!` scripts and
web scripts (`.php`, `.pl`, `.py`…) that appear in temporary directories,
and can move them to `/var/lib/mdshield/quarantine` (`quarantine = true`).
Work directories of system tools are skipped: systemd's PrivateTmp and the
`dracut.XXXXXXX` directories of initramfs builds after kernel updates (only
when owned by root and closed to other users, so the name cannot hide
files).

Both only report by default. Each finding is reported once (remembered
across restarts) and e-mailed when `on_system = true`, at most
`max_per_hour` e-mails per kind. Killing processes (`kill = true`) and
quarantine are opt-in. Exceptions go in `ignore_users`, `ignore_exe`,
`ignore_cmd` and `dir_watch.ignore`.

## Connection limit, integrity, accounts, port knocking

**Connection limit** (`[connection_tracking]`, on by default, limit 300):
addresses holding too many TCP connections to the server are banned
temporarily. You can count only some ports. Addresses in `allow.list`
(plain addresses, not filters) and `ignore.list`, the server's own
addresses and loopback are never banned. Behind a reverse proxy, put the
proxy in `ignore.list` (see "Allow, ignore or a filter" above).

**System integrity** (`[integrity]`, on by default): reports changed, new and
removed files in the system binary directories and in sensitive files
(`/etc/ld.so.preload`, cron, PAM, `sshd_config`…). With
`verify_rpm = true`, every change is checked against the RPM database: a
file identical to its installed package (a `dnf update`) is accepted
silently, so you only hear about files that differ from their package or
that no package owns. After an intentional change, run
`mdshield integrity --accept`.

To still hear about updates, set `report_updates = true` (off by default):
after each package transaction, automatic updates included, you get one
informational e-mail with the packages installed or updated and whether the
server needs a restart (a newer kernel than the running one, or what
`needs-restarting -r` from dnf-utils reports). It arrives within the
integrity `interval` and needs `on_system` alerts.

**When mail does not work** (a DNS failure, the mail server down), alerts
are kept and tried again after 1, 2, 5 and 15 minutes, then every 30, for
up to 3 days and across restarts; a late alert says when it dates from. A
final refusal by the mail server (a wrong password, say) is not repeated:
it is logged, and `mdshield test-alert` shows the reason.

**Account tracking** (`[accounts]`, on by default): reports new and removed
users, a user getting uid 0, a service account getting a login shell,
password changes, new members of `wheel`/`sudo`/`adm`/`docker`, `sudoers`
changes and changes to root's SSH `authorized_keys`.

**Port knocking** (`[[port_knocking]]`, off by default): the protected port
(e.g. SSH) stays closed to everyone. Connecting to a secret sequence of
other ports, in order, opens it for your address only, for a few seconds.
It runs entirely in nftables, with no extra process. On the client:
`mdshield knock server 7000 8000 9000 && ssh server`. The configuration
file explains the setup step by step; allow-listed addresses always get
in.

## Load alert, blacklist check, security check

**High load** (`[load]`, on by default; CSF `PT_LOAD`): when the load
average over `average` minutes (1, 5 or 15) reaches `level`, an e-mail
lists the load, free memory and the busiest processes (CPU sampled over two
seconds); then no new alert for `skip` (1h). `level = 0` means twice the
number of CPUs. The load shows on the server page; a server over its level
needs a look in the panel.

**Blacklists** (`[rbl]`, off by default; CSF RBLCheck): with `enabled =
true`, every 12 hours the server's public IPv4 addresses are looked up on
the DNS blacklists in `lists` (by default Spamhaus ZEN, Barracuda, SpamCop,
PSBL, Mailspike, UCEPROTECT level 1, NiX Spam, DroneBL, s5h): remove a list
to stop asking it, add any DNS blacklist zone to ask it too. Both are on
the Configuration page (Blacklists). An e-mail comes when an address gets listed or delisted; a
listing shows on the server page, on the Security check page and in the
panel (the server needs a look). `mdshield rbl` checks now. A server behind
NAT has no public address of its own: put it in `addresses`. Spamhaus does
not answer queries sent through public resolvers (8.8.8.8, 1.1.1.1): the
check says so rather than reporting a listing; use a local resolver
(unbound) or your provider's.

**Security check** (CSF "Check Server Security"): `mdshield audit`, or the
Security check page of the web interface and of each server in the panel,
checks the server's own settings and says how to fix each finding; nothing
is changed. It looks at SSH (root login, passwords, empty passwords, tries,
who can reach the port), SELinux, automatic updates, a pending restart,
time synchronisation, kernel settings (SYN cookies, redirects, source
routing, address randomisation, protected links), other uid 0 accounts and
empty passwords, old services (telnet, rsh, tftp, xinetd...), databases
open to everyone (MySQL, PostgreSQL, Redis, MongoDB, Firebird...), an open
DNS resolver or open zone transfers (named), PHP (allow_url_include,
expose_php, display_errors) and MDShield itself (alert address, testing
mode, outgoing filtering, blocklists, other firewalls, web sign-in).
`mdshield audit --email` sends the report to the alert address.

## Blocklists and country blocking

**Blocklists** (the CSF `csf.blocklists` equivalent) are external lists of
known attackers, such as Spamhaus DROP or DShield, blocked in full:

```toml
[[blocklist]]
name     = "spamhaus-drop"
url      = "https://www.spamhaus.org/drop/drop_v4.json"
interval = "24h"
```

**Countries** (CSF `CC_DENY`, `CC_ALLOW_FILTER`, `CC_ALLOW_PORTS`):

```toml
[countries]
deny             = ["CN", "RU"]     # block these countries completely
allow_only       = ["RO"]           # or: only these countries may connect...
allow_only_ports = ["22"]           # ...to these ports (empty = every port)
```

```sh
mdshield update-lists     # download now (the daemon also does it on schedule)
mdshield lists            # what is loaded, when, and any errors
mdshield grep 45.12.3.4   # shows the list or country that matches
```

How it stays safe:

- **Downloads are cached on disk.** The firewall loads the lists at boot
  without network access. A failed download keeps the previous data and
  is retried after an hour.
- **Private and reserved ranges are always ignored.** If a list contains
  10.0.0.0/8 or 192.168.0.0/16, it can't cut off your LAN, and the allow
  list always wins.
- **`allow_only` takes effect only once the country data exists.** Until
  then you get a warning instead of a firewall that drops everyone. The
  local network always stays allowed.
- **Downloads have size limits, timeouts and per-list intervals.** Spamhaus
  and DShield ask for at most one download an hour.

Sizes, for reference (December 2026): Spamhaus DROP has about 1,800 IPv4
and 90 IPv6 networks, and DShield 20. Romania is about 4,800 networks,
China 15,000 and the United States 270,000. A set of 270,000 entries loads
in about 3 seconds and uses about 75 MB of kernel memory. Lookups during
filtering stay instant at any size.

The web interface has a **Blocklists & countries** page with the state of
every list and a button to download them now. Country data:
[IP Geolocation by DB-IP](https://db-ip.com) (CC BY 4.0).

## Docker and Podman

Docker publishes container ports with DNAT, so the traffic never reaches the
input chain. That is why classic firewalls do not protect containers, and
why CSF needed special handling. MDShield:

- **never touches Docker's tables.** It only replaces its own `inet mdshield`
  table, so restarting MDShield or Docker in any order is safe.
- **applies deny lists and bans to containers** through a forward chain,
  added automatically when Docker or Podman is detected.
- **can restrict published ports** (`docker.restrict_published = true`).
  Only the host ports listed in `docker.published_tcp`/`udp` are reachable
  from outside. Everything else a container publishes by accident (a
  database on `-p 3306:3306`, say) stays closed. A filter such as
  `tcp|in|d=8080|s=192.0.2.31` in `allow.list` opens one published port for
  one address.
- **a plain address in `allow.list` reaches every port, published container
  ports included**, whatever `restrict_published` says. To give an address
  SSH only, use a filter (see "Allow, ignore or a filter").

**A container that connects to its own host** (Apache Guacamole opening SSH
to the server it runs on, an app using a MariaDB installed on the host) is
not local traffic: it arrives from the container's address, such as
`172.18.0.4`, and passes the same rules as any visitor. If the port is not in
`tcp_in`, allow it for that Docker network only:

```sh
docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}/{{.IPPrefixLen}}{{"\n"}}{{end}}' guacd
mdshield allow 'tcp|in|d=22|s=172.18.0.0/16' "guacamole ssh"
mdshield ignore 172.18.0.0/16 "guacamole"   # optional: never ban it
```

Everyone who signs in through such a gateway shares the container's address,
so without the last line a few wrong passwords ban them all; with it, protect
the gateway itself (2FA). Docker may pick another network when the stack is
recreated; to keep it, set the subnet in `docker-compose.yml`
(`networks: <name>: ipam: config: - subnet: 172.18.0.0/16`). Connections from
containers to other servers, the internet or their own network need nothing.

To detect attacks on containerized apps, point a rule at the container logs,
for example `files = ["/var/lib/docker/containers/*/*-json.log"]` or
`journal = ["docker.service"]` with the journald log driver.

## SELinux

MDShield works with SELinux **enforcing, permissive or disabled**:

- Without extra packages, the daemon runs as `unconfined_service_t`, like any
  service without its own policy. Files are labeled with `restorecon` on
  install.
- The optional **`mdshield-selinux`** package (source in `dist/selinux/`)
  confines the daemon to its own `mdshield_t` domain. It is *experimental*
  and ships in permissive mode: denials are logged but not enforced while
  the policy is validated. Check with `ausearch -m avc -c mdshield`.
- `mdshield status` shows the SELinux mode and which domain the daemon uses.
  If a log file cannot be read, the daemon logs the exact command to look up
  SELinux denials.

## Layout

```
cmd/mdshield        CLI entry point
internal/toml       dependency-free TOML parser
internal/config     mdshield.toml schema, defaults, validation
internal/nft        ruleset rendering and atomic loading
internal/engine     shared logic of the CLI, the daemon and the API
internal/lists      allow/deny/ignore lists and advanced filters
internal/state      temporary entries and ban history
internal/rules      detection rules, RE2 matching, per-address and per-account counters
internal/daemon     log watching and banning (the lfd equivalent)
internal/tail       file follower (rotation-safe) and journald follower
internal/panel      control panel detection
internal/hostenv    Docker/Podman and SELinux detection
internal/feeds      blocklists and country data (download, parse, cache)
internal/dyndns     host names allowed by their current address
internal/weblogs    the websites' access logs of each panel
internal/rbl        DNS blacklist check of the server's addresses
internal/audit      security check (mdshield audit)
internal/qr         QR code generator for 2FA setup
internal/systrack   process tracking, directory watch, connections, integrity, accounts
internal/alert      e-mail through sendmail or SMTP
internal/history    versions of the edited files, diffs
internal/update     update checks and installation through dnf
internal/api        local JSON API on a Unix socket (served by the daemon)
internal/auth       password hashing, TOTP 2FA, users and roles
internal/webauth    sign-in, sessions, CSRF and HTTPS shared by both interfaces
internal/web        web interface (templates and assets embedded)
internal/central    central panel: CA, enrollment, agent sync, panel UI,
                    shared lists, alerts, backups
etc/                default configuration and rules
dist/               systemd units, RPM spec, SELinux module
test/e2e.sh         end-to-end test in a private network namespace
```

## Roadmap

Planned next:

- shared detection rules and blocklists in the central panel
- rules for Nextcloud and Guacamole logins
- Telegram alerts
- Romanian translation of the interfaces
- Debian and Ubuntu packages
- importer for existing CSF and APF configuration
- enforcing SELinux policy (after validation on real hosts)

The changes of each release are in [CHANGELOG.md](CHANGELOG.md).

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
