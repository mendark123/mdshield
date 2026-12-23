# Changelog

## 0.5.24 (2026-12-23)

### Fixes
- An alert that could not be e-mailed (a DNS failure, the mail server down)
  was tried once and lost. Alerts are now kept in
  `/var/lib/mdshield/mail-queue.json` and tried again, after a restart too,
  for up to 3 days; a late one says when it dates from and why. The central
  panel does the same with its own alerts
- Update report (`report_updates`): packages installed while a check was
  running could be missing from it, and many file alerts at the same time
  could use up the hourly e-mail limit before it was sent
- Bans while the firewall is stopped (`mdshield -x`) were logged and
  e-mailed as "blocked", though nothing was blocked. The e-mail now says
  "NOT blocked: the firewall is stopped" and how to start it, and the
  Activity entry says so too

## 0.5.23 (2026-12-22)

### New
- Allowed, Blocked and Ignored pages: Edit next to each entry changes its
  address, ports (filter) or note in place, also from the central panel

## 0.5.22 (2026-12-20)

### Fixes
- ModSecurity rule: Webuzo with ModSecurity on nginx writes the blocks to
  one error log per domain (`/usr/local/apps/nginx/var/log/*.err`), with
  the visitor's address; these are read now
- ModSecurity rule: the patterns are anchored at the start of the line.
  The nginx form took the first ", client: <address>" of the line, and the
  URI written before it could hold one chosen by the attacker, so another
  address could be banned

## 0.5.21 (2026-12-20)

### New
- Websites' access logs per panel (`files = ["%WEBLOGS%"]` in a rule, used
  by the WordPress rule): the right logs for cPanel, DirectAdmin, Plesk,
  Webuzo, CyberPanel, CWP, HestiaCP, aaPanel, ISPConfig, InterWorx and
  CloudPanel. Where nginx is in front of Apache only one of the two logs is
  read, so a request is not counted twice; error logs, byte counters and
  rotated copies are left out. `mdshield weblogs` shows the choice,
  `[weblogs] files` replaces it
- Webuzo with nginx in front of Apache (Apache then logs only 127.0.0.1):
  the nginx logs in `/usr/local/apps/nginx/var/log/` are read, so the
  WordPress rule sees the visitors' addresses there; the ModSecurity and
  HTTP auth rules also read nginx's error log there
- New log files (a site added on the panel) are followed within 5 minutes,
  without a reload
- aaPanel, ISPConfig and CloudPanel are detected

### Build
- Tests run with the two Go versions that get security fixes (instead of
  Go 1.22); building needs Go 1.24 or newer
- A monthly check compares the latest release with AlmaLinux's newest Go
  and runs govulncheck on the released binaries; it opens an issue asking
  for a patch release when a rebuild would pick up a fix

## 0.5.20 (2026-12-17)

### Fixes
- Configuration: the explanation of `[dyndns]` was written above
  `[distributed]`, so the Configuration page showed it under "Distributed
  attacks", and the list of services named Plesk. `mdshield config-update`
  (run by the RPM) moves it back in files updated by 0.5.19

## 0.5.19 (2026-12-17)

### New
- Ban only the attacked service (`[ban] port_only`, CSF `LF_SELECT`, off by
  default): a temporary ban blocks the address only on the ports of the
  rule that caught it, so a customer who mistypes the mail password keeps
  the websites and SSH. Rules have a new `ports` setting (`"ssh"` = the
  ports in sshd_config); the bundled rules list theirs. Permanent bans,
  rules without ports and bans added by hand still block every port.
  `mdshield bans`, the Temporary page, the rules page and the panel show
  the ports
- Allow by host name (`[dyndns]`, `dyndns.list`, CSF `DYNDNS`): for a home
  connection with a dynamic DNS name. The names are looked up every 10
  minutes and the firewall follows the new address; a failed lookup keeps
  the previous one. `mdshield dyndns add|remove|refresh`, and a "Host
  names" section on the Allowed page. `ignore = true` only protects the
  address from bans instead of allowing it
- Distributed attacks and compromised accounts (`[distributed]`, CSF
  `LF_DISTATTACK`, `LF_DISTSMTP`, `LF_DISTFTP`): one account failing from
  10 addresses within an hour bans all of them, and every further address
  that tries it while the attack lasts; one account logging in from 10
  addresses (a stolen password) bans them and e-mails to change the
  password. The number, the window, the ban and `ignore_users` are in the
  configuration. Rules have new `accounts` and `logins` patterns; the
  bundled rules have them for SSH, Dovecot, Postfix, Exim, Axigen, the FTP
  servers, cPanel, DirectAdmin, Webmin, HTTP auth and Vaultwarden.
  `mdshield test-rule` lists the accounts seen from the most addresses

## 0.5.18 (2026-12-17)

### New
- High load alert (`[load]`, CSF `PT_LOAD`): an e-mail with the load, free
  memory and the busiest processes when the load average reaches a level
  (default twice the CPUs), then none for an hour. The load shows on the
  server page; a server over its level needs a look in the panel
- Blacklist check (`[rbl]`, off by default, CSF RBLCheck): the server's
  public IPv4 addresses are looked up on the DNS blacklists in `lists`
  (nine by default; remove or add any) every 12 hours, with an e-mail when
  an address is listed or delisted; `mdshield rbl` checks now. Listings
  show on the server page and in the panel. On/off, the lists and the
  addresses are on the Configuration page (Blacklists, High load)
- Security check (`mdshield audit`, Security check page, CSF "Check Server
  Security"): SSH, SELinux, automatic updates, pending restart, clock,
  kernel settings, accounts, old services, databases open to everyone,
  named recursion and zone transfers, PHP and MDShield's own settings, each
  with how to fix it; `--email` sends the report

## 0.5.17 (2026-12-17)

### System integrity
- update report: says when the update happened, and why no restart is
  needed: either the server was already restarted after the update (the
  report then comes at the first check after boot), or no kernel or core
  library was updated. "No restart needed for the kernel" read as if a
  restart might still be due for something else

### SELinux module
- rules for what the confined daemon (`mdshield_t`) was seen doing on
  AlmaLinux 10: journalctl and systemctl, network sysctls and /sys,
  connections to the central panel, SMTP and HTTPS, name resolution, and
  reading users' files in /tmp (directory watching), hashing programs of
  every type (integrity) and Docker's files under /run. The domain stays
  permissive

## 0.5.16 (2026-12-16)

### Fixes
- "Check for updates" failed with "Failed to start transient service unit:
  Connection reset by peer" on a server with SELinux enforcing: the check
  passed the daemon's pipes to systemd (`systemd-run --pipe`), which SELinux
  can refuse, and systemd dropped the connection. The check now writes its
  output to a file (/var/lib/mdshield/update-check.out) and reads it back
- mdshield-web.service restarted every few seconds forever when it was
  enabled while `[web] enabled = false` (for instance after turning the
  web interface off from the panel). It now exits cleanly and says how to
  turn the service off
- SELinux module: on EL10, where the policy treats /usr/sbin as /usr/bin,
  the program kept the bin_t label and the daemon was never confined
  (`mdshield_t`); /usr/bin/mdshield is now labelled too

## 0.5.15 (2026-12-16)

### Central panel
- Shared lists: each entry has an Edit page. Change the servers it goes to
  (all servers or a group), except single servers (ticked servers do not
  get it), and its note, without removing and adding it again. The list
  shows "all servers, except srv3, srv7"

### Fixes
- `mdshield status` counted only the plain addresses of each list; it now
  shows addresses and filters ("2 addresses, 5 filters") and the entries
  that come from the central panel. The web interface's "Allowed" line
  counted filters already but called them addresses; it now says entries

## 0.5.14 (2026-12-15)

### Fixes
- update report: `needs-restarting -r` failed inside the daemon's sandbox
  (it could not write /var/log/dnf.log) and its error was shown as the
  reason for a restart. It now logs to a temporary directory and uses the
  dnf cache only; only its verdict ("Reboot is required" and what was
  updated) is used, anything else is ignored. The kernel check is unchanged

## 0.5.13 (2026-12-14)

### System integrity
- `[integrity] report_updates` (off by default): after a package update,
  automatic updates included, one informational e-mail lists the packages
  installed or updated and says whether a restart is needed (a newer kernel
  than the running one, or `needs-restarting -r`). Integrity alerts stay
  as they were: files identical to their package are still not reported

### Fixes
- panel, Shared lists: "All N servers have the latest shared lists" read as
  if every server had every entry. It now says the servers are up to date,
  names the groups that get no shared entry (nothing is for all servers or
  for them), and lists how many entries each server gets

## 0.5.12 (2026-12-11)

### Bans
- `[ban] perm_expire`: automatic permanent bans (from `perm_after`) are
  lifted after this long, e.g. `"30d"`; `"0"` (default) keeps them forever.
  Addresses blocked by hand never expire. Each lifted ban is logged
  ("permanent ban expired") and shows in Activity

## 0.5.11 (2026-12-11)

### Fixes
- `mdshield join` works on a server with egress filtering: it opens the
  panel's address and port for the join (and the daemon's first
  connection) by itself; the next load of the firewall has the permanent
  "central panel" rule instead. Before, the join was blocked unless the
  panel was in allow.list or its port in tcp_out
- web interface and panel: a Webuzo server showed "No control panel" under
  This server, although detection (and its rules) worked
- `mdshield status` in testing mode now says that only `mdshield restart`
  (`-r`) must be confirmed, not the start at boot

## 0.5.10 (2026-12-11)

### Lists
- `mdshield ignore <ip> [comment]` and `mdshield unignore <ip>`: the ignore
  list from the command line
- documented what each kind of trust does, in the README ("Allow, ignore or
  a filter: which one?"), the list files, mdshield.toml and the Allowed and
  Ignored pages: a plain address in allow.list reaches every port,
  published container ports included, and is never banned; a filter opens
  one port, is checked before bans (the port stays open while the address
  is banned) and does not protect the address from bans; ignore.list opens
  nothing and only prevents bans. Behind a reverse proxy, the proxy belongs
  in ignore.list, or the connection limit can ban it

### Detection rules
- rules can name settings they need (`needs = ["general.log_dropped"]`);
  an enabled rule whose needs are off is reported by `mdshield check`, by
  the daemon at start and on the Detection rules page ("not working").
  Rules that read MDShield's drop log (portscan) need log_dropped even in
  rules files from before this version

### Web UI
- Connections: an Ignore button for an address near the connection limit
  (a reverse proxy, say)

## 0.5.9 (2026-12-11)

### Web UI
- new logo: a shield with a solid half cut into firewall rules and an
  outlined half; in the menu it still takes the color of the firewall state

### Central panel
- Blocklists for many servers: servers are now the rows and the lists the
  columns; servers are grouped, each group with a row that sums every list
  ("8/9", "7/8 failed") and folds away (groups with nothing wrong start
  folded; your choice is remembered), with a search box and "Only servers
  with a problem"
- Look up shows the servers where the address was found first; the servers
  where it is not listed fold into one line
- Shared lists: one line says how many servers have the latest lists; only
  the others are listed
- Bans: a search box on both tables (address, server, group, rule)
- Activity: filter by group as well as by server
- server choices in every drop-down are sorted into their groups
- Groups shows how many servers of a group need a look
- servers are sorted by name with numbers by value on every page

## 0.5.8 (2026-12-11)

### Central panel
- many servers: the overview shows large tiles only for servers that need a
  look (firewall off, offline, testing, another firewall active, an update
  waiting), or one line when all are fine; below, every server in a table
  grouped by group, with a search box and sortable columns (state, bans now,
  bans in 24h, version, last seen)
- the server list on the left is grouped by group, with folding groups
  (remembered in the browser), a search box from 9 servers up, the servers
  needing a look first in their group, and its own scroll
- servers are sorted by name with numbers by value (srv2 before srv10);
  long host names on the tiles break at the dots

## 0.5.7 (2026-12-11)

### Web UI
- Connections page (local web UI and the panel): who is connected to the
  server right now, by address, with the services they use and whether the
  address is allowed, banned, denied or near the connection limit, and a
  Block 1h button; the listening services with their program and whether
  they are reachable from anywhere, from allowed addresses only or from this
  server only; and the outgoing connections by program. Updates every 10
  seconds; `GET /v1/connections` on the local API gives the same data

## 0.5.6 (2026-12-11)

### Alerts
- one e-mail for logins of the same user from the same address within two
  minutes: SSH clients often open a second connection right after the
  first (file browser, tunnel), which gave two identical e-mails. Activity
  still lists every login
- the sender may carry a name, with diacritics too:
  `from = "MDShield srv3 <mdshield@example.com>"`

### Command line
- `mdshield test-rule` shows alert rules (SSH and console logins, su and
  sudo to root) as events that would be reported, by user and address,
  instead of a ban threshold; rules without an address (su, sudo) are
  counted too

### Documentation
- the README covers the new login alerts (console, sudo), the sender name,
  one e-mail per repeated login, `test-rule` for alert rules,
  `test-alert` and `config-update`, the dracut exception and the panel port
  under egress filtering

## 0.5.5 (2026-12-11)

### Fixes
- SSH: OpenSSH 9.8 and newer (EL10, and EL9 from 9.6 on) log sessions as
  `sshd-session[pid]` (and `sshd-auth`), not `sshd[pid]`. The SSH rules
  missed those lines, so SSH logins gave no alert and failed SSH logins
  were not banned on these systems.
  The `sshd`, `sshd-preauth` and `ssh-login` rules match both now

## 0.5.4 (2026-12-11)

### Alerts
- new login alerts, like CSF: `sudo-root` (every sudo to root: `sudo -i`,
  `sudo su -`, `sudo command`) and `console-login` (a login on the local
  screen, a KVM/VNC console or a serial console), next to the existing
  `ssh-login` and `su-root`. They are e-mailed with `[alerts] on_login`

## 0.5.3 (2026-12-11)

### Detection
- new rule `axigen`: login failures of the Axigen mail server (webmail,
  IMAP, POP3, SMTP, WebAdmin) from its security log
  (`/var/opt/axigen/log/security.txt`, with `enableSecurityLog = yes`);
  5 failures in an hour ban for an hour, like the usual CSF filter

## 0.5.2 (2026-12-07)

### Detection
- directory watching no longer reports the scripts dracut puts in
  `/var/tmp/dracut.XXXXXXX/` while it builds an initramfs (after every
  kernel update); only directories made by root and closed to other users
  are skipped, so the name cannot be used to hide files

## 0.5.1 (2026-12-06)

### Firewall
- with `egress_filtering = true`, a server joined to the central panel can
  still reach it: the panel's port is opened by itself (to the panel's
  address when the URL holds one), without adding it to `tcp_out`

## 0.5.0 (2026-12-05)

### Updates
- a server can take test versions: "Take test versions" on its overview page
  (locally or from the central panel). Its update checks and updates then
  include the testing repository; the panel marks it "beta", so "Update
  all" installs a beta only on these servers. "Stop test versions" goes
  back to final versions (a beta already installed stays until the next
  final version replaces it).

### Central panel
- the blocklists table updates by itself: every few seconds while a change
  is on its way to the servers, every 30 seconds otherwise; no more
  reloading the page after turning a list on or off
- the help text under "Apply them to" (importing blocklists) no longer
  overlaps the drop-downs

## 0.4.0 (2026-12-05)

### Central panel
- the panel downloads each blocklist once and hands it to the servers over
  their panel connection, instead of every server downloading it; the
  country data too. Servers keep their copies and download a list
  themselves only while the panel is unreachable for more than two
  intervals (or has not downloaded a new list within 10 minutes). Per
  list, "Downloaded by: each server itself" keeps the old behaviour. The
  blocklists table shows the panel's own download in its own column.

### Fixes
- the local web interface (port 8443) did not start on a server that has
  blocklists from the central panel: it runs as its own user and could not
  read `/etc/mdshield/central/blocklists.toml` (readable by root only); it
  does not need that file, so it is skipped there

## 0.3.0 (2026-12-04)

### Central panel
- Manage > Settings: e-mail alerts (address, SMTP server, user, password,
  offline delay, e-mails per hour) and daily backups are set in the panel,
  with a test button. Choose which events are e-mailed (`[alerts] notify`):
  offline, firewall off, testing mode, another firewall, failed update.
  The settings apply at once and are kept in `data_dir/settings.json`.
- Blocklists in the panel: assign each list to all servers, groups or
  single servers, turn it off on single servers, and see every list on every
  server (addresses, download errors, refusals) in one table. Servers
  download the lists themselves and keep them without the panel; a panel
  list replaces a local list with the same name or URL. Import the lists a
  server already uses. `mdshield leave` keeps the panel's lists in the
  local blocklists.toml.

## 0.2.0 (2026-12-04)

### Web interface
- the configuration opens as a form, as in CSF: one field per setting,
  sections as tabs, the explanations from the comments in the file, a
  search box and a count of changed settings. Before saving, the changes
  are checked and shown as a diff; only the changed values are rewritten,
  so comments and layout stay. The text editor is still there ("Text
  file"). The same form is available for every server in the central panel.

### Packaging
- on upgrade, new settings are added to `mdshield.toml` and `central.toml`
  with their explanations and default values; values already set, and
  settings commented out on purpose, are not touched
  (`mdshield config-update`, `--dry-run` to preview)

### Firewall
- blocklists and country lists are joined before loading: duplicates and
  addresses inside larger networks are dropped, neighbouring networks are
  merged, so the sets are smaller and need no merging by nft
- bans from the daemon are added in batches (one nft run for all the bans
  of the same moment): with large blocklists every nft run takes about a
  second, so an attack from many addresses no longer delays the daemon
- new `[protection] lists_new_only` (off by default): blocklists and
  countries are checked only for the first packet of a connection

### Fixes
- the web interface and the central panel are fast again with large
  blocklists or country lists: checking whether the firewall is running
  listed the whole table, set elements included (about a second per
  150,000 entries, on every page); it now lists a single chain. Address
  look-ups read only the small sets they need.
- `panel = "webuzo"` can be set by hand (it was detected automatically,
  but refused when written in the configuration)

## 0.1.0 (2026-12-03, first stable release)

A firewall and intrusion detection system for Enterprise Linux 9 and 10,
in the spirit of CSF and APF, built on nftables.

### Firewall
- nftables ruleset loaded atomically (`table inet mdshield`), IPv4 and IPv6
- open ports (`tcp_in`, `udp_in`, ranges), optional egress filtering, ICMP
- allow, deny and ignore lists, temporary entries, CSF-style advanced
  filters (`tcp|in|d=22|s=192.0.2.0/24`), which also open published
  container ports for one address
- testing mode: new rules roll back unless confirmed
- connection limit per address, SYN/port flood limits, port knocking
- blocklists (`blocklists.toml`) and country blocking or allow-only (DB-IP)
- Docker and Podman: lists and bans apply to containers; published ports can
  be restricted to a list
- turns off firewalld and ufw when it takes over; warns about CSF, APF and
  SecLayer running next to it

### Detection
- regular-expression rules on log files and the journal (`rules.d/*.toml`):
  SSH, mail (Exim, Postfix, Dovecot), FTP, web (WordPress, ModSecurity, HTTP
  auth), panels (cPanel, DirectAdmin, Plesk, CWP, Webuzo, Webmin), Vaultwarden
- bans with escalation (double each time, up to a cap) and permanent bans
- login alerts, process tracking, temporary folder watch, connection
  tracking, file integrity (verified against rpm), account changes
- alerts by e-mail through sendmail or an SMTP server (SSL or STARTTLS)

### Web interface
- HTTPS only, password plus optional TOTP, administrators and view-only
  users, CSRF protection, strict CSP, runs unprivileged
- lists, lookup, rule editor and tester, blocklists and countries,
  configuration with checks, activity, firewall start, stop and confirm
- configuration history: every version of the edited files, with diff and
  one-click restore

### Central panel (optional)
- servers connect to the panel (no inbound port on servers), enroll with
  one-time tokens that pin the panel's certificate authority, mutual TLS
- the full interface of every server inside the panel; each server enforces
  its own policy (`read_only`, `allow_config`)
- fleet overview, bans from all servers, lookup everywhere, actions on one
  server, a group or all, groups with optional ban sharing
- shared allow and deny lists for all servers or a group
- updates of MDShield on the servers, one by one or all at once
- e-mail alerts for offline servers, stopped firewalls, pending rules,
  other firewalls and failed updates
- daily backups and encrypted downloads; restore from the command line

### Packaging
- signed RPMs for EL9 and EL10, dnf repository (stable and testing)
- systemd units with sandboxing, optional SELinux module
