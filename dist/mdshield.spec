# Build the optional SELinux subpackage unless --without selinux
%bcond_without selinux

# Version and release come from the release tag (set by the GitHub workflow):
#   v0.1.0        -> 0.1.0-1
#   v0.1.0-beta.1 -> 0.1.0-0.1.beta1  (sorts before 0.1.0-1, so upgrades work)
%{!?md_version: %global md_version 0.1.0}
%{!?md_release: %global md_release 1}

Name:           mdshield
Version:        %{md_version}
Release:        %{md_release}%{?dist}
Summary:        nftables firewall and intrusion prevention (CSF/LFD-style)
License:        GPL-3.0-or-later
URL:            https://github.com/mendark123/mdshield
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  golang >= 1.24
BuildRequires:  systemd-rpm-macros
Requires:       nftables
Requires:       systemd
Requires(pre):  shadow-utils
%if %{with selinux}
BuildRequires:  selinux-policy-devel
%endif

# Go binaries carry no separate debuginfo in this package
%global debug_package %{nil}

%description
mdshield is a stateful nftables firewall with a log-watching intrusion
detection daemon, modeled on ConfigServer Security & Firewall (CSF/LFD).
It supports IPv4 and IPv6, allow/deny/ignore lists, temporary and
escalating bans, connection and rate limits, SMTP egress control, testing
mode with automatic rollback, and user-defined regex detection rules.
It works standalone and on cPanel, DirectAdmin, Plesk and other panels.

%if %{with selinux}
%package selinux
Summary:        Optional SELinux policy module for MDShield (experimental)
BuildArch:      noarch
Requires:       %{name} = %{version}-%{release}
Requires:       selinux-policy-targeted
Requires(post): policycoreutils
Requires(postun): policycoreutils

%description selinux
Confines the MDShield daemon to its own SELinux domain (mdshield_t).
MDShield works without this package, with SELinux enforcing or disabled.
The domain ships in permissive mode until the policy is validated.
%endif

%prep
%autosetup

%build
export CGO_ENABLED=0
go build -trimpath -buildmode=pie -mod=readonly \
  -ldflags "-s -w -X main.version=%{version}-%{md_release}" -o mdshield ./cmd/mdshield

%if %{with selinux}
make -C dist/selinux -f %{_datadir}/selinux/devel/Makefile mdshield.pp
%endif

%check
go test ./...

%install
install -D -m 0755 mdshield %{buildroot}%{_sbindir}/mdshield
install -d -m 0750 %{buildroot}%{_sysconfdir}/mdshield/rules.d
install -d -m 0700 %{buildroot}%{_sharedstatedir}/mdshield
install -m 0600 etc/mdshield.toml etc/allow.list etc/deny.list etc/ignore.list etc/dyndns.list %{buildroot}%{_sysconfdir}/mdshield/
install -m 0644 etc/blocklists.toml %{buildroot}%{_sysconfdir}/mdshield/
install -m 0644 etc/rules.d/*.toml %{buildroot}%{_sysconfdir}/mdshield/rules.d/
install -D -m 0644 dist/mdshield.service %{buildroot}%{_unitdir}/mdshield.service
install -D -m 0644 dist/mdshield-daemon.service %{buildroot}%{_unitdir}/mdshield-daemon.service
install -D -m 0644 dist/mdshield-web.service %{buildroot}%{_unitdir}/mdshield-web.service
install -D -m 0644 dist/mdshield-central.service %{buildroot}%{_unitdir}/mdshield-central.service
install -D -m 0640 etc/central.toml %{buildroot}%{_sysconfdir}/mdshield-central/central.toml
install -D -m 0644 dist/mdshield.sysusers %{buildroot}%{_sysusersdir}/mdshield.conf
install -D -m 0644 dist/mdshield.repo %{buildroot}%{_sysconfdir}/yum.repos.d/mdshield.repo
%if %{with selinux}
install -D -m 0644 dist/selinux/mdshield.pp %{buildroot}%{_datadir}/selinux/packages/mdshield.pp
%endif

%pre
getent group mdshield-web >/dev/null || groupadd -r mdshield-web
getent passwd mdshield-web >/dev/null || \
  useradd -r -g mdshield-web -d %{_sharedstatedir}/mdshield-web -s /sbin/nologin \
  -c "MDShield web interface" mdshield-web
getent group mdshield-central >/dev/null || groupadd -r mdshield-central
getent passwd mdshield-central >/dev/null || \
  useradd -r -g mdshield-central -d %{_sharedstatedir}/mdshield-central -s /sbin/nologin \
  -c "MDShield central panel" mdshield-central
exit 0

%post
%systemd_post mdshield.service mdshield-daemon.service mdshield-web.service mdshield-central.service
# Label files correctly when SELinux is enabled (no-op otherwise).
if [ -x /usr/sbin/restorecon ]; then
  /usr/sbin/restorecon -R %{_sbindir}/mdshield %{_sysconfdir}/mdshield %{_sysconfdir}/mdshield-central %{_sharedstatedir}/mdshield >/dev/null 2>&1 || :
fi
# MDShield replaces firewalld: disable and mask it so it cannot start next
# to MDShield (at boot two firewalls would both filter, and ports open in
# MDShield would stay closed). It keeps running until MDShield's rules are
# loaded, so the server is never left unfiltered; 'mdshield start' stops it.
if systemctl is-enabled firewalld.service >/dev/null 2>&1 || systemctl is-active firewalld.service >/dev/null 2>&1; then
  systemctl disable firewalld.service >/dev/null 2>&1 || :
  systemctl mask firewalld.service >/dev/null 2>&1 || :
  if systemctl is-active mdshield.service >/dev/null 2>&1; then
    systemctl stop firewalld.service >/dev/null 2>&1 || :
    echo "mdshield: firewalld stopped, disabled and masked (MDShield replaces it; undo: systemctl unmask firewalld)."
  else
    echo "mdshield: firewalld disabled and masked; it keeps running until 'mdshield start' loads MDShield's rules (undo: systemctl unmask firewalld)."
  fi
fi
if [ $1 -eq 1 ]; then
  echo "mdshield installed. Review /etc/mdshield/mdshield.toml (open ports!), then:"
  echo "  mdshield check && mdshield start && mdshield confirm"
  echo "  systemctl enable --now mdshield mdshield-daemon"
  echo "Web interface: mdshield web-user add admin, set [web] enabled = true,"
  echo "  then systemctl enable --now mdshield-web"
  echo "Central panel (optional, for several servers): see /etc/mdshield-central/central.toml"
fi

%posttrans
# Add the settings this version brought to the existing configuration
# files, with their explanations; values already set are never changed.
%{_sbindir}/mdshield config-update --quiet || :
if [ -x /usr/sbin/restorecon ]; then
  /usr/sbin/restorecon %{_sysconfdir}/mdshield/mdshield.toml %{_sysconfdir}/mdshield-central/central.toml >/dev/null 2>&1 || :
fi

%preun
%systemd_preun mdshield.service mdshield-daemon.service mdshield-web.service mdshield-central.service

%postun
if [ $1 -eq 0 ] && systemctl is-enabled firewalld.service 2>/dev/null | grep -q masked; then
  echo "mdshield removed. To use firewalld again: systemctl unmask firewalld && systemctl enable --now firewalld"
fi
%systemd_postun_with_restart mdshield-daemon.service mdshield-web.service mdshield-central.service

%if %{with selinux}
%post selinux
/usr/sbin/semodule -i %{_datadir}/selinux/packages/mdshield.pp >/dev/null 2>&1 || :
/usr/sbin/restorecon -R %{_sbindir}/mdshield %{_sysconfdir}/mdshield %{_sysconfdir}/mdshield-central %{_sharedstatedir}/mdshield >/dev/null 2>&1 || :

%postun selinux
if [ $1 -eq 0 ]; then
  /usr/sbin/semodule -r mdshield >/dev/null 2>&1 || :
  /usr/sbin/restorecon -R %{_sbindir}/mdshield %{_sysconfdir}/mdshield %{_sysconfdir}/mdshield-central %{_sharedstatedir}/mdshield >/dev/null 2>&1 || :
fi

%files selinux
%{_datadir}/selinux/packages/mdshield.pp
%endif

%files
%license LICENSE
%doc README.md CHANGELOG.md
%{_sbindir}/mdshield
%{_unitdir}/mdshield.service
%{_unitdir}/mdshield-daemon.service
%{_unitdir}/mdshield-web.service
%{_unitdir}/mdshield-central.service
%{_sysusersdir}/mdshield.conf
%config(noreplace) %{_sysconfdir}/yum.repos.d/mdshield.repo
%dir %attr(0750,root,mdshield-web) %{_sysconfdir}/mdshield
%dir %attr(0750,root,root) %{_sysconfdir}/mdshield/rules.d
%config(noreplace) %attr(0640,root,mdshield-web) %{_sysconfdir}/mdshield/mdshield.toml
%config(noreplace) %attr(0600,root,root) %{_sysconfdir}/mdshield/allow.list
%config(noreplace) %attr(0600,root,root) %{_sysconfdir}/mdshield/deny.list
%config(noreplace) %attr(0600,root,root) %{_sysconfdir}/mdshield/ignore.list
%config(noreplace) %attr(0600,root,root) %{_sysconfdir}/mdshield/dyndns.list
%config(noreplace) %{_sysconfdir}/mdshield/rules.d/*.toml
%config(noreplace) %attr(0644,root,root) %{_sysconfdir}/mdshield/blocklists.toml
%dir %attr(0700,root,root) %{_sharedstatedir}/mdshield
%dir %attr(0750,root,mdshield-central) %{_sysconfdir}/mdshield-central
%config(noreplace) %attr(0640,root,mdshield-central) %{_sysconfdir}/mdshield-central/central.toml

%changelog
* Wed Dec 23 2026 mdshield maintainers - 0.5.24-1
- Alerts that cannot be e-mailed are kept and tried again, also after a
  restart, on the servers and on the central panel
- Update report misses no package when a check overlaps an update
- E-mails say when a ban blocks nothing because the firewall is stopped

* Tue Dec 22 2026 mdshield maintainers - 0.5.23-1
- Web interface: edit entries of the allow, deny and ignore lists in place
  (address, ports, note), also from the central panel

* Sun Dec 20 2026 mdshield maintainers - 0.5.22-1
- ModSecurity rule reads Webuzo's per-domain nginx error logs
- ModSecurity rule patterns anchored at the start of the line, so text
  chosen by the attacker cannot pick the banned address

* Sun Dec 20 2026 mdshield maintainers - 0.5.21-1
- Websites' access logs chosen per panel (%WEBLOGS%), one log per request
  when nginx is in front of Apache; Webuzo reads nginx's logs
- New log files (new sites) followed without a reload
- aaPanel, ISPConfig and CloudPanel detected
- CI tests with supported Go versions; monthly Go/govulncheck check

* Thu Dec 17 2026 mdshield maintainers - 0.5.20-1
- Configuration: the [dyndns] explanation is back above [dyndns]
  (config-update fixes files updated by 0.5.19)

* Thu Dec 17 2026 mdshield maintainers - 0.5.19-1
- Bans on the attacked service's ports only ([ban] port_only, ports in rules)
- Allow by host name for dynamic IPs ([dyndns], dyndns.list, mdshield dyndns)
- Distributed attacks and compromised accounts ([distributed], accounts
  and logins patterns in rules)

* Thu Dec 17 2026 mdshield maintainers - 0.5.18-1
- High load alert ([load]), blacklist check ([rbl], off by default,
  mdshield rbl), security check (mdshield audit, Security check page)

* Thu Dec 17 2026 mdshield maintainers - 0.5.17-1
- Update report: when the update happened, why no restart is needed
- SELinux module: rules seen on AlmaLinux 10 (still permissive)

* Wed Dec 16 2026 mdshield maintainers - 0.5.16-1
- Check for updates works with SELinux enforcing (no systemd-run --pipe)
- mdshield-web no longer restarts forever when [web] is disabled
- SELinux module labels /usr/bin/mdshield (EL10)

* Wed Dec 16 2026 mdshield maintainers - 0.5.15-1
- Panel Shared lists: edit an entry (servers, note) with exceptions for
  single servers
- mdshield status counts filters and the entries from the central panel

* Tue Dec 15 2026 mdshield maintainers - 0.5.14-1
- Update report: restart check made by MDShield itself (core packages
  installed since boot), as needs-restarting cannot run in the sandbox

* Mon Dec 14 2026 mdshield maintainers - 0.5.13-1
- integrity.report_updates: one e-mail per package update, with the
  packages and whether a restart is needed
- Panel Shared lists: clearer summary of which groups get no entry

* Fri Dec 11 2026 mdshield maintainers - 0.5.12-1
- ban.perm_expire: automatic permanent bans can expire after a set time

* Fri Dec 11 2026 mdshield maintainers - 0.5.11-1
- mdshield join opens the panel port itself when egress is filtered
- Webuzo shown as the panel in the web interface; clearer testing status

* Fri Dec 11 2026 mdshield maintainers - 0.5.10-1
- mdshield ignore/unignore; allow, allow filters and ignore documented
  (ports reached, protection from bans, reverse proxies)
- Rules can name needed settings; portscan without log_dropped is reported
  by check, the daemon and the web interface
- Connections: Ignore button for addresses near the connection limit

* Fri Dec 11 2026 mdshield maintainers - 0.5.9-1
- New logo
- Panel pages for many servers: Blocklists by server and group with sums,
  folding and a problems filter; Look up, Shared lists, Bans, Activity and
  drop-downs grouped and trimmed to what needs a look

* Fri Dec 11 2026 mdshield maintainers - 0.5.8-1
- Panel overview for many servers: tiles only for servers needing a look,
  grouped searchable and sortable server table; grouped server list with
  search; names sorted with numbers by value

* Fri Dec 11 2026 mdshield maintainers - 0.5.7-1
- Connections page: visitors by address with status and Block 1h,
  listening services and how they are reachable, outgoing connections

* Fri Dec 11 2026 mdshield maintainers - 0.5.6-1
- One e-mail for repeated logins of the same user and address within two
  minutes; sender names (with diacritics) in alert e-mails
- test-rule reports alert rules as events; README updated

* Fri Dec 11 2026 mdshield maintainers - 0.5.5-1
- Fix: SSH bans and SSH login alerts on systems where OpenSSH logs as
  sshd-session (EL10, recent EL9)

* Fri Dec 11 2026 mdshield maintainers - 0.5.4-1
- New login alerts: sudo to root and console logins

* Fri Dec 11 2026 mdshield maintainers - 0.5.3-1
- New detection rule for Axigen login failures

* Mon Dec 07 2026 mdshield maintainers - 0.5.2-1
- Directory watching skips dracut's work directories (initramfs builds
  after kernel updates)

* Sun Dec 06 2026 mdshield maintainers - 0.5.1-1
- With egress filtering on, a server joined to the central panel opens the
  panel's port by itself

* Sat Dec 05 2026 mdshield maintainers - 0.5.0-1
- Servers can take test versions (betas), set on their overview page or
  from the central panel; the panel marks them and "Update all" installs
  betas only there
- Central panel: the blocklists table updates by itself; import help text
  no longer overlaps the drop-downs

* Sat Dec 05 2026 mdshield maintainers - 0.4.0-1
- Central panel downloads blocklists and country data once and hands them
  to the servers; servers fall back to direct downloads when the panel is
  unreachable; per list "Downloaded by: each server itself"
- Fix: the local web interface did not start on servers with blocklists
  from the panel

* Fri Dec 04 2026 mdshield maintainers - 0.3.0-1
- Central panel: Settings page for e-mail alerts (with a test button and
  a choice of events) and daily backups
- Central panel: blocklists assigned to servers, groups or single servers,
  turned off per server, shown per server; import from a server; kept on
  the server after 'mdshield leave'

* Fri Dec 04 2026 mdshield maintainers - 0.2.0-1
- Configuration form in the web interface and the central panel (CSF-style
  sections, help from the file, diff before saving)
- Faster with large blocklists: no full table listing per page, lists
  joined before loading, daemon bans added in batches
- New [protection] lists_new_only; panel = "webuzo" accepted
- New settings are added to existing configuration files on upgrade
  (mdshield config-update)

* Thu Dec 03 2026 mdshield maintainers - 0.1.0-1
- First stable release, see CHANGELOG.md: nftables firewall, detection
  daemon with regex rules, web interface with 2FA and configuration history,
  Docker/Podman support, optional SELinux module, optional central panel
  (full server interface, shared lists, updates, alerts, backups)
