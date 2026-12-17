// Package audit checks a server's security settings and reports what to
// improve (CSF "Check Server Security", for EL9/EL10 servers).
package audit

import (
	"bufio"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/mendark123/mdshield/internal/auth"
	"github.com/mendark123/mdshield/internal/config"
	"github.com/mendark123/mdshield/internal/hostenv"
	"github.com/mendark123/mdshield/internal/systrack"
)

// Status of a check.
const (
	OK   = "ok"
	Warn = "warn" // a weakness worth fixing
	Info = "info" // worth knowing, a choice rather than a fault
)

// Check is one finding.
type Check struct {
	Area   string `json:"area"`
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
	Fix    string `json:"fix,omitempty"`
}

// Root prefixes every file path (tests use a fake tree).
var Root = ""

// Hooks for tests.
var (
	UnitActive  = func(unit string) bool { a, _ := hostenv.UnitState(unit); return a == "active" }
	UnitEnabled = func(unit string) bool {
		_, e := hostenv.UnitState(unit)
		return e == "enabled" || e == "enabled-runtime"
	}
	Kernel    = systrack.KernelPending
	Listening = func() []systrack.Socket {
		var out []systrack.Socket
		for _, s := range systrack.Sockets() {
			if s.State == "listen" {
				out = append(out, s)
			}
		}
		return out
	}
	PHPIni = func() (map[string]string, bool) {
		php, err := exec.LookPath("php")
		if err != nil {
			return nil, false
		}
		out, err := exec.Command(php, "-r", `foreach (["expose_php","allow_url_include","display_errors","allow_url_fopen"] as $k) echo $k,"=",ini_get($k),"\n";`).Output()
		if err != nil {
			return nil, false
		}
		m := map[string]string{}
		for _, l := range strings.Split(string(out), "\n") {
			if k, v, ok := strings.Cut(l, "="); ok {
				m[k] = strings.TrimSpace(v)
			}
		}
		return m, true
	}
)

func read(path string) (string, bool) {
	b, err := os.ReadFile(filepath.Join(Root, path))
	return string(b), err == nil
}

// Run makes every check.
func Run(c *config.Config) []Check {
	var out []Check
	out = append(out, sshChecks(c)...)
	out = append(out, systemChecks()...)
	out = append(out, kernelChecks(c)...)
	out = append(out, accountChecks()...)
	out = append(out, serviceChecks()...)
	out = append(out, exposureChecks(c)...)
	out = append(out, dnsChecks()...)
	out = append(out, phpChecks()...)
	out = append(out, mdshieldChecks(c)...)
	return out
}

// Counts returns how many checks have each status.
func Counts(cs []Check) (ok, warn, info int) {
	for _, c := range cs {
		switch c.Status {
		case OK:
			ok++
		case Warn:
			warn++
		default:
			info++
		}
	}
	return
}

// ---- SSH ----

// sshConfig reads the effective sshd settings: the first value of each
// keyword wins (sshd's rule), Include files are read in place, and a
// Match block ends the global part.
func sshConfig() map[string]string {
	m := map[string]string{}
	for k, vs := range sshConfigAll() {
		m[k] = vs[0]
	}
	return m
}

// sshConfigAll returns every value of each global sshd keyword, in order
// (Port and ListenAddress may repeat).
func sshConfigAll() map[string][]string {
	m := map[string][]string{}
	var readFile func(path string, depth int) bool
	readFile = func(path string, depth int) bool {
		f, err := os.Open(filepath.Join(Root, path))
		if err != nil {
			return true
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			k, v, _ := strings.Cut(strings.Join(strings.Fields(line), " "), " ")
			k = strings.ToLower(k)
			if k == "match" {
				return false
			}
			if k == "include" && depth < 4 {
				for _, pat := range strings.Fields(v) {
					if !filepath.IsAbs(pat) {
						pat = filepath.Join("/etc/ssh", pat)
					}
					files, _ := filepath.Glob(filepath.Join(Root, pat))
					sort.Strings(files)
					for _, inc := range files {
						if !readFile(strings.TrimPrefix(inc, Root), depth+1) {
							return false
						}
					}
				}
				continue
			}
			m[k] = append(m[k], strings.ToLower(strings.Trim(v, `"`)))
		}
		return true
	}
	readFile("/etc/ssh/sshd_config", 0)
	return m
}

// SSHPorts returns the ports sshd listens on (its Port lines, 22 when
// there are none).
func SSHPorts() []int {
	var out []int
	seen := map[int]bool{}
	for _, v := range sshConfigAll()["port"] {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n < 65536 && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		out = []int{22}
	}
	return out
}

func sshChecks(c *config.Config) []Check {
	if _, ok := read("/etc/ssh/sshd_config"); !ok {
		return nil
	}
	m := sshConfig()
	get := func(k, def string) string {
		if v, ok := m[k]; ok {
			return v
		}
		return def
	}
	var out []Check
	add := func(name, status, detail, fix string) {
		out = append(out, Check{Area: "SSH", Name: name, Status: status, Detail: detail, Fix: fix})
	}
	switch root := get("permitrootlogin", "prohibit-password"); root {
	case "yes":
		add("Root login", Warn, "root may log in with a password", "PermitRootLogin prohibit-password (keys only) or no, in /etc/ssh/sshd_config.d/; then systemctl reload sshd")
	case "no":
		add("Root login", OK, "root may not log in over SSH", "")
	default:
		add("Root login", OK, "root may log in with a key only ("+root+")", "")
	}
	if get("passwordauthentication", "yes") == "yes" {
		add("Passwords", Warn, "SSH accepts passwords: they can be guessed (MDShield bans the guessers, but a weak password can still fall)", "use keys, then PasswordAuthentication no; or keep passwords and allow SSH only from your addresses (allow.list filter)")
	} else {
		add("Passwords", OK, "keys only", "")
	}
	if get("permitemptypasswords", "no") == "yes" {
		add("Empty passwords", Warn, "accounts without a password may log in", "PermitEmptyPasswords no")
	}
	if n, err := strconv.Atoi(get("maxauthtries", "6")); err == nil && n > 6 {
		add("Tries per connection", Info, fmt.Sprintf("MaxAuthTries %d: more guesses per connection than needed", n), "MaxAuthTries 3")
	}
	if get("x11forwarding", "no") == "yes" {
		add("X11 forwarding", Info, "on; a server rarely needs it", "X11Forwarding no")
	}
	port := get("port", "22")
	open := false
	if ports, err := config.ParsePorts(c.Ports.TCPIn); err == nil {
		if p, err := strconv.Atoi(port); err == nil {
			open = config.PortsContain(ports, p)
		}
	}
	if open {
		add("Who can reach SSH", Info, "port "+port+" is open to everyone (tcp_in); MDShield bans the guessers", "to allow only your addresses: remove "+port+" from tcp_in and add filters such as tcp|in|d="+port+"|s=YOUR_IP to allow.list")
	} else {
		add("Who can reach SSH", OK, "port "+port+" is not in tcp_in: only allow-listed addresses reach it", "")
	}
	return out
}

// ---- system ----

func systemChecks() []Check {
	var out []Check
	add := func(name, status, detail, fix string) {
		out = append(out, Check{Area: "System", Name: name, Status: status, Detail: detail, Fix: fix})
	}
	switch hostenv.SELinuxMode() {
	case "enforcing":
		add("SELinux", OK, "enforcing", "")
	case "permissive":
		add("SELinux", Info, "permissive: denials are logged, not enforced", "setenforce 1 and SELINUX=enforcing in /etc/selinux/config, after checking ausearch -m avc")
	default:
		add("SELinux", Info, "disabled: one layer less if a service is compromised", "enable it (SELINUX=enforcing, then touch /.autorelabel and reboot) once your services are known to work with it")
	}
	auto := false
	for _, u := range []string{"dnf-automatic.timer", "dnf-automatic-install.timer", "dnf5-automatic.timer"} {
		if UnitEnabled(u) {
			auto = true
		}
	}
	if auto {
		add("Automatic updates", OK, "dnf-automatic is on", "")
	} else {
		add("Automatic updates", Info, "off: security updates wait for you", "dnf install dnf-automatic; set apply_updates = yes (upgrade_type = security for security fixes only) in /etc/dnf/automatic.conf; systemctl enable --now dnf-automatic.timer")
	}
	if newest, running, pending := Kernel(); pending {
		add("Restart", Warn, "a newer kernel is installed ("+newest+") than the running one ("+running+")", "restart the server")
	} else if running != "" {
		add("Restart", OK, "running the newest installed kernel", "")
	}
	if UnitActive("chronyd.service") || UnitActive("systemd-timesyncd.service") {
		add("Clock", OK, "kept in time (chronyd)", "")
	} else {
		add("Clock", Warn, "no time synchronisation: logs, certificates and two-factor codes depend on the clock", "dnf install chrony; systemctl enable --now chronyd")
	}
	return out
}

// ---- kernel ----

func sysctl(key string) (string, bool) {
	v, ok := read("/proc/sys/" + strings.ReplaceAll(key, ".", "/"))
	return strings.TrimSpace(v), ok
}

func kernelChecks(c *config.Config) []Check {
	var out []Check
	want := []struct {
		key, val, why string
		status        string
	}{
		{"net.ipv4.tcp_syncookies", "1", "protects against SYN floods", Warn},
		{"net.ipv4.conf.all.accept_redirects", "0", "ICMP redirects can reroute traffic", Warn},
		{"net.ipv6.conf.all.accept_redirects", "0", "ICMP redirects can reroute traffic", Warn},
		{"net.ipv4.conf.all.accept_source_route", "0", "source-routed packets choose their own path", Warn},
		{"kernel.randomize_va_space", "2", "address space randomisation makes exploits harder", Warn},
		{"fs.protected_symlinks", "1", "stops symlink tricks in shared directories (/tmp)", Warn},
		{"fs.protected_hardlinks", "1", "stops hard link tricks in shared directories", Warn},
		{"kernel.dmesg_restrict", "1", "kernel messages only for root", Info},
	}
	var bad, lines []string
	status := Info
	for _, w := range want {
		v, ok := sysctl(w.key)
		if !ok || v == w.val {
			continue
		}
		bad = append(bad, w.key+" = "+w.val)
		lines = append(lines, fmt.Sprintf("%s is %s (want %s): %s", w.key, v, w.val, w.why))
		if w.status == Warn {
			status = Warn
		}
	}
	if len(bad) > 0 {
		out = append(out, Check{Area: "Kernel", Name: "Kernel settings", Status: status,
			Detail: strings.Join(lines, "; "),
			Fix:    "put these lines in /etc/sysctl.d/90-hardening.conf, then run sysctl --system: " + strings.Join(bad, "; ")})
	} else {
		out = append(out, Check{Area: "Kernel", Name: "Kernel settings", Status: OK, Detail: "SYN cookies, no redirects or source routing, address randomisation, protected links"})
	}
	return out
}

// ---- accounts ----

func accountChecks() []Check {
	var out []Check
	if passwd, ok := read("/etc/passwd"); ok {
		var root0 []string
		for _, l := range strings.Split(passwd, "\n") {
			f := strings.Split(l, ":")
			if len(f) > 3 && f[2] == "0" && f[0] != "root" {
				root0 = append(root0, f[0])
			}
		}
		if len(root0) > 0 {
			out = append(out, Check{Area: "Accounts", Name: "Other root accounts", Status: Warn,
				Detail: "uid 0 besides root: " + strings.Join(root0, ", "), Fix: "give them another uid, or remove them (userdel)"})
		} else {
			out = append(out, Check{Area: "Accounts", Name: "Root accounts", Status: OK, Detail: "only root has uid 0"})
		}
	}
	if shadow, ok := read("/etc/shadow"); ok {
		var empty []string
		for _, l := range strings.Split(shadow, "\n") {
			f := strings.Split(l, ":")
			if len(f) > 1 && f[0] != "" && f[1] == "" {
				empty = append(empty, f[0])
			}
		}
		if len(empty) > 0 {
			out = append(out, Check{Area: "Accounts", Name: "Empty passwords", Status: Warn,
				Detail: "no password at all: " + strings.Join(empty, ", "), Fix: "passwd -l USER (lock) or set a password"})
		} else {
			out = append(out, Check{Area: "Accounts", Name: "Empty passwords", Status: OK, Detail: "every account has a password or is locked"})
		}
	}
	return out
}

// ---- services ----

func serviceChecks() []Check {
	var out []Check
	units := []struct{ unit, what, status string }{
		{"telnet.socket", "telnet sends passwords in clear text", Warn},
		{"rsh.socket", "rsh has no real authentication", Warn},
		{"rlogin.socket", "rlogin has no real authentication", Warn},
		{"rexec.socket", "rexec sends passwords in clear text", Warn},
		{"tftp.socket", "tftp has no authentication", Warn},
		{"vsftpd.service", "FTP sends passwords in clear text unless TLS is forced", Info},
		{"xinetd.service", "starts old network services", Info},
		{"rpcbind.service", "needed only for NFS", Info},
		{"avahi-daemon.service", "announces the server on the local network", Info},
		{"cups.service", "a print server is rarely needed on a server", Info},
	}
	var on []string
	for _, u := range units {
		if UnitActive(u.unit) {
			on = append(on, u.unit)
			out = append(out, Check{Area: "Services", Name: strings.TrimSuffix(strings.TrimSuffix(u.unit, ".service"), ".socket"),
				Status: u.status, Detail: "running: " + u.what, Fix: "systemctl disable --now " + u.unit + " (if you do not need it)"})
		}
	}
	if len(on) == 0 {
		out = append(out, Check{Area: "Services", Name: "Old or unneeded services", Status: OK, Detail: "no telnet, rsh, tftp, xinetd, rpcbind, avahi or cups running"})
	}
	return out
}

// ---- exposure ----

var databases = map[int]string{3306: "MySQL/MariaDB", 5432: "PostgreSQL", 6379: "Redis", 11211: "memcached",
	27017: "MongoDB", 9200: "Elasticsearch", 3050: "Firebird", 1433: "SQL Server", 5984: "CouchDB", 8086: "InfluxDB"}

func exposureChecks(c *config.Config) []Check {
	var out []Check
	tcpIn, _ := config.ParsePorts(c.Ports.TCPIn)
	seen := map[int]bool{}
	var open []string
	for _, s := range Listening() {
		p := int(s.Local.Port())
		name, isDB := databases[p]
		if !isDB || seen[p] || s.Proto != "tcp" || s.Local.Addr().IsLoopback() {
			continue
		}
		seen[p] = true
		if config.PortsContain(tcpIn, p) {
			open = append(open, fmt.Sprintf("%s (%d)", name, p))
			out = append(out, Check{Area: "Exposure", Name: name, Status: Warn,
				Detail: fmt.Sprintf("listens on port %d and the port is open to everyone (tcp_in)", p),
				Fix:    fmt.Sprintf("remove %d from tcp_in and allow only the addresses that need it (filter tcp|in|d=%d|s=IP in allow.list), or make it listen on 127.0.0.1", p, p)})
		} else {
			out = append(out, Check{Area: "Exposure", Name: name, Status: OK,
				Detail: fmt.Sprintf("listens on port %d, but the firewall lets only allow-listed addresses in", p)})
		}
	}
	if len(seen) == 0 {
		out = append(out, Check{Area: "Exposure", Name: "Databases", Status: OK, Detail: "no database listens on a public address"})
	}
	return out
}

// ---- DNS ----

func dnsChecks() []Check {
	conf, ok := read("/etc/named.conf")
	if !ok || !UnitActive("named.service") {
		return nil
	}
	clean := stripComments(conf)
	var out []Check
	recursion := !strings.Contains(clean, "recursion no")
	limited := strings.Contains(clean, "allow-recursion") || strings.Contains(clean, "allow-query-cache")
	switch {
	case !recursion:
		out = append(out, Check{Area: "DNS", Name: "Recursion", Status: OK, Detail: "off: the server answers only for its own zones"})
	case limited:
		out = append(out, Check{Area: "DNS", Name: "Recursion", Status: OK, Detail: "limited with allow-recursion"})
	default:
		out = append(out, Check{Area: "DNS", Name: "Recursion", Status: Warn,
			Detail: "named answers any question for anyone (an open resolver): used in DNS amplification attacks",
			Fix:    "in options { }: recursion no; (an authoritative server) or allow-recursion { 127.0.0.1; YOUR_NETWORK; };"})
	}
	if strings.Contains(clean, "allow-transfer { any; }") || strings.Contains(clean, "allow-transfer {any;}") {
		out = append(out, Check{Area: "DNS", Name: "Zone transfers", Status: Warn, Detail: "anyone may copy whole zones", Fix: "allow-transfer { none; }; or only your secondary servers"})
	}
	return out
}

func stripComments(s string) string {
	var b strings.Builder
	for _, l := range strings.Split(s, "\n") {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "//") || strings.HasPrefix(t, "#") {
			continue
		}
		if i := strings.Index(t, "//"); i >= 0 {
			t = t[:i]
		}
		b.WriteString(strings.Join(strings.Fields(t), " ") + "\n")
	}
	return b.String()
}

// ---- PHP ----

func phpChecks() []Check {
	ini, ok := PHPIni()
	if !ok {
		return nil
	}
	on := func(k string) bool { v := strings.ToLower(ini[k]); return v == "1" || v == "on" || v == "true" }
	var out []Check
	add := func(name, status, detail, fix string) {
		out = append(out, Check{Area: "PHP", Name: name, Status: status, Detail: detail + " (php command line settings; FPM pools may differ)", Fix: fix})
	}
	if on("allow_url_include") {
		add("allow_url_include", Warn, "on: include() can run code from another site", "allow_url_include = Off in php.ini")
	}
	if on("expose_php") {
		add("expose_php", Info, "on: every response says the PHP version", "expose_php = Off in php.ini")
	}
	if on("display_errors") {
		add("display_errors", Info, "on: errors (with paths) are shown to visitors", "display_errors = Off in php.ini (log them instead)")
	}
	if len(out) == 0 {
		add("Settings", OK, "allow_url_include, expose_php and display_errors are off", "")
	}
	return out
}

// ---- MDShield ----

func mdshieldChecks(c *config.Config) []Check {
	var out []Check
	add := func(name, status, detail, fix string) {
		out = append(out, Check{Area: "MDShield", Name: name, Status: status, Detail: detail, Fix: fix})
	}
	if c.Alerts.Email == "" {
		add("Alerts", Warn, "no e-mail address: nobody hears about attacks, logins or file changes", "set email in [alerts]")
	} else {
		add("Alerts", OK, "sent to "+c.Alerts.Email, "")
	}
	if c.General.Testing {
		add("Testing mode", Info, "on: every reload must be confirmed, or it is rolled back", "testing = false in [general] once the rules are right")
	}
	if !c.Ports.EgressFiltering {
		add("Outgoing traffic", Info, "not filtered: a compromised program can connect anywhere", "egress_filtering = true with tcp_out/udp_out (test with testing mode on)")
	} else {
		add("Outgoing traffic", OK, "filtered (egress_filtering)", "")
	}
	if len(c.Blocklist) == 0 && !c.Central.Enabled {
		add("Blocklists", Info, "none: known attackers are not blocked in advance", "add blocklists (Blocklists page, or the panel)")
	}
	if conf := hostenv.Conflicts(); len(conf) > 0 {
		add("Other firewalls", Warn, "also running: "+strings.Join(conf, ", ")+"; two firewalls make rules hard to follow", "systemctl disable --now "+strings.Join(conf, " "))
	}
	if c.Web.Enabled {
		public := true
		if ap, err := netip.ParseAddrPort(c.Web.Listen); err == nil && ap.Addr().IsLoopback() {
			public = false
		}
		users, _ := auth.LoadUsers(filepath.Join(Root, c.Paths.WebUsers))
		var no2fa []string
		for _, u := range users {
			if u.TOTP == "" {
				no2fa = append(no2fa, u.Name)
			}
		}
		switch {
		case public && len(c.Web.AllowFrom) == 0 && len(no2fa) > 0:
			add("Web interface", Warn, "reachable from any address and "+strings.Join(no2fa, ", ")+" sign in with a password only", "allow_from in [web] with your addresses, or mdshield web-user 2fa NAME on")
		case len(no2fa) > 0:
			add("Web interface", Info, "password only for "+strings.Join(no2fa, ", ")+" (reachable only from allow_from or locally)", "mdshield web-user 2fa NAME on")
		default:
			add("Web interface", OK, "two-factor sign-in for every user", "")
		}
	}
	return out
}

// Text writes the checks for a terminal or an e-mail: warnings first.
func Text(cs []Check) string {
	var b strings.Builder
	ok, warn, info := Counts(cs)
	fmt.Fprintf(&b, "%d to fix, %d to know, %d fine.\n", warn, info, ok)
	for _, st := range []string{Warn, Info, OK} {
		label := map[string]string{Warn: "TO FIX", Info: "TO KNOW", OK: "FINE"}[st]
		first := true
		for _, c := range cs {
			if c.Status != st {
				continue
			}
			if first {
				fmt.Fprintf(&b, "\n%s\n", label)
				first = false
			}
			fmt.Fprintf(&b, "  [%s] %s: %s\n", c.Area, c.Name, c.Detail)
			if c.Fix != "" && st != OK {
				fmt.Fprintf(&b, "      fix: %s\n", c.Fix)
			}
		}
	}
	return b.String()
}
