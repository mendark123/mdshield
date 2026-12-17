package audit

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mendark123/mdshield/internal/config"
	"github.com/mendark123/mdshield/internal/systrack"
)

func write(t *testing.T, root, path, body string) {
	t.Helper()
	p := filepath.Join(root, path)
	os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func find(cs []Check, area, name string) Check {
	for _, c := range cs {
		if c.Area == area && c.Name == name {
			return c
		}
	}
	return Check{}
}

func TestRun(t *testing.T) {
	root := t.TempDir()
	Root = root
	defer func() { Root = "" }()
	saveA, saveE, saveK, saveL, saveP := UnitActive, UnitEnabled, Kernel, Listening, PHPIni
	defer func() { UnitActive, UnitEnabled, Kernel, Listening, PHPIni = saveA, saveE, saveK, saveL, saveP }()
	active := map[string]bool{"named.service": true, "telnet.socket": true}
	UnitActive = func(u string) bool { return active[u] }
	UnitEnabled = func(string) bool { return false }
	Kernel = func() (string, string, bool) { return "6.12.0-2", "6.12.0-1", true }
	Listening = func() []systrack.Socket {
		return []systrack.Socket{
			{Proto: "tcp", Local: netip.MustParseAddrPort("0.0.0.0:3306"), State: "listen"},
			{Proto: "tcp", Local: netip.MustParseAddrPort("0.0.0.0:6379"), State: "listen"},
			{Proto: "tcp", Local: netip.MustParseAddrPort("127.0.0.1:5432"), State: "listen"},
		}
	}
	PHPIni = func() (map[string]string, bool) {
		return map[string]string{"allow_url_include": "1", "expose_php": "0"}, true
	}

	// sshd: an included file sets root login first; the main file's later value is ignored
	write(t, root, "/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\nPasswordAuthentication no\nMaxAuthTries 10\nMatch User bob\n  PasswordAuthentication yes\n")
	write(t, root, "/etc/ssh/sshd_config.d/50-cloud.conf", "PermitRootLogin yes\n")
	write(t, root, "/etc/passwd", "root:x:0:0::/root:/bin/bash\ntoor:x:0:0::/root:/bin/bash\nbob:x:1000:1000::/home/bob:/bin/bash\n")
	write(t, root, "/etc/shadow", "root:$6$x:1::::::\ntoor:!:1::::::\nbob::1::::::\n")
	write(t, root, "/proc/sys/net/ipv4/tcp_syncookies", "0\n")
	write(t, root, "/proc/sys/kernel/randomize_va_space", "2\n")
	write(t, root, "/etc/named.conf", "options {\n  // recursion no;\n  directory \"/var/named\";\n};\n")

	c := config.Default()
	c.Ports.TCPIn = []string{"22", "80", "3306"}
	c.Alerts.Email = ""
	cs := Run(c)

	checks := []struct{ area, name, status, detail string }{
		{"SSH", "Root login", Warn, "password"},
		{"SSH", "Passwords", OK, "keys only"},
		{"SSH", "Tries per connection", Info, "MaxAuthTries 10"},
		{"SSH", "Who can reach SSH", Info, "open to everyone"},
		{"System", "Restart", Warn, "6.12.0-2"},
		{"System", "Clock", Warn, "no time synchronisation"},
		{"Kernel", "Kernel settings", Warn, "net.ipv4.tcp_syncookies is 0 (want 1)"},
		{"Accounts", "Other root accounts", Warn, "toor"},
		{"Accounts", "Empty passwords", Warn, "bob"},
		{"Services", "telnet", Warn, "clear text"},
		{"Exposure", "MySQL/MariaDB", Warn, "open to everyone"},
		{"Exposure", "Redis", OK, "allow-listed"},
		{"DNS", "Recursion", Warn, "open resolver"},
		{"PHP", "allow_url_include", Warn, "another site"},
		{"MDShield", "Alerts", Warn, "no e-mail"},
	}
	for _, w := range checks {
		got := find(cs, w.area, w.name)
		if got.Status != w.status || !strings.Contains(got.Detail, w.detail) {
			t.Errorf("%s / %s: got %+v, want %s containing %q", w.area, w.name, got, w.status, w.detail)
		}
	}
	if find(cs, "Exposure", "PostgreSQL").Status != "" {
		t.Error("a database on 127.0.0.1 is not exposed")
	}
	if !strings.Contains(find(cs, "Kernel", "Kernel settings").Fix, "/etc/sysctl.d/") {
		t.Error("kernel fix")
	}
	ok, warn, info := Counts(cs)
	if warn < 10 || info == 0 {
		t.Errorf("counts %d %d %d", ok, warn, info)
	}

	// an authoritative server with recursion off
	write(t, root, "/etc/named.conf", "options {\n  recursion no;\n};\n")
	if find(Run(c), "DNS", "Recursion").Status != OK {
		t.Error("recursion no")
	}
}
