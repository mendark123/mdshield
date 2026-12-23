package systrack

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mendark123/mdshield/internal/config"
)

func TestParseHexAddr(t *testing.T) {
	cases := map[string]string{
		"0100007F":                         "127.0.0.1",
		"3264A8C0":                         "192.168.100.50",
		"0000000000000000FFFF00003264A8C0": "192.168.100.50", // v4-mapped
		"B80D0120000000000000000001000000": "2001:db8::1",
	}
	for in, want := range cases {
		a, ok := parseHexAddr(in)
		if !ok || a.String() != want {
			t.Errorf("%s: got %v", in, a)
		}
	}
}

func TestCountConnections(t *testing.T) {
	root := t.TempDir()
	Root = root
	defer func() { Root = "" }()
	os.MkdirAll(filepath.Join(root, "proc/net"), 0o755)
	// server 192.168.100.1 (0164A8C0); clients .50 (3264A8C0) and .51 (3364A8C0)
	hdr := "  sl  local_address rem_address   st\n"
	rows := []string{
		"0: 0164A8C0:0050 3264A8C0:C001 01", // .50 -> :80 established
		"1: 0164A8C0:0050 3264A8C0:C002 01",
		"2: 0164A8C0:0050 3264A8C0:C003 06", // TIME_WAIT
		"3: 0164A8C0:0016 3264A8C0:C004 01", // .50 -> :22
		"4: 0164A8C0:0050 3364A8C0:C005 03", // .51 SYN_RECV
		"5: 00000000:0050 00000000:0000 0A", // listen
	}
	os.WriteFile(filepath.Join(root, "proc/net/tcp"), []byte(hdr+strings.Join(rows, "\n")+"\n"), 0o644)
	a50, a51 := netip.MustParseAddr("192.168.100.50"), netip.MustParseAddr("192.168.100.51")
	c := CountConnections(nil, true)
	if c[a50] != 3 || c[a51] != 1 || len(c) != 2 {
		t.Fatalf("all ports, skip TIME_WAIT: %v", c)
	}
	if c := CountConnections(nil, false); c[a50] != 4 {
		t.Fatalf("with TIME_WAIT: %v", c)
	}
	if c := CountConnections([]config.PortSpec{{From: 80, To: 80}}, true); c[a50] != 2 {
		t.Fatalf("port 80 only: %v", c)
	}
}

func TestIntegrity(t *testing.T) {
	root := t.TempDir()
	Root = root
	defer func() { Root = "" }()
	bin := filepath.Join(root, "usr/local/bin")
	os.MkdirAll(bin, 0o755)
	os.WriteFile(filepath.Join(bin, "tool"), []byte("v1"), 0o755)
	os.WriteFile(filepath.Join(bin, "old"), []byte("x"), 0o755)
	os.Symlink("tool", filepath.Join(bin, "link"))
	os.WriteFile(filepath.Join(root, "etc-ld.so.preload"), nil, 0o644)
	cfg := config.Default().Integrity
	cfg.Paths = []string{"/usr/local/bin"}
	cfg.VerifyRPM = false
	db := filepath.Join(root, "state", "integrity.json")

	if f, created := ScanIntegrity(cfg, db); len(f) != 0 || created != 3 {
		t.Fatalf("baseline: %v %d", f, created)
	}
	if f, _ := ScanIntegrity(cfg, db); len(f) != 0 {
		t.Fatalf("unchanged system reported: %+v", f)
	}
	time.Sleep(10 * time.Millisecond)
	os.WriteFile(filepath.Join(bin, "tool"), []byte("v2-trojan"), 0o755)
	os.WriteFile(filepath.Join(bin, "new"), []byte("y"), 0o755)
	os.Remove(filepath.Join(bin, "old"))
	os.Remove(filepath.Join(bin, "link"))
	os.Symlink("new", filepath.Join(bin, "link"))
	got := map[string]string{}
	for _, f := range ScanIntegrity2(cfg, db) {
		got[f.Path] = f.Reason
	}
	want := map[string]string{
		"/usr/local/bin/tool": "file changed",
		"/usr/local/bin/new":  "new file",
		"/usr/local/bin/old":  "file removed",
		"/usr/local/bin/link": "file changed",
	}
	for p, r := range want {
		if got[p] != r {
			t.Errorf("%s: got %q want %q (all: %v)", p, got[p], r, got)
		}
	}
	if f, _ := ScanIntegrity(cfg, db); len(f) != 0 {
		t.Fatalf("changes reported twice: %+v", f)
	}
	// adding a path: its files join the baseline silently
	os.MkdirAll(filepath.Join(root, "opt/app"), 0o755)
	os.WriteFile(filepath.Join(root, "opt/app/run"), []byte("z"), 0o755)
	cfg.Paths = append(cfg.Paths, "/opt/app")
	if f, created := ScanIntegrity(cfg, db); len(f) != 0 || created != 1 {
		t.Fatalf("new path should be baselined silently: %+v %d", f, created)
	}
	os.WriteFile(filepath.Join(root, "opt/app/run"), []byte("changed"), 0o755)
	if f := ScanIntegrity2(cfg, db); len(f) != 1 || f[0].Path != "/opt/app/run" {
		t.Fatalf("change in the new path not reported: %+v", f)
	}
}

// ScanIntegrity2 drops the created count (test helper).
func ScanIntegrity2(cfg config.Integrity, db string) []Finding {
	f, _ := ScanIntegrity(cfg, db)
	return f
}

func writeEtc(t *testing.T, root, name, content string) {
	t.Helper()
	p := filepath.Join(root, name)
	os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestAccounts(t *testing.T) {
	root := t.TempDir()
	Root = root
	defer func() { Root = "" }()
	writeEtc(t, root, "etc/passwd", "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\nsvc:x:990:990::/:/sbin/nologin\nold:x:1001:1001::/home/old:/bin/bash\n")
	writeEtc(t, root, "etc/shadow", "root:$6$a:1::::::\nalice:$6$b:1::::::\nsvc:!!:1::::::\nold:$6$c:1::::::\n")
	writeEtc(t, root, "etc/group", "wheel:x:10:alice\nusers:x:100:\n")
	writeEtc(t, root, "etc/sudoers", "root ALL=(ALL) ALL\n")
	writeEtc(t, root, "root/.ssh/authorized_keys", "ssh-ed25519 AAAA admin\n")
	db := filepath.Join(root, "state", "accounts.json")
	if f, base := ScanAccounts(db); !base || len(f) != 0 {
		t.Fatalf("baseline: %v %v", f, base)
	}
	if f, _ := ScanAccounts(db); len(f) != 0 {
		t.Fatalf("no change, got %+v", f)
	}
	writeEtc(t, root, "etc/passwd", "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\nsvc:x:990:990::/:/bin/bash\nbackdoor:x:0:0::/root:/bin/bash\nmallory:x:1002:1002::/home/m:/bin/sh\n")
	writeEtc(t, root, "etc/shadow", "root:$6$a:1::::::\nalice:$6$NEW:1::::::\nsvc:!!:1::::::\nbackdoor:$6$d:1::::::\nmallory:$6$e:1::::::\n")
	writeEtc(t, root, "etc/group", "wheel:x:10:alice,mallory\nusers:x:100:\n")
	writeEtc(t, root, "etc/sudoers.d/evil", "mallory ALL=(ALL) NOPASSWD: ALL\n")
	writeEtc(t, root, "root/.ssh/authorized_keys", "ssh-ed25519 AAAA admin\nssh-rsa BBBB attacker\n")
	var reasons []string
	f, _ := ScanAccounts(db)
	for _, x := range f {
		reasons = append(reasons, x.Reason)
	}
	all := strings.Join(reasons, "\n")
	for _, want := range []string{
		"new user backdoor (uid 0, shell /bin/bash)",
		"new user mallory (uid 1002, shell /bin/sh)",
		"user old removed (uid 1001)",
		"password changed for alice",
		"user svc can now log in (shell /sbin/nologin -> /bin/bash)",
		"user mallory added to group wheel",
		"sudoers configuration changed",
		"root SSH authorized_keys changed",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in:\n%s", want, all)
		}
	}
	if f, _ := ScanAccounts(db); len(f) != 0 {
		t.Fatalf("changes reported twice: %+v", f)
	}
}

func TestReportUpdates(t *testing.T) {
	root := t.TempDir()
	Root = root
	defer func() { Root = "" }()
	rpmdb := filepath.Join(root, "var/lib/rpm/rpmdb.sqlite")
	os.MkdirAll(filepath.Dir(rpmdb), 0o755)
	os.WriteFile(rpmdb, []byte("1"), 0o644)
	old := time.Unix(1_765_000_000, 0)
	os.Chtimes(rpmdb, old, old)
	bin := filepath.Join(root, "usr/bin")
	os.MkdirAll(bin, 0o755)
	os.WriteFile(filepath.Join(bin, "cpupower"), []byte("v1"), 0o755)

	saveQ, saveN, saveK := rpmQuery, needsRestarting, runningKernel
	defer func() { rpmQuery, needsRestarting, runningKernel = saveQ, saveN, saveK }()
	rpmQuery = func(qf string, names ...string) ([]byte, error) {
		if len(names) > 0 { // newestKernel
			return []byte("1764000000 5.14.0-611.el9.x86_64\n1765100000 5.14.0-741.el9.x86_64\n"), nil
		}
		return []byte("1764000000 bash-5.1-1.el9.x86_64\n1765100000 kernel-core-5.14.0-741.el9.x86_64\n1765100000 kernel-tools-5.14.0-741.el9.x86_64\n"), nil
	}
	needsRestarting = func() (string, bool) { return "", false }
	runningKernel = func() string { return "5.14.0-611.el9.x86_64" }

	cfg := config.Default().Integrity
	cfg.Paths = []string{"/usr/bin"}
	cfg.VerifyRPM = false
	cfg.ReportUpdates = true
	db := filepath.Join(root, "state", "integrity.json")
	after := rpmQuery
	rpmQuery = func(qf string, names ...string) ([]byte, error) {
		return []byte("1764000000 bash-5.1-1.el9.x86_64\n"), nil
	}
	ScanIntegrity(cfg, db) // baseline
	rpmQuery = after
	now := time.Unix(1_765_100_100, 0)
	os.Chtimes(rpmdb, now, now) // a dnf transaction
	var upd *Finding
	for _, f := range ScanIntegrity2(cfg, db) {
		if f.Kind == "updates" {
			upd = &f
		}
	}
	if upd == nil {
		t.Fatal("no update report")
	}
	if upd.Reason != "2 packages updated, restart needed" {
		t.Errorf("reason %q", upd.Reason)
	}
	for _, want := range []string{"kernel-core-5.14.0-741.el9.x86_64", "kernel-tools-5.14.0-741", "running 5.14.0-611"} {
		if !strings.Contains(upd.Detail, want) {
			t.Errorf("detail lacks %q:\n%s", want, upd.Detail)
		}
	}
	if strings.Contains(upd.Detail, "bash") {
		t.Error("old package reported")
	}
	// no transaction since: no report
	for _, f := range ScanIntegrity2(cfg, db) {
		if f.Kind == "updates" {
			t.Fatal("reported twice")
		}
	}
	// off: no report
	cfg.ReportUpdates = false
	later := time.Unix(1_765_200_000, 0)
	os.Chtimes(rpmdb, later, later)
	for _, f := range ScanIntegrity2(cfg, db) {
		if f.Kind == "updates" {
			t.Fatal("reported while off")
		}
	}
}

func TestNeedsRestarting(t *testing.T) {
	saveQ, saveB := rpmQuery, bootUnix
	defer func() { rpmQuery, bootUnix = saveQ, saveB }()
	bootUnix = func() int64 { return 1_765_050_000 }
	rpmQuery = func(qf string, names ...string) ([]byte, error) {
		// "package X is not installed" lines have no install time
		return []byte("1765100000 dbus\n1764000000 glibc\npackage kernel-rt is not installed\n1765100000 kernel-core\n1765000000 kernel-core\n"), nil
	}
	s, ok := needsRestarting()
	if !ok || s != "core packages updated since the last boot: dbus, kernel-core" {
		t.Fatalf("%q %v", s, ok)
	}
	bootUnix = func() int64 { return 1_765_200_000 }
	if _, ok := needsRestarting(); ok {
		t.Fatal("updates before boot need no restart")
	}
}

func reportSince(since int64) (Finding, bool) {
	cur, _ := installedPackages()
	return updateReport(newPackages(cur, nil, since), since)
}

// A scan in the middle of an update must not lose the packages installed
// after it, even when their install time is older than the database's.
func TestReportUpdatesInTwoParts(t *testing.T) {
	Root = t.TempDir()
	defer func() { Root = "" }()
	rpmdb := filepath.Join(Root, "var/lib/rpm/rpmdb.sqlite")
	os.MkdirAll(filepath.Dir(rpmdb), 0o755)
	touch := func(sec int64) {
		os.WriteFile(rpmdb, nil, 0o644)
		os.Chtimes(rpmdb, time.Unix(sec, 0), time.Unix(sec, 0))
	}
	saveQ, saveN := rpmQuery, needsRestarting
	defer func() { rpmQuery, needsRestarting = saveQ, saveN }()
	needsRestarting = func() (string, bool) { return "", false }
	list := "100 bash-1\n"
	rpmQuery = func(qf string, names ...string) ([]byte, error) {
		if len(names) > 0 {
			return nil, nil
		}
		return []byte(list), nil
	}
	cfg := config.Default().Integrity
	cfg.Paths, cfg.VerifyRPM, cfg.ReportUpdates = []string{"/usr/bin"}, false, true
	db := filepath.Join(Root, "integrity.json")
	touch(1000)
	ScanIntegrity(cfg, db)
	report := func() string {
		out := ""
		for _, f := range ScanIntegrity2(cfg, db) {
			if f.Kind == "updates" {
				out += f.Detail
			}
		}
		return out
	}
	touch(2000)
	list += "1900 glibc-2\n"
	if d := report(); !strings.Contains(d, "glibc-2") || strings.Contains(d, "bash") {
		t.Fatalf("first part: %q", d)
	}
	touch(2100)
	list += "1950 kernel-core-3\n" // older than the database at the last scan
	if d := report(); !strings.Contains(d, "kernel-core-3") || strings.Contains(d, "glibc-2") {
		t.Fatalf("second part: %q", d)
	}
}

func TestUpdateReportAfterReboot(t *testing.T) {
	saveQ, saveN, saveK, saveB := rpmQuery, needsRestarting, runningKernel, bootUnix
	defer func() { rpmQuery, needsRestarting, runningKernel, bootUnix = saveQ, saveN, saveK, saveB }()
	rpmQuery = func(qf string, names ...string) ([]byte, error) {
		if len(names) > 0 {
			return []byte("1765100000 6.12.0-264.27.1.el10_3.x86_64\n"), nil
		}
		return []byte("1765100000 glibc-2.39-147.el10.x86_64\n1765100030 kernel-core-6.12.0-264.27.1.el10_3.x86_64\n"), nil
	}
	needsRestarting = func() (string, bool) { return "", false }
	runningKernel = func() string { return "6.12.0-264.27.1.el10_3.x86_64" }
	bootUnix = func() int64 { return 1_765_100_600 } // rebooted 10 minutes later
	f, ok := reportSince(1_765_000_000 * 1e9)
	if !ok || strings.Contains(f.Reason, "restart needed") {
		t.Fatalf("%+v", f)
	}
	if !strings.Contains(f.Detail, "restarted after the update") || !strings.Contains(f.Detail, "Updated: ") {
		t.Errorf("detail:\n%s", f.Detail)
	}
	bootUnix = func() int64 { return 1_765_000_000 } // booted before, nothing core
	rpmQuery = func(qf string, names ...string) ([]byte, error) {
		if len(names) > 0 {
			return []byte("1764000000 6.12.0-264.27.1.el10_3.x86_64\n"), nil
		}
		return []byte("1765100000 nss-3.124.0-7.el10_2.x86_64\n"), nil
	}
	f, _ = reportSince(1_765_000_000 * 1e9)
	if !strings.Contains(f.Detail, "no kernel or core library") {
		t.Errorf("detail:\n%s", f.Detail)
	}
}

func TestCheckLoad(t *testing.T) {
	root := t.TempDir()
	Root = root
	defer func() { Root = "" }()
	saveC := CPUs
	defer func() { CPUs = saveC }()
	CPUs = func() int { return 2 }
	os.MkdirAll(filepath.Join(root, "proc"), 0o755)
	os.WriteFile(filepath.Join(root, "proc/meminfo"), []byte("MemTotal:  2048000 kB\nMemAvailable: 1024000 kB\n"), 0o644)
	os.WriteFile(filepath.Join(root, "proc/loadavg"), []byte("3.10 2.50 1.00 2/300 1234\n"), 0o644)
	if _, ok := CheckLoad(5, 0); ok {
		t.Fatal("2.50 is below twice 2 CPUs")
	}
	os.WriteFile(filepath.Join(root, "proc/loadavg"), []byte("9.10 4.20 1.00 2/300 1234\n"), 0o644)
	f, ok := CheckLoad(5, 0)
	if !ok || f.Reason != "high load: 4.20 (5-minute average, level 4.00)" {
		t.Fatalf("%v %+v", ok, f)
	}
	if !strings.Contains(f.Detail, "1000 MB free of 2000 MB") || !strings.Contains(f.Detail, "COMMAND") {
		t.Errorf("detail:\n%s", f.Detail)
	}
	if _, ok := CheckLoad(15, 0); ok {
		t.Fatal("15-minute average 1.00 is low")
	}
	if _, ok := CheckLoad(1, 10); ok {
		t.Fatal("level 10 not reached")
	}
}
