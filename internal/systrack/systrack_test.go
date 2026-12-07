package systrack

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mendark123/mdshield/internal/config"
)

// fakeProc builds /proc/<pid> entries: exe is a symlink target string.
func fakeProc(t *testing.T, root string, pid, uid int, exe, cmd string, rssKB int, fds map[string]string) {
	t.Helper()
	dir := filepath.Join(root, "proc", fmt.Sprint(pid))
	os.MkdirAll(filepath.Join(dir, "fd"), 0o755)
	os.WriteFile(filepath.Join(dir, "status"), []byte(fmt.Sprintf("Name:\tx\nUid:\t%d\t%d\t%d\t%d\nVmRSS:\t%d kB\n", uid, uid, uid, uid, rssKB)), 0o644)
	os.Symlink(exe, filepath.Join(dir, "exe"))
	os.WriteFile(filepath.Join(dir, "cmdline"), []byte(strings.ReplaceAll(cmd, " ", "\x00")), 0o644)
	os.WriteFile(filepath.Join(dir, "stat"), []byte(fmt.Sprintf("%d (x) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0", pid)), 0o644)
	for fd, target := range fds {
		os.Symlink(target, filepath.Join(dir, "fd", fd))
	}
}

func TestScanProcesses(t *testing.T) {
	root := t.TempDir()
	Root = root
	defer func() { Root = "" }()
	os.MkdirAll(filepath.Join(root, "proc/net"), 0o755)
	os.MkdirAll(filepath.Join(root, "etc"), 0o755)
	os.WriteFile(filepath.Join(root, "etc/login.defs"), []byte("UID_MIN 1000\n"), 0o644)
	os.WriteFile(filepath.Join(root, "proc/stat"), []byte(fmt.Sprintf("btime %d\n", time.Now().Add(-48*time.Hour).Unix())), 0o644)
	tcp := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000    48        0 1111 1\n" +
		"   1: 00000000:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000    27        0 2222 1\n" +
		"   2: 0100007F:1F91 0200007F:C350 01 00000000:00000000 00:00000000 00000000  1000        0 3333 1\n"
	os.WriteFile(filepath.Join(root, "proc/net/tcp"), []byte(tcp), 0o644)

	fakeProc(t, root, 10, 48, "/tmp/.x/kworker", "/tmp/.x/kworker", 1000, nil)                                       // tmp exe
	fakeProc(t, root, 11, 1001, "/home/bob/miner (deleted)", "./miner", 1000, nil)                                   // deleted, outside system
	fakeProc(t, root, 12, 0, "/usr/sbin/sshd (deleted)", "sshd", 1000, nil)                                          // deleted after update: fine
	fakeProc(t, root, 13, 48, "/usr/bin/perl", "perl -e bind", 1000, map[string]string{"3": "socket:[1111]"})        // perl bind shell
	fakeProc(t, root, 14, 27, "/usr/libexec/mysqld", "mysqld", 1000, map[string]string{"5": "socket:[2222]"})        // system daemon: fine
	fakeProc(t, root, 15, 1000, "/usr/bin/python3", "python3 app.py", 1000, map[string]string{"7": "socket:[3333]"}) // client socket only
	fakeProc(t, root, 16, 1002, "/usr/bin/bash", "bash", 900*1024, nil)                                              // memory hog
	for i := 0; i < 3; i++ {
		fakeProc(t, root, 20+i, 1003, "/usr/bin/sleep", "sleep 1", 1000, nil)
	}

	cfg := config.Default().Process
	cfg.MaxMemoryMB = 500
	cfg.MaxProcesses = 2
	got := map[int]string{}
	for _, f := range ScanProcesses(cfg) {
		got[f.PID] = f.Reason
	}
	want := map[int]string{
		10: "executable in a temporary directory",
		11: "executable deleted from disk",
		13: "script interpreter is listening",
		16: "uses 900 MB of memory (limit 500)",
	}
	for pid, reason := range want {
		if got[pid] != reason {
			t.Errorf("pid %d: got %q want %q", pid, got[pid], reason)
		}
	}
	for _, pid := range []int{12, 14, 15} {
		if r, ok := got[pid]; ok {
			t.Errorf("pid %d should not be reported, got %q", pid, r)
		}
	}
	countFound := false
	for _, r := range got {
		if strings.HasPrefix(r, "user has 3 processes") {
			countFound = true
		}
	}
	if !countFound {
		t.Errorf("process count limit not reported: %v", got)
	}
	// ignore by exe
	cfg.IgnoreExe = []string{`^/usr/bin/perl$`}
	for _, f := range ScanProcesses(cfg) {
		if f.PID == 13 {
			t.Error("ignored exe still reported")
		}
	}
}

func TestScanDirsAndQuarantine(t *testing.T) {
	root := t.TempDir()
	Root = root
	defer func() { Root = "" }()
	tmp := filepath.Join(root, "tmp")
	os.MkdirAll(filepath.Join(tmp, ".hidden"), 0o755)
	os.MkdirAll(filepath.Join(tmp, "systemd-private-abc"), 0o700)
	os.WriteFile(filepath.Join(tmp, ".hidden", "b"), []byte("\x7fELF\x02\x01"), 0o755)
	os.WriteFile(filepath.Join(tmp, "x.sh"), []byte("#!/bin/sh\necho"), 0o755)
	os.WriteFile(filepath.Join(tmp, "notes.sh"), []byte("#!/bin/sh\n"), 0o644) // not executable, but .sh
	os.WriteFile(filepath.Join(tmp, "shell.php"), []byte("<?php system($_GET['c']);"), 0o644)
	os.WriteFile(filepath.Join(tmp, "data.txt"), []byte("hello"), 0o644)
	os.WriteFile(filepath.Join(tmp, "systemd-private-abc", "svc"), []byte("\x7fELF"), 0o755)

	cfg := config.Default().DirWatch
	cfg.Paths = []string{"/tmp"}
	got := map[string]string{}
	for _, f := range ScanDirs(cfg, "") {
		got[f.Path] = f.Reason
	}
	want := map[string]string{
		"/tmp/.hidden/b": "executable binary in a temporary directory",
		"/tmp/x.sh":      "executable script in a temporary directory",
		"/tmp/notes.sh":  "web/script file in a temporary directory",
		"/tmp/shell.php": "web/script file in a temporary directory",
	}
	if len(got) != len(want) {
		t.Errorf("got %v", got)
	}
	for p, r := range want {
		if got[p] != r {
			t.Errorf("%s: got %q want %q", p, got[p], r)
		}
	}
	// quarantine moves the file away and removes the execute bit
	q := filepath.Join(root, "quarantine")
	cfg.Quarantine = true
	cfg.Ignore = []string{`\.php$`, `notes`, `hidden`}
	fs := ScanDirs(cfg, q)
	if len(fs) != 1 || !strings.HasPrefix(fs[0].Action, "quarantined to ") {
		t.Fatalf("%+v", fs)
	}
	if _, err := os.Stat(filepath.Join(tmp, "x.sh")); !os.IsNotExist(err) {
		t.Fatal("original not removed")
	}
	ents, _ := os.ReadDir(q)
	if len(ents) != 1 {
		t.Fatal("not in quarantine")
	}
	st, _ := os.Stat(filepath.Join(q, ents[0].Name()))
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("quarantined mode %v", st.Mode())
	}
}

func TestSeen(t *testing.T) {
	p := filepath.Join(t.TempDir(), "seen.json")
	now := time.Now()
	s := LoadSeen(p)
	f := []Finding{{Key: "a"}, {Key: "b"}}
	if len(s.New(f, now)) != 2 || len(s.New(f, now)) != 0 {
		t.Fatal("dedupe failed")
	}
	if len(LoadSeen(p).New(f, now)) != 0 {
		t.Fatal("not persisted")
	}
	if len(LoadSeen(p).New(f, now.Add(8*24*time.Hour))) != 2 {
		t.Fatal("entries did not expire")
	}
}

func TestScanDirsSkipsDracut(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to own the work directory")
	}
	root := t.TempDir()
	Root = root
	defer func() { Root = "" }()
	vt := filepath.Join(root, "var/tmp")
	mk := func(dir string, mode os.FileMode, uid int) {
		os.MkdirAll(filepath.Join(vt, dir, "initramfs"), 0o700)
		os.Chmod(filepath.Join(vt, dir), mode)
		os.Chown(filepath.Join(vt, dir), uid, uid)
		os.WriteFile(filepath.Join(vt, dir, "initramfs", "shutdown"), []byte("#!/bin/sh\n"), 0o755)
	}
	mk("dracut.dUHND5t", 0o700, 0)    // the real thing: skipped
	mk("dracut.AAAAAA", 0o755, 0)     // open to others: reported
	mk("dracut.BBBBBB", 0o700, 65534) // not root's: reported
	mk("dracut.waytoolongname1", 0o700, 0)
	cfg := config.Default().DirWatch
	cfg.Paths = []string{"/var/tmp"}
	got := map[string]bool{}
	for _, f := range ScanDirs(cfg, "") {
		got[f.Path] = true
	}
	if got["/var/tmp/dracut.dUHND5t/initramfs/shutdown"] {
		t.Error("dracut's work directory reported")
	}
	for _, p := range []string{"/var/tmp/dracut.AAAAAA/initramfs/shutdown", "/var/tmp/dracut.BBBBBB/initramfs/shutdown", "/var/tmp/dracut.waytoolongname1/initramfs/shutdown"} {
		if !got[p] {
			t.Errorf("%s not reported", p)
		}
	}
}
