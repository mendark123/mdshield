// Package systrack implements process tracking (CSF PT_*) and directory
// watching (CSF LF_DIRWATCH) by reading /proc and the file system directly.
package systrack

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/mendark123/mdshield/internal/config"
	"github.com/mendark123/mdshield/internal/lists"
)

// Root prefixes every path (tests use a fake /proc and file tree).
var Root = ""

// Finding is something suspicious; Key identifies it for de-duplication.
type Finding struct {
	Kind   string // process | file
	Reason string
	PID    int
	UID    int
	User   string
	Exe    string
	Cmd    string
	Path   string
	Port   string
	Action string // "", "killed", "quarantined", or an error
	Key    string
	Detail string // the full report, for kind "updates"
}

// Summary is a one-line description for logs and e-mail subjects.
func (f Finding) Summary() string {
	switch f.Kind {
	case "file":
		return fmt.Sprintf("%s: %s (owner %s)", f.Reason, f.Path, f.User)
	case "integrity":
		return fmt.Sprintf("%s: %s", f.Reason, f.Path)
	case "account", "updates", "load", "rbl":
		return f.Reason
	}
	s := fmt.Sprintf("%s: pid %d user %s exe %s", f.Reason, f.PID, f.User, f.Exe)
	if f.Port != "" {
		s += " port " + f.Port
	}
	return s
}

var tmpDirs = []string{"/tmp/", "/var/tmp/", "/dev/shm/"}
var systemDirs = []string{"/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/opt/", "/snap/", "/nix/store/"}
var interpreters = regexp.MustCompile(`^(perl|python[0-9.]*|php[0-9.\-a-z]*|ruby|node|nodejs|bash|sh|dash|zsh|ksh|nc|ncat|netcat|socat|lua[0-9.]*|tclsh|java)$`)

func hasPrefixAny(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

type proc struct {
	pid      int
	uid      int
	exe      string
	deleted  bool
	cmd      string
	rssMB    int
	runtime  time.Duration
	isThread bool
}

func readProc(pid int, bootTime time.Time) (proc, bool) {
	p := proc{pid: pid, uid: -1}
	base := filepath.Join(Root, "/proc", strconv.Itoa(pid))
	status, err := os.ReadFile(filepath.Join(base, "status"))
	if err != nil {
		return p, false
	}
	for _, line := range strings.Split(string(status), "\n") {
		if v, ok := strings.CutPrefix(line, "Uid:"); ok {
			if f := strings.Fields(v); len(f) > 0 {
				p.uid, _ = strconv.Atoi(f[0])
			}
		}
		if v, ok := strings.CutPrefix(line, "VmRSS:"); ok {
			if f := strings.Fields(v); len(f) > 0 {
				kb, _ := strconv.Atoi(f[0])
				p.rssMB = kb / 1024
			}
		}
	}
	exe, err := os.Readlink(filepath.Join(base, "exe"))
	if err != nil {
		return p, false // kernel thread or gone
	}
	if strings.HasSuffix(exe, " (deleted)") {
		p.deleted = true
		exe = strings.TrimSuffix(exe, " (deleted)")
	}
	p.exe = exe
	if cl, err := os.ReadFile(filepath.Join(base, "cmdline")); err == nil {
		p.cmd = strings.TrimSpace(strings.ReplaceAll(string(cl), "\x00", " "))
		if len(p.cmd) > 300 {
			p.cmd = p.cmd[:300]
		}
	}
	if st, err := os.ReadFile(filepath.Join(base, "stat")); err == nil {
		// fields after the "(comm)" part; starttime is field 22 overall
		if i := bytes.LastIndexByte(st, ')'); i > 0 {
			f := strings.Fields(string(st[i+1:]))
			if len(f) > 19 {
				if ticks, err := strconv.ParseInt(f[19], 10, 64); err == nil && !bootTime.IsZero() {
					started := bootTime.Add(time.Duration(ticks) * time.Second / 100)
					p.runtime = time.Since(started)
				}
			}
		}
	}
	return p, p.uid >= 0
}

func bootTime() time.Time {
	data, err := os.ReadFile(filepath.Join(Root, "/proc/stat"))
	if err != nil {
		return time.Time{}
	}
	for _, line := range strings.Split(string(data), "\n") {
		if v, ok := strings.CutPrefix(line, "btime "); ok {
			if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil {
				return time.Unix(n, 0)
			}
		}
	}
	return time.Time{}
}

// listeners maps socket inodes in LISTEN state to "tcp/22"-style names.
func listeners() map[string]string {
	out := map[string]string{}
	for _, f := range []struct{ file, proto, state string }{
		{"tcp", "tcp", "0A"}, {"tcp6", "tcp", "0A"}, {"udp", "udp", "07"}, {"udp6", "udp", "07"},
	} {
		fh, err := os.Open(filepath.Join(Root, "/proc/net", f.file))
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(fh)
		sc.Scan() // header
		for sc.Scan() {
			x := strings.Fields(sc.Text())
			if len(x) < 10 || x[3] != f.state {
				continue
			}
			_, portHex, _ := strings.Cut(x[1], ":")
			port, err := strconv.ParseInt(portHex, 16, 32)
			if err != nil || port == 0 {
				continue
			}
			if f.proto == "udp" && !strings.HasSuffix(x[2], ":0000") {
				continue // connected UDP socket, not a listener
			}
			out[x[9]] = f.proto + "/" + strconv.Itoa(int(port))
		}
		fh.Close()
	}
	return out
}

func socketPorts(pid int, ls map[string]string) []string {
	dir := filepath.Join(Root, "/proc", strconv.Itoa(pid), "fd")
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, e := range ents {
		l, err := os.Readlink(filepath.Join(dir, e.Name()))
		if err != nil || !strings.HasPrefix(l, "socket:[") {
			continue
		}
		inode := strings.TrimSuffix(strings.TrimPrefix(l, "socket:["), "]")
		if port, ok := ls[inode]; ok && !seen[port] {
			seen[port] = true
			out = append(out, port)
		}
	}
	return out
}

// UIDMin reads UID_MIN from /etc/login.defs (default 1000).
func UIDMin() int {
	data, err := os.ReadFile(filepath.Join(Root, "/etc/login.defs"))
	if err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			f := strings.Fields(line)
			if len(f) == 2 && f[0] == "UID_MIN" {
				if n, err := strconv.Atoi(f[1]); err == nil {
					return n
				}
			}
		}
	}
	return 1000
}

type userCache map[int]string

func (c userCache) name(uid int) string {
	if n, ok := c[uid]; ok {
		return n
	}
	n := strconv.Itoa(uid)
	if u, err := user.LookupId(n); err == nil {
		n = u.Username
	}
	c[uid] = n
	return n
}

func compileAll(res []string) []*regexp.Regexp {
	var out []*regexp.Regexp
	for _, r := range res {
		if re, err := regexp.Compile(r); err == nil {
			out = append(out, re)
		}
	}
	return out
}

func matchAny(res []*regexp.Regexp, s string) bool {
	for _, re := range res {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}

// ScanProcesses returns suspicious processes and limit violations.
// When cfg.Kill is set, offending processes are killed (never root's or
// our own).
func ScanProcesses(cfg config.Process) []Finding {
	ents, err := os.ReadDir(filepath.Join(Root, "/proc"))
	if err != nil {
		return nil
	}
	bt := bootTime()
	uidMin := UIDMin()
	users := userCache{}
	ignoreUser := map[string]bool{}
	for _, u := range cfg.IgnoreUsers {
		ignoreUser[u] = true
	}
	ignExe, ignCmd := compileAll(cfg.IgnoreExe), compileAll(cfg.IgnoreCmd)
	var ls map[string]string
	if cfg.Suspicious {
		ls = listeners()
	}
	self := os.Getpid()
	perUser := map[int][]proc{}
	var out []Finding
	add := func(p proc, reason, port string) {
		f := Finding{Kind: "process", Reason: reason, PID: p.pid, UID: p.uid, User: users.name(p.uid),
			Exe: p.exe, Cmd: p.cmd, Port: port, Key: fmt.Sprintf("proc|%s|%s|%s|%s", reason, users.name(p.uid), p.exe, port)}
		if cfg.Kill && p.uid != 0 && p.pid != self && Root == "" {
			if err := syscall.Kill(p.pid, syscall.SIGKILL); err != nil {
				f.Action = "kill failed: " + err.Error()
			} else {
				f.Action = "killed"
			}
		}
		out = append(out, f)
	}
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == self {
			continue
		}
		p, ok := readProc(pid, bt)
		if !ok {
			continue
		}
		name := users.name(p.uid)
		if ignoreUser[name] || matchAny(ignExe, p.exe) || matchAny(ignCmd, p.cmd) {
			continue
		}
		if cfg.Suspicious {
			switch {
			case strings.HasPrefix(p.exe, "/memfd:"):
				add(p, "running from memory with no file on disk (memfd)", "")
				continue
			case hasPrefixAny(p.exe, tmpDirs):
				add(p, "executable in a temporary directory", "")
				continue
			case p.deleted && !hasPrefixAny(p.exe, systemDirs):
				add(p, "executable deleted from disk", "")
				continue
			}
			if p.uid != 0 {
				base := filepath.Base(p.exe)
				if interpreters.MatchString(base) || !hasPrefixAny(p.exe, systemDirs) {
					if ports := socketPorts(pid, ls); len(ports) > 0 {
						why := "program outside system directories is listening"
						if interpreters.MatchString(base) {
							why = "script interpreter is listening"
						}
						add(p, why, strings.Join(ports, ","))
						continue
					}
				}
			}
		}
		if p.uid >= uidMin {
			perUser[p.uid] = append(perUser[p.uid], p)
			if cfg.MaxMemoryMB > 0 && p.rssMB > cfg.MaxMemoryMB {
				add(p, fmt.Sprintf("uses %d MB of memory (limit %d)", p.rssMB, cfg.MaxMemoryMB), "")
			} else if cfg.MaxRuntime.Duration > 0 && p.runtime > cfg.MaxRuntime.Duration {
				add(p, fmt.Sprintf("running for %s (limit %s)", config.FormatDuration(p.runtime.Truncate(time.Minute)), cfg.MaxRuntime), "")
			}
		}
	}
	if cfg.MaxProcesses > 0 {
		for uid, ps := range perUser {
			if len(ps) > cfg.MaxProcesses {
				f := Finding{Kind: "process", Reason: fmt.Sprintf("user has %d processes (limit %d)", len(ps), cfg.MaxProcesses),
					UID: uid, User: users.name(uid), Exe: ps[0].exe, PID: ps[0].pid, Key: "proc|count|" + users.name(uid)}
				out = append(out, f)
			}
		}
	}
	return out
}

// dracutDir is the work directory dracut makes (mktemp -d) while it builds
// an initramfs, after every kernel update; it holds scripts for a few
// seconds.
var dracutDir = regexp.MustCompile(`^dracut\.[A-Za-z0-9]{6,12}$`)

// systemWorkDir reports a work directory of a system tool: named like one
// and, as mktemp makes it, owned by root and closed to everyone else (so
// another user cannot hide files behind the name).
func systemWorkDir(d os.DirEntry) bool {
	if !dracutDir.MatchString(d.Name()) {
		return false
	}
	info, err := d.Info()
	if err != nil {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0 && info.Mode().Perm()&0o077 == 0
}

func isELF(b []byte) bool    { return len(b) >= 4 && string(b[:4]) == "\x7fELF" }
func isScript(b []byte) bool { return len(b) >= 2 && b[0] == '#' && b[1] == '!' }

var scriptExt = regexp.MustCompile(`(?i)\.(php[0-9]?|phtml|pl|py|cgi|rb|sh|jsp|aspx?)$`)

// ScanDirs returns suspicious files: executables (ELF binaries), scripts
// with a #! line, and web scripts in temporary directories.
func ScanDirs(cfg config.DirWatch, quarantineDir string) []Finding {
	ign := compileAll(cfg.Ignore)
	users := userCache{}
	var out []Finding
	const maxFiles = 50000
	seen := 0
	for _, root := range cfg.Paths {
		base := filepath.Join(Root, root)
		baseDepth := strings.Count(filepath.Clean(base), string(os.PathSeparator))
		filepath.WalkDir(base, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if seen++; seen > maxFiles {
				return filepath.SkipAll
			}
			rel := strings.TrimPrefix(path, Root)
			if d.IsDir() {
				if strings.Count(path, string(os.PathSeparator))-baseDepth >= cfg.Depth {
					return filepath.SkipDir
				}
				// systemd PrivateTmp directories belong to services
				if strings.HasPrefix(d.Name(), "systemd-private-") {
					return filepath.SkipDir
				}
				if systemWorkDir(d) {
					return filepath.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() || matchAny(ign, rel) {
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return nil
			}
			head := make([]byte, 4)
			if fh, err := os.Open(path); err == nil {
				n, _ := io.ReadFull(fh, head)
				head = head[:n]
				fh.Close()
			}
			var reason string
			switch {
			case isELF(head):
				reason = "executable binary in a temporary directory"
			case isScript(head) && info.Mode()&0o111 != 0:
				reason = "executable script in a temporary directory"
			case scriptExt.MatchString(path):
				reason = "web/script file in a temporary directory"
			default:
				return nil
			}
			uid := -1
			if st, ok := info.Sys().(*syscall.Stat_t); ok {
				uid = int(st.Uid)
			}
			f := Finding{Kind: "file", Reason: reason, Path: rel, UID: uid, User: users.name(uid),
				Key: fmt.Sprintf("file|%s|%d|%d", rel, info.Size(), info.ModTime().Unix())}
			if cfg.Quarantine && quarantineDir != "" {
				if dst, err := quarantine(path, quarantineDir); err != nil {
					f.Action = "quarantine failed: " + err.Error()
				} else {
					f.Action = "quarantined to " + dst
				}
			}
			out = append(out, f)
			return nil
		})
	}
	return out
}

var unsafeName = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// quarantine moves a file into dir (copy + remove, as /dev/shm and /tmp are
// often other file systems) with mode 0600 and no execute bit.
func quarantine(path, dir string) (string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	name := time.Now().Format("20060102-150405") + "-" + strings.Trim(unsafeName.ReplaceAllString(path, "_"), "_")
	dst := filepath.Join(dir, name)
	in, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer in.Close()
	outF, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	if _, err := io.Copy(outF, io.LimitReader(in, 512<<20)); err != nil {
		outF.Close()
		os.Remove(dst)
		return "", err
	}
	if err := outF.Close(); err != nil {
		return "", err
	}
	if err := os.Remove(path); err != nil {
		return dst, fmt.Errorf("copied to %s but could not remove the original: %w", dst, err)
	}
	return dst, nil
}

// Seen remembers reported findings (on disk) so each is reported once,
// also across daemon restarts. Entries expire after a week.
type Seen struct {
	path string
	m    map[string]time.Time
}

func LoadSeen(path string) *Seen {
	s := &Seen{path: path, m: map[string]time.Time{}}
	if b, err := os.ReadFile(path); err == nil {
		json.Unmarshal(b, &s.m)
	}
	return s
}

// New filters findings to those not reported before and records them.
func (s *Seen) New(fs []Finding, now time.Time) []Finding {
	for k, t := range s.m {
		if now.Sub(t) > 7*24*time.Hour {
			delete(s.m, k)
		}
	}
	var out []Finding
	for _, f := range fs {
		if _, ok := s.m[f.Key]; ok && f.Action == "" {
			continue
		}
		s.m[f.Key] = now
		out = append(out, f)
	}
	if len(out) > 0 {
		if b, err := json.Marshal(s.m); err == nil {
			lists.WriteAtomic(s.path, b, 0o600)
		}
	}
	return out
}
