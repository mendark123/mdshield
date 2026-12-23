package systrack

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/mendark123/mdshield/internal/config"
	"github.com/mendark123/mdshield/internal/lists"
)

type fileState struct {
	Size  int64  `json:"s"`
	Mtime int64  `json:"m"`
	Ctime int64  `json:"c"`
	Ino   uint64 `json:"i"`
	Mode  uint32 `json:"p"`
	Sum   string `json:"h"`
}

type integrityDB struct {
	Files      map[string]fileState `json:"files"`
	RPMDBMtime int64                `json:"rpmdb_mtime"`
	Paths      []string             `json:"paths"` // configured paths at the last scan
	// Packages installed at the last scan, for report_updates. Comparing
	// them misses nothing, whatever moment of an update a scan falls in.
	Packages []string `json:"packages,omitempty"`
}

// under reports whether p is (inside) one of the paths.
func under(p string, paths []string) bool {
	for _, root := range paths {
		if p == root || strings.HasPrefix(p, strings.TrimSuffix(root, "/")+"/") {
			return true
		}
	}
	return false
}

// rpmDBMtime returns when the RPM database last changed (EL9 and EL10 paths).
func rpmDBMtime() int64 {
	for _, p := range []string{"/usr/lib/sysimage/rpm/rpmdb.sqlite", "/var/lib/rpm/rpmdb.sqlite", "/var/lib/rpm/Packages"} {
		if st, err := os.Stat(filepath.Join(Root, p)); err == nil {
			return st.ModTime().UnixNano()
		}
	}
	return 0
}

func hashFile(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return "error"
	}
	defer f.Close()
	h := sha256.New()
	io.Copy(h, io.LimitReader(f, 512<<20))
	return hex.EncodeToString(h.Sum(nil))
}

func stateOf(path string, info os.FileInfo, prev *fileState) fileState {
	st := fileState{Size: info.Size(), Mtime: info.ModTime().UnixNano(), Mode: uint32(info.Mode())}
	if sys, ok := info.Sys().(*syscall.Stat_t); ok {
		st.Ctime = sys.Ctim.Sec*1e9 + sys.Ctim.Nsec
		st.Ino = sys.Ino
	}
	// Re-hash only when size, times, inode or mode changed: ctime cannot be
	// set back by an attacker, so an unchanged ctime means unchanged content.
	if prev != nil && prev.Size == st.Size && prev.Mtime == st.Mtime && prev.Ctime == st.Ctime &&
		prev.Ino == st.Ino && prev.Mode == st.Mode {
		st.Sum = prev.Sum
		return st
	}
	if info.Mode()&os.ModeSymlink != 0 {
		target, _ := os.Readlink(path)
		st.Sum = "-> " + target
	} else {
		st.Sum = hashFile(path)
	}
	return st
}

// rpmVerdicts maps changed paths to "" (matches its package, expected) or
// a reason to report. Paths not owned by any package are reported.
func rpmVerdicts(paths []string) map[string]string {
	out := map[string]string{}
	rpm, err := exec.LookPath("rpm")
	if err != nil || Root != "" {
		for _, p := range paths {
			out[p] = "changed"
		}
		return out
	}
	byPkg := map[string][]string{}
	for _, p := range paths {
		b, err := exec.Command(rpm, "-qf", "--queryformat", "%{NAME}\n", p).Output()
		name := strings.TrimSpace(strings.Split(string(b), "\n")[0])
		if err != nil || name == "" || strings.Contains(name, " ") {
			out[p] = "not owned by any package"
			continue
		}
		byPkg[name] = append(byPkg[name], p)
	}
	for pkg, ps := range byPkg {
		b, _ := exec.Command(rpm, "-V", "--nodeps", "--noscripts", pkg).Output()
		bad := map[string]string{}
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) < 2 {
				continue
			}
			flags, file := f[0], f[len(f)-1]
			if strings.ContainsAny(flags, "S5") {
				bad[file] = "differs from package " + pkg
			} else if flags == "missing" {
				bad[file] = "missing from package " + pkg
			}
		}
		for _, p := range ps {
			out[p] = bad[p] // "" = matches the package (an update)
		}
	}
	return out
}

// ScanIntegrity compares files under cfg.Paths with the stored baseline.
// The first run only records the baseline (created > 0, no findings).
func ScanIntegrity(cfg config.Integrity, dbPath string) (findings []Finding, created int) {
	var db integrityDB
	if b, err := os.ReadFile(dbPath); err == nil {
		json.Unmarshal(b, &db)
	}
	first := db.Files == nil
	if first {
		db.Files = map[string]fileState{}
	}
	ign := compileAll(cfg.Ignore)
	cur := map[string]fileState{}
	users := userCache{}
	visited := map[string]bool{}
	for _, root := range cfg.Paths {
		base := filepath.Join(Root, root)
		real, err := filepath.EvalSymlinks(base)
		if err == nil && visited[real] {
			continue // /bin -> /usr/bin
		}
		visited[real] = true
		filepath.Walk(base, func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return nil
			}
			rel := strings.TrimPrefix(path, Root)
			if info.IsDir() {
				if path != base && strings.Count(rel, "/")-strings.Count(root, "/") > 2 {
					return filepath.SkipDir
				}
				return nil
			}
			if matchAny(ign, rel) || !(info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0) {
				return nil
			}
			var prev *fileState
			if p, ok := db.Files[rel]; ok {
				prev = &p
			}
			cur[rel] = stateOf(path, info, prev)
			return nil
		})
	}
	// Read once, before the packages: a transaction that goes on during
	// this scan changes it again and is seen by the next one.
	rpmTime := rpmDBMtime()
	rpmChanged := rpmTime != db.RPMDBMtime
	switch {
	case !cfg.ReportUpdates:
		db.Packages = nil
	case first || rpmChanged || db.Packages == nil:
		pkgs, err := installedPackages()
		if err != nil {
			break // asked again when the packages change next
		}
		if !first && rpmChanged && db.RPMDBMtime > 0 {
			if f, ok := updateReport(newPackages(pkgs, db.Packages, db.RPMDBMtime), rpmTime); ok {
				defer func() { findings = append(findings, f) }()
			}
		}
		db.Packages = make([]string, len(pkgs))
		for i, p := range pkgs {
			db.Packages[i] = p.name
		}
	}
	if first {
		db.Files, db.RPMDBMtime, db.Paths = cur, rpmTime, cfg.Paths
		saveJSON(dbPath, db)
		return nil, len(cur)
	}
	// Paths added to the configuration since the last scan start with a
	// baseline instead of reporting every file in them as new; files of
	// removed paths are forgotten silently.
	if db.Paths != nil {
		for p, st := range cur {
			if _, ok := db.Files[p]; !ok && !under(p, db.Paths) {
				db.Files[p] = st
				created++
			}
		}
		for p := range db.Files {
			if !under(p, cfg.Paths) {
				delete(db.Files, p)
			}
		}
	}
	type change struct{ path, what string }
	var changes []change
	for p, st := range cur {
		prev, ok := db.Files[p]
		switch {
		case !ok:
			changes = append(changes, change{p, "new file"})
		case prev.Sum != st.Sum:
			changes = append(changes, change{p, "file changed"})
		case prev.Mode != st.Mode:
			changes = append(changes, change{p, fmt.Sprintf("permissions changed (%v -> %v)", os.FileMode(prev.Mode), os.FileMode(st.Mode))})
		}
	}
	for p := range db.Files {
		if _, ok := cur[p]; !ok && !rpmChanged {
			// with a package transaction in between, removals are uninstalls
			changes = append(changes, change{p, "file removed"})
		}
	}
	sort.Slice(changes, func(i, j int) bool { return changes[i].path < changes[j].path })
	var verdict map[string]string
	if cfg.VerifyRPM {
		var ps []string
		for _, c := range changes {
			if c.what != "file removed" {
				ps = append(ps, filepath.Join(Root, c.path))
			}
		}
		verdict = rpmVerdicts(ps)
	}
	for _, c := range changes {
		note := ""
		if cfg.VerifyRPM && c.what != "file removed" {
			v, known := verdict[filepath.Join(Root, c.path)]
			if known && v == "" {
				continue // identical to the installed package: an update
			}
			note = v
		}
		reason := c.what
		if note != "" && note != "changed" {
			reason += " (" + note + ")"
		}
		uid := -1
		if info, err := os.Lstat(filepath.Join(Root, c.path)); err == nil {
			if sys, ok := info.Sys().(*syscall.Stat_t); ok {
				uid = int(sys.Uid)
			}
		}
		findings = append(findings, Finding{Kind: "integrity", Reason: reason, Path: c.path, UID: uid,
			User: users.name(uid), Key: "integrity|" + c.path + "|" + cur[c.path].Sum})
	}
	db.Files, db.RPMDBMtime, db.Paths = cur, rpmTime, cfg.Paths
	saveJSON(dbPath, db)
	return findings, created
}

func saveJSON(path string, v any) {
	if b, err := json.Marshal(v); err == nil {
		os.MkdirAll(filepath.Dir(path), 0o700)
		lists.WriteAtomic(path, b, 0o600)
	}
}

// ---- accounts ----

type accountUser struct {
	UID   int    `json:"uid"`
	GID   int    `json:"gid"`
	Home  string `json:"home"`
	Shell string `json:"shell"`
}

type accountDB struct {
	Users    map[string]accountUser `json:"users"`
	Shadow   map[string]string      `json:"shadow"` // sha256 of the hash field
	Groups   map[string][]string    `json:"groups"` // privileged groups only
	Sudoers  string                 `json:"sudoers"`
	RootKeys string                 `json:"root_keys"`
}

var privilegedGroups = map[string]bool{"root": true, "wheel": true, "sudo": true, "adm": true, "admin": true, "docker": true}

func readLines(path string) []string {
	b, err := os.ReadFile(filepath.Join(Root, path))
	if err != nil {
		return nil
	}
	return strings.Split(string(b), "\n")
}

func sumOf(paths ...string) string {
	h := sha256.New()
	any := false
	for _, p := range paths {
		matches, _ := filepath.Glob(filepath.Join(Root, p))
		sort.Strings(matches)
		for _, m := range matches {
			if b, err := os.ReadFile(m); err == nil {
				any = true
				h.Write([]byte(m))
				h.Write(b)
			}
		}
	}
	if !any {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

func noLogin(shell string) bool {
	return shell == "" || strings.HasSuffix(shell, "/nologin") || strings.HasSuffix(shell, "/false") || strings.HasSuffix(shell, "/sync")
}

func loadAccounts() accountDB {
	db := accountDB{Users: map[string]accountUser{}, Shadow: map[string]string{}, Groups: map[string][]string{}}
	for _, l := range readLines("/etc/passwd") {
		f := strings.Split(l, ":")
		if len(f) < 7 {
			continue
		}
		var u accountUser
		fmt.Sscanf(f[2], "%d", &u.UID)
		fmt.Sscanf(f[3], "%d", &u.GID)
		u.Home, u.Shell = f[5], f[6]
		db.Users[f[0]] = u
	}
	for _, l := range readLines("/etc/shadow") {
		f := strings.Split(l, ":")
		if len(f) < 2 {
			continue
		}
		s := sha256.Sum256([]byte(f[1]))
		db.Shadow[f[0]] = hex.EncodeToString(s[:8])
	}
	for _, l := range readLines("/etc/group") {
		f := strings.Split(l, ":")
		if len(f) < 4 || !privilegedGroups[f[0]] {
			continue
		}
		var members []string
		for _, m := range strings.Split(f[3], ",") {
			if m = strings.TrimSpace(m); m != "" {
				members = append(members, m)
			}
		}
		sort.Strings(members)
		db.Groups[f[0]] = members
	}
	db.Sudoers = sumOf("/etc/sudoers", "/etc/sudoers.d/*")
	db.RootKeys = sumOf("/root/.ssh/authorized_keys", "/root/.ssh/authorized_keys2")
	return db
}

// ScanAccounts compares accounts with the stored state; the first run only
// records it (baseline == true).
func ScanAccounts(dbPath string) (findings []Finding, baseline bool) {
	cur := loadAccounts()
	var prev accountDB
	b, err := os.ReadFile(dbPath)
	if err != nil || json.Unmarshal(b, &prev) != nil || prev.Users == nil {
		saveJSON(dbPath, cur)
		return nil, true
	}
	add := func(reason, user, detail string) {
		findings = append(findings, Finding{Kind: "account", Reason: reason, User: user, Path: detail,
			UID: cur.Users[user].UID, Key: "account|" + reason + "|" + user + "|" + detail})
	}
	for name, u := range cur.Users {
		p, ok := prev.Users[name]
		switch {
		case !ok:
			msg := fmt.Sprintf("new user %s (uid %d, shell %s)", name, u.UID, u.Shell)
			if u.UID == 0 {
				msg += ": ROOT PRIVILEGES"
			}
			add(msg, name, "")
		case u.UID == 0 && p.UID != 0:
			add(fmt.Sprintf("user %s now has uid 0 (root privileges)", name), name, "")
		case u.UID != p.UID:
			add(fmt.Sprintf("user %s changed uid %d -> %d", name, p.UID, u.UID), name, "")
		case noLogin(p.Shell) && !noLogin(u.Shell):
			add(fmt.Sprintf("user %s can now log in (shell %s -> %s)", name, p.Shell, u.Shell), name, "")
		}
		if ok && prev.Shadow[name] != "" && cur.Shadow[name] != "" && prev.Shadow[name] != cur.Shadow[name] {
			add(fmt.Sprintf("password changed for %s", name), name, "")
		}
	}
	for name, p := range prev.Users {
		if _, ok := cur.Users[name]; !ok {
			findings = append(findings, Finding{Kind: "account", Reason: fmt.Sprintf("user %s removed (uid %d)", name, p.UID),
				User: name, UID: p.UID, Key: "account|removed|" + name})
		}
	}
	for g, members := range cur.Groups {
		old := map[string]bool{}
		for _, m := range prev.Groups[g] {
			old[m] = true
		}
		for _, m := range members {
			if !old[m] {
				add(fmt.Sprintf("user %s added to group %s", m, g), m, g)
			}
		}
	}
	if cur.Sudoers != prev.Sudoers {
		add("sudoers configuration changed (/etc/sudoers, /etc/sudoers.d)", "root", cur.Sudoers)
	}
	if cur.RootKeys != prev.RootKeys {
		add("root SSH authorized_keys changed", "root", cur.RootKeys)
	}
	sort.Slice(findings, func(i, j int) bool { return findings[i].Reason < findings[j].Reason })
	saveJSON(dbPath, cur)
	return findings, false
}

// ---- package updates ----

// rpmQuery runs rpm -qa with a query format (a variable for tests).
var rpmQuery = func(qf string, names ...string) ([]byte, error) {
	rpm, err := exec.LookPath("rpm")
	if err != nil {
		return nil, err
	}
	args := []string{"-q", "--queryformat", qf}
	if len(names) == 0 {
		args = append(args, "-a")
	}
	return exec.Command(rpm, append(args, names...)...).Output()
}

// rebootPackages are the packages whose update needs a reboot to take
// effect: the list dnf's needs-restarting -r uses.
var rebootPackages = []string{"kernel", "kernel-core", "kernel-rt", "glibc", "linux-firmware",
	"systemd", "dbus", "dbus-broker", "dbus-daemon", "microcode_ctl", "openssl-libs", "gnutls", "zlib"}

// bootUnix is when the system started, in seconds (0 if unknown).
var bootUnix = func() int64 {
	if t := bootTime(); !t.IsZero() {
		return t.Unix()
	}
	return 0
}

// needsRestarting does what needs-restarting -r does, without dnf (which
// cannot run in the daemon's sandbox): the core packages installed since
// boot, and true when there is one.
var needsRestarting = func() (string, bool) {
	boot := bootUnix()
	if boot == 0 {
		return "", false
	}
	out, _ := rpmQuery("%{INSTALLTIME} %{NAME}\n", rebootPackages...)
	seen := map[string]bool{}
	var names []string
	for _, line := range strings.Split(string(out), "\n") {
		t, name, ok := strings.Cut(strings.TrimSpace(line), " ")
		if !ok || seen[name] {
			continue
		}
		if n, err := strconv.ParseInt(t, 10, 64); err == nil && n > boot {
			seen[name] = true
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return "", false
	}
	sort.Strings(names)
	return "core packages updated since the last boot: " + strings.Join(names, ", "), true
}

// runningKernel is the release of the running kernel (uname -r).
var runningKernel = func() string {
	b, _ := os.ReadFile("/proc/sys/kernel/osrelease")
	return strings.TrimSpace(string(b))
}

type rpmPackage struct {
	name string // name-version-release.arch
	time int64  // when it was installed, in seconds
}

func installedPackages() ([]rpmPackage, error) {
	out, err := rpmQuery("%{INSTALLTIME} %{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\n")
	if err != nil {
		return nil, err
	}
	var pkgs []rpmPackage
	for _, line := range strings.Split(string(out), "\n") {
		t, name, ok := strings.Cut(strings.TrimSpace(line), " ")
		if !ok {
			continue
		}
		if n, err := strconv.ParseInt(t, 10, 64); err == nil {
			pkgs = append(pkgs, rpmPackage{name, n})
		}
	}
	return pkgs, nil
}

// newPackages are those not in old; without old (a state file of an
// earlier version, or report_updates just turned on), those installed after the RPM
// database last changed (since: its mtime in nanoseconds).
func newPackages(cur []rpmPackage, old []string, since int64) []rpmPackage {
	had := map[string]bool{}
	for _, n := range old {
		had[n] = true
	}
	var out []rpmPackage
	for _, p := range cur {
		if old == nil && p.time > since/1e9 || old != nil && !had[p.name] {
			out = append(out, p)
		}
	}
	return out
}

// updateReport describes the packages installed or updated and whether a
// restart is needed. ok is false when there are none.
func updateReport(updated []rpmPackage, key int64) (Finding, bool) {
	var pkgs []string
	var first, last int64 // install times of the update
	for _, p := range updated {
		pkgs = append(pkgs, p.name)
		if first == 0 || p.time < first {
			first = p.time
		}
		last = max(last, p.time)
	}
	if len(pkgs) == 0 {
		return Finding{}, false
	}
	sort.Strings(pkgs)
	var b strings.Builder
	when := time.Unix(first, 0).Format("Mon, 02 Jan 2006 15:04")
	if last-first >= 60 {
		when += " to " + time.Unix(last, 0).Format("15:04")
	}
	fmt.Fprintf(&b, "Updated: %s\n\nPackages installed or updated (%d):\n", when, len(pkgs))
	for _, p := range pkgs {
		fmt.Fprintf(&b, "  %s\n", p)
	}
	restart := false
	if newest, running := newestKernel(), runningKernel(); newest != "" && running != "" && newest != running {
		restart = true
		fmt.Fprintf(&b, "\nA newer kernel is installed: %s (running %s).\n", newest, running)
	}
	if why, need := needsRestarting(); need {
		restart = true
		fmt.Fprintf(&b, "\nThe %s.\n", why)
	}
	switch boot := bootUnix(); {
	case restart:
		b.WriteString("\nRestart the server to use the updates.\n")
	case boot > last:
		// the report comes at the first check after a reboot
		fmt.Fprintf(&b, "\nNo restart needed: the server was restarted after the update (started %s) and runs the updated kernel and libraries.\n",
			time.Unix(boot, 0).Format("Mon, 02 Jan 2006 15:04"))
	default:
		b.WriteString("\nNo restart needed: no kernel or core library (glibc, systemd, dbus, openssl...) was updated.\n")
	}
	reason := fmt.Sprintf("%d %s updated", len(pkgs), plural(len(pkgs), "package", "packages"))
	if restart {
		reason += ", restart needed"
	}
	return Finding{Kind: "updates", Reason: reason, UID: 0, User: "root", Detail: b.String(),
		Key: "updates|" + strconv.FormatInt(key, 10)}, true
}

// newestKernel is the release of the most recently installed kernel.
func newestKernel() string {
	for _, name := range []string{"kernel-core", "kernel"} {
		out, err := rpmQuery("%{INSTALLTIME} %{VERSION}-%{RELEASE}.%{ARCH}\n", name)
		if err != nil {
			continue
		}
		var best int64
		var rel string
		for _, line := range strings.Split(string(out), "\n") {
			t, r, ok := strings.Cut(strings.TrimSpace(line), " ")
			if !ok {
				continue
			}
			if n, err := strconv.ParseInt(t, 10, 64); err == nil && n >= best {
				best, rel = n, r
			}
		}
		if rel != "" {
			return rel
		}
	}
	return ""
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// KernelPending says whether a newer kernel than the running one is
// installed (a restart is due), with both releases.
func KernelPending() (newest, running string, pending bool) {
	newest, running = newestKernel(), runningKernel()
	return newest, running, newest != "" && running != "" && newest != running
}
