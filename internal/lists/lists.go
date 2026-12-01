// Package lists reads and edits allow/deny/ignore list files.
//
// Format (one entry per line, CSF-compatible):
//
//	192.0.2.10            # office
//	2001:db8::/32         # provider range
//	# full-line comments and blank lines are kept untouched
package lists

import (
	"bufio"
	"bytes"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

type Entry struct {
	Prefix  netip.Prefix
	Comment string
	Line    int
}

// ParseIP accepts an address or CIDR and returns a canonical prefix.
// IPv4-mapped IPv6 addresses are unmapped.
func ParseIP(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid address %q", s)
		}
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("invalid address %q", s)
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// FormatPrefix prints single hosts without the /32 or /128 suffix.
func FormatPrefix(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

// Load parses a list file. A missing file is an empty list.
func Load(path string) ([]Entry, error) {
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []Entry
	sc := bufio.NewScanner(f)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		addr, comment, _ := strings.Cut(line, "#")
		fields := strings.Fields(addr)
		if len(fields) == 0 {
			continue
		}
		if len(fields) > 1 || strings.Contains(fields[0], "|") {
			return nil, fmt.Errorf("%s:%d: advanced filters are not supported yet: %q", path, n, line)
		}
		p, err := ParseIP(fields[0])
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %v", path, n, err)
		}
		out = append(out, Entry{Prefix: p, Comment: strings.TrimSpace(comment), Line: n})
	}
	return out, sc.Err()
}

// Set is a lookup structure for list membership.
type Set struct{ prefixes []netip.Prefix }

func NewSet(entries ...[]Entry) *Set {
	s := &Set{}
	for _, list := range entries {
		for _, e := range list {
			s.prefixes = append(s.prefixes, e.Prefix)
		}
	}
	return s
}

func (s *Set) Add(p netip.Prefix) { s.prefixes = append(s.prefixes, p) }

func (s *Set) Contains(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range s.prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func (s *Set) Len() int { return len(s.prefixes) }

// lock takes an exclusive advisory lock next to the list file.
func lock(path string) (func(), error) {
	f, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return func() { syscall.Flock(int(f.Fd()), syscall.LOCK_UN); f.Close() }, nil
}

func sanitizeComment(c string) string {
	c = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r < 0x20 {
			return ' '
		}
		return r
	}, c)
	return strings.TrimSpace(c)
}

// Append adds an entry unless the exact prefix is already present.
// It returns false if the entry already existed.
func Append(path string, p netip.Prefix, comment string) (bool, error) {
	unlock, err := lock(path)
	if err != nil {
		return false, err
	}
	defer unlock()
	entries, err := Load(path)
	if err != nil {
		return false, err
	}
	for _, e := range entries {
		if e.Prefix == p {
			return false, nil
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return false, err
	}
	defer f.Close()
	line := FormatPrefix(p)
	if c := sanitizeComment(comment); c != "" {
		line += " # " + c
	}
	_, err = fmt.Fprintln(f, line)
	return err == nil, err
}

// Remove deletes every line whose entry equals p. Returns the number removed.
func Remove(path string, p netip.Prefix) (int, error) {
	unlock, err := lock(path)
	if err != nil {
		return 0, err
	}
	defer unlock()
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	var out bytes.Buffer
	removed := 0
	for _, line := range strings.SplitAfter(string(data), "\n") {
		addr, _, _ := strings.Cut(line, "#")
		if f := strings.Fields(addr); len(f) == 1 {
			if q, err := ParseIP(f[0]); err == nil && q == p {
				removed++
				continue
			}
		}
		out.WriteString(line)
	}
	if removed == 0 {
		return 0, nil
	}
	return removed, WriteAtomic(path, out.Bytes(), 0o600)
}

// WriteAtomic writes data via a temp file and rename.
func WriteAtomic(path string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
