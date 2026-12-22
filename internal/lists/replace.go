package lists

import (
	"errors"
	"fmt"
	"os"
	"strings"
)

// Errors of Replace.
var (
	ErrNotListed = errors.New("this entry is no longer in the list")
	ErrDuplicate = errors.New("the new entry is already in the list")
)

// Canonical checks an address, range or filter and returns the form it is
// listed in.
func Canonical(s string) (string, error) {
	s = strings.TrimSpace(s)
	if IsFilter(s) {
		f, err := ParseFilter(s)
		return f.Raw, err
	}
	p, err := ParseIP(s)
	if err != nil {
		return "", err
	}
	return FormatPrefix(p), nil
}

// Replace changes the entry old (an address, range or filter) to new with
// the given comment, on the same line of the file. The rest of the file is
// kept. It returns the previous content, to put back if the firewall
// refuses the change.
func Replace(path, old, new, comment string) (prev []byte, err error) {
	if old, err = Canonical(old); err != nil {
		return nil, err
	}
	if new, err = Canonical(new); err != nil {
		return nil, err
	}
	unlock, err := lock(path)
	if err != nil {
		return nil, err
	}
	defer unlock()
	prev, err = os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, ErrNotListed
	}
	if err != nil {
		return nil, err
	}
	var out strings.Builder
	done := false
	for _, line := range strings.SplitAfter(string(prev), "\n") {
		tok, _, _ := strings.Cut(line, "#")
		cur := ""
		if f := strings.Fields(tok); len(f) == 1 {
			cur, _ = Canonical(f[0])
		}
		switch {
		case cur != "" && cur == old:
			if done {
				continue // a repeated line of the same entry
			}
			done = true
			text := new
			if c := sanitizeComment(comment); c != "" {
				text += " # " + c
			}
			fmt.Fprintln(&out, text)
		case cur != "" && cur == new:
			return nil, ErrDuplicate
		default:
			out.WriteString(line)
		}
	}
	if !done {
		return nil, ErrNotListed
	}
	return prev, WriteAtomic(path, []byte(out.String()), 0o600)
}
