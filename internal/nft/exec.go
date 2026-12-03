package nft

import (
	"bytes"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
	"time"

	"github.com/mendark123/mdshield/internal/lists"
)

// Binary is the nft executable. It is invoked directly (never via a shell).
var Binary = "nft"

func run(stdin string, args ...string) (string, error) {
	cmd := exec.Command(Binary, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = err.Error()
		}
		return out.String(), fmt.Errorf("nft %s: %s", strings.Join(args, " "), msg)
	}
	return out.String(), nil
}

// Check validates a ruleset without applying it.
func Check(ruleset string) error {
	_, err := run(Atomic(ruleset), "-c", "-f", "-")
	return err
}

// Apply atomically replaces the mdshield table.
func Apply(ruleset string) error {
	_, err := run(Atomic(ruleset), "-f", "-")
	return err
}

// ApplyRaw loads a previously saved atomic ruleset (used for rollback).
func ApplyRaw(ruleset string) error {
	_, err := run(ruleset, "-f", "-")
	return err
}

// Exists reports whether the mdshield table is loaded.
//
// It lists one chain, not the table: listing the table (or any command that
// reads set elements) also dumps the blocklist and country sets, which
// takes about a second per 150,000 entries.
func Exists() bool {
	_, err := run("", "list", "chain", Family, Table, "input")
	return err == nil
}

// List returns the live table (with counters).
func List() (string, error) { return run("", "list", "table", Family, Table) }

// Flush removes the mdshield table entirely (firewall off).
func Flush() error {
	if !Exists() {
		return nil
	}
	_, err := run("", "delete", "table", Family, Table)
	return err
}

// AddElement adds an address to a set; timeout 0 means no timeout.
func AddElement(set string, p netip.Prefix, timeout time.Duration) error {
	elem := lists.FormatPrefix(p)
	args := []string{"add", "element", Family, Table, set, "{", elem}
	if timeout > 0 {
		secs := int64(timeout / time.Second)
		if secs < 1 {
			secs = 1
		}
		args = append(args, "timeout", fmt.Sprintf("%ds", secs))
	}
	args = append(args, "}")
	_, err := run("", args...)
	return err
}

// GetElement reports whether an address matches an element in a set.
//
// The set is listed and searched here: "nft get element" reads the
// elements of every set first, which is slow next to large blocklists,
// while listing one set reads only that set.
func GetElement(set string, a netip.Addr) bool {
	out, err := run("", "list", "set", Family, Table, set)
	if err != nil {
		return false
	}
	return SetContains(out, a.Unmap())
}

// SetContains reports whether the "nft list set" output has an element
// (address, prefix or range) that contains a.
func SetContains(listing string, a netip.Addr) bool {
	i := strings.Index(listing, "elements = {")
	if i < 0 {
		return false
	}
	body := listing[i+len("elements = {"):]
	if j := strings.IndexByte(body, '}'); j >= 0 {
		body = body[:j]
	}
	for _, el := range strings.Split(body, ",") {
		f := strings.Fields(el) // "1.2.3.4 timeout 1h expires 59m"
		if len(f) == 0 {
			continue
		}
		e := f[0]
		if from, to, ok := strings.Cut(e, "-"); ok {
			lo, err1 := netip.ParseAddr(from)
			hi, err2 := netip.ParseAddr(to)
			if err1 == nil && err2 == nil && lo.Compare(a) <= 0 && a.Compare(hi) <= 0 {
				return true
			}
			continue
		}
		if p, err := netip.ParsePrefix(e); err == nil {
			if p.Contains(a) {
				return true
			}
			continue
		}
		if x, err := netip.ParseAddr(e); err == nil && x == a {
			return true
		}
	}
	return false
}
