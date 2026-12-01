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
func Exists() bool {
	_, err := run("", "list", "table", Family, Table)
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
func GetElement(set string, a netip.Addr) bool {
	_, err := run("", "get", "element", Family, Table, set, "{", a.Unmap().String(), "}")
	return err == nil
}
