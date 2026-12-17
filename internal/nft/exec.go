package nft

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"sync"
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
	_, err := run(elementCmd(set, p, timeout)+"\n", "-f", "-")
	return err
}

func elementCmd(set string, p netip.Prefix, timeout time.Duration) string {
	elem := lists.FormatPrefix(p)
	if timeout > 0 {
		secs := int64(timeout / time.Second)
		if secs < 1 {
			secs = 1
		}
		elem += fmt.Sprintf(" timeout %ds", secs)
	}
	return fmt.Sprintf("add element %s %s %s { %s }", Family, Table, set, elem)
}

// Every nft command that adds an element first reads the elements of all
// sets: about a second next to large blocklists. Bans from the daemon are
// therefore queued and added together, one nft run per batch, so an attack
// from many addresses does not hold the daemon up for a second per ban.
var batch struct {
	once sync.Once
	ch   chan string
	wg   sync.WaitGroup
}

// BatchWindow is how long the first queued element waits for others.
var BatchWindow = 100 * time.Millisecond

// AddElementLater queues an element; it is added within BatchWindow
// together with the others queued meanwhile. Failures are logged.
func AddElementLater(set string, p netip.Prefix, timeout time.Duration) {
	batch.once.Do(func() {
		batch.ch = make(chan string, 4096)
		go batchLoop()
	})
	batch.wg.Add(1)
	batch.ch <- elementCmd(set, p, timeout)
}

// AddPortsLater queues a port-only ban: one element per port in the
// tempport set of the address's family.
func AddPortsLater(p netip.Prefix, ports []int, timeout time.Duration) {
	set := SetTempPort4
	if !p.Addr().Unmap().Is4() {
		set = SetTempPort6
	}
	els := PortElements(p, ports, timeout)
	if len(els) == 0 {
		return
	}
	batch.once.Do(func() {
		batch.ch = make(chan string, 4096)
		go batchLoop()
	})
	batch.wg.Add(1)
	batch.ch <- fmt.Sprintf("add element %s %s %s { %s }", Family, Table, set, strings.Join(els, ", "))
}

// WaitQueued waits until every queued element has been handed to nft.
func WaitQueued() { batch.wg.Wait() }

func batchLoop() {
	for first := range batch.ch {
		cmds := []string{first}
		timer := time.NewTimer(BatchWindow)
	collect:
		for len(cmds) < 1000 {
			select {
			case c := <-batch.ch:
				cmds = append(cmds, c)
			case <-timer.C:
				break collect
			}
		}
		timer.Stop()
		if _, err := run(strings.Join(cmds, "\n")+"\n", "-f", "-"); err != nil && len(cmds) > 1 {
			// one bad element fails the whole batch: add them one by one
			for _, c := range cmds {
				if _, err := run(c+"\n", "-f", "-"); err != nil {
					slog.Error("adding to the firewall failed", "cmd", c, "err", err)
				}
			}
		} else if err != nil {
			slog.Error("adding to the firewall failed", "cmd", first, "err", err)
		}
		batch.wg.Add(-len(cmds))
	}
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

// OpenOut inserts, at the top of the output chain, a rule accepting TCP to
// addr:port, and returns its handle. Used by mdshield join to reach the
// panel while outgoing traffic is filtered; the next full load of the
// ruleset replaces it with the permanent "central panel" rule.
func OpenOut(addr netip.Addr, port int) (string, error) {
	fam := "ip"
	if addr.Is6() && !addr.Is4In6() {
		fam = "ip6"
	}
	out, err := run("", "-a", "-e", "insert", "rule", Family, Table, "output",
		fam, "daddr", addr.Unmap().String(), "tcp", "dport", strconv.Itoa(port), "accept")
	if err != nil {
		return "", err
	}
	return handleOf(out), nil
}

// handleOf finds the rule handle in nft -a -e output:
// "insert rule ... accept # handle 3\n# new generation 3 by process 625 (nft)".
func handleOf(out string) string {
	i := strings.Index(out, "# handle ")
	if i < 0 {
		return ""
	}
	if f := strings.Fields(out[i+len("# handle "):]); len(f) > 0 {
		return f[0]
	}
	return ""
}

// DeleteRule removes a rule of the output or input chain by its handle.
func DeleteRule(chain, handle string) error {
	_, err := run("", "delete", "rule", Family, Table, chain, "handle", handle)
	return err
}
