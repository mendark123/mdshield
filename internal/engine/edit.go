package engine

import (
	"errors"
	"fmt"

	"github.com/mendark123/mdshield/internal/lists"
)

// ErrFilterIgnore: the ignore list takes addresses only.
var ErrFilterIgnore = errors.New("the ignore list takes addresses and ranges, not filters")

// EditEntry changes an entry of the allow, deny or ignore list in place:
// one write and one reload of the ruleset, so there is no moment without
// the entry. If the firewall refuses the new ruleset the list is put back.
func (e *Engine) EditEntry(list, old, new, comment string) error {
	var path string
	switch list {
	case "allow":
		path = e.Cfg.Paths.AllowList
	case "deny":
		path = e.Cfg.Paths.DenyList
	case "ignore":
		path = e.Cfg.Paths.IgnoreList
	default:
		return fmt.Errorf("unknown list %q", list)
	}
	from, err := lists.Canonical(old)
	if err != nil {
		return err
	}
	to, err := lists.Canonical(new)
	if err != nil {
		return err
	}
	if list == "ignore" && lists.IsFilter(to) {
		return ErrFilterIgnore
	}
	if list == "deny" && to != from && !lists.IsFilter(to) {
		p, err := lists.ParseIP(to)
		if err != nil {
			return err
		}
		prot, err := e.Protected()
		if err != nil {
			return err
		}
		if prot.Contains(p.Addr()) {
			return ErrAllowed
		}
	}
	prev, err := lists.Replace(path, old, new, comment)
	if err != nil {
		return err
	}
	if from == to || list == "ignore" || !live() {
		return nil // nothing the ruleset holds has changed
	}
	if err := e.reapply(); err != nil {
		if werr := lists.WriteAtomic(path, prev, 0o600); werr != nil {
			return fmt.Errorf("%w (and the list could not be put back: %v)", err, werr)
		}
		return fmt.Errorf("not changed, the firewall refused it: %w", err)
	}
	return nil
}
