package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/mendark123/mdshield/etc"
	"github.com/mendark123/mdshield/internal/central"
	"github.com/mendark123/mdshield/internal/cfgform"
	"github.com/mendark123/mdshield/internal/config"
	"github.com/mendark123/mdshield/internal/history"
)

// cmdConfigUpdate adds the settings a new version brought to the existing
// configuration files, each with its explanation. Values already set are
// never changed. The package runs it after every upgrade.
func cmdConfigUpdate(cfgPath string, args []string) error {
	fs := flag.NewFlagSet("config-update", flag.ContinueOnError)
	dry := fs.Bool("dry-run", false, "show what would be added, change nothing")
	quiet := fs.Bool("quiet", false, "print only what was added")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var errs []error
	n, err := mergeFile(cfgPath, etc.MDShield, *dry, *quiet, func(text string) error {
		_, err := config.Parse([]byte(text))
		return err
	}, func(path string) *history.Store {
		c, err := config.Load(path)
		if err != nil {
			return nil
		}
		return &history.Store{Dir: filepath.Join(c.Paths.StateDir, "history")}
	}, "config")
	errs = append(errs, err)
	total := n
	if _, err := os.Stat(central.DefaultConfigPath); err == nil {
		n, err := mergeFile(central.DefaultConfigPath, etc.Central, *dry, *quiet, func(text string) error {
			tmp, err := os.CreateTemp("", "central-*.toml")
			if err != nil {
				return err
			}
			defer os.Remove(tmp.Name())
			tmp.WriteString(text)
			tmp.Close()
			_, err = central.LoadConfig(tmp.Name())
			return err
		}, nil, "")
		errs = append(errs, err)
		total += n
	}
	if total == 0 && !*quiet {
		fmt.Println("The configuration files already have every setting of this version.")
	}
	return errors.Join(errs...)
}

func mergeFile(path, defaults string, dry, quiet bool, check func(string) error,
	store func(string) *history.Store, key string) (int, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	cur := string(b)
	fixed, fixes := cfgform.FixComments(cur)
	out, added, err := cfgform.Merge(fixed, defaults)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", path, err)
	}
	if len(added) == 0 && len(fixes) == 0 {
		return 0, nil
	}
	if err := check(out); err != nil {
		return 0, fmt.Errorf("%s: the new settings would not pass the check, nothing changed: %w", path, err)
	}
	verb := "added"
	if dry {
		verb = "would add"
	}
	if len(added) > 0 {
		fmt.Printf("%s: %s %d new %s (with the default value, so nothing behaves differently):\n", path, verb, len(added), plural(len(added), "setting", "settings"))
		for _, a := range added {
			fmt.Println("  " + a)
		}
	}
	if len(fixes) > 0 {
		verb = "comments fixed"
		if dry {
			verb = "comments to fix"
		}
		fmt.Printf("%s: %s: %s\n", path, verb, strings.Join(fixes, "; "))
	}
	if dry {
		return len(added) + len(fixes), nil
	}
	if err := writeLike(path, out); err != nil {
		return 0, err
	}
	if store != nil && key != "" {
		if st := store(path); st != nil {
			st.Record(key, cur, "server", "before the update of the configuration")
			st.Record(key, out, "mdshield", "new settings added or comments fixed after an upgrade")
		}
	}
	return len(added) + len(fixes), nil
}

// writeLike replaces path with text, keeping its mode and owner.
func writeLike(path, text string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".config-update-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(text); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	tmp.Close()
	if err := os.Chmod(tmp.Name(), info.Mode().Perm()); err != nil {
		return err
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		if err := os.Chown(tmp.Name(), int(st.Uid), int(st.Gid)); err != nil {
			return err
		}
	}
	return os.Rename(tmp.Name(), path)
}
