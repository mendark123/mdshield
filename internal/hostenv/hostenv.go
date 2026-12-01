// Package hostenv detects host features MDShield adapts to: container
// engines (Docker, Podman) and SELinux.
package hostenv

import (
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/mendark123/mdshield/internal/config"
)

// Root allows tests to use a fake filesystem.
var Root = ""

var containerSockets = []string{"/run/docker.sock", "/var/run/docker.sock", "/run/podman/podman.sock"}

// Docker reports whether container forwarding rules should be active and why.
func Docker(c *config.Config) (bool, string) {
	switch c.Docker.Mode {
	case "on":
		return true, "enabled (docker.mode = on)"
	case "off":
		return false, "disabled (docker.mode = off)"
	}
	for _, s := range containerSockets {
		if _, err := os.Stat(Root + s); err == nil {
			return true, "detected " + s
		}
	}
	if ifs, err := net.Interfaces(); err == nil {
		for _, i := range ifs {
			for _, pat := range c.Docker.Interfaces {
				if ok, _ := filepath.Match(pat, i.Name); ok {
					return true, "detected interface " + i.Name
				}
			}
		}
	}
	return false, "not detected"
}

// SELinuxMode returns "enforcing", "permissive" or "disabled".
func SELinuxMode() string {
	data, err := os.ReadFile(Root + "/sys/fs/selinux/enforce")
	if err != nil {
		return "disabled"
	}
	if strings.TrimSpace(string(data)) == "1" {
		return "enforcing"
	}
	return "permissive"
}

// SELinuxModule reports whether the optional mdshield policy module is installed.
func SELinuxModule() bool {
	m, _ := filepath.Glob(Root + "/var/lib/selinux/*/active/modules/*/mdshield")
	return len(m) > 0
}

// SELinuxSummary is a one-line description for status output.
func SELinuxSummary() string {
	mode := SELinuxMode()
	if mode == "disabled" {
		return "disabled"
	}
	if SELinuxModule() {
		return mode + ", mdshield policy module installed (daemon confined as mdshield_t)"
	}
	return mode + ", no mdshield module (daemon runs as unconfined_service_t)"
}
