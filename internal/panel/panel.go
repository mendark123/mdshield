// Package panel detects the hosting control panel installed on the server,
// so panel-specific rules (log paths, login pages) are enabled automatically.
package panel

import "os"

// markers maps panel names to files whose presence identifies the panel.
// Order matters: the first match wins.
var markers = []struct {
	Name  string
	Paths []string
}{
	{"cpanel", []string{"/usr/local/cpanel/version"}},
	{"directadmin", []string{"/usr/local/directadmin/directadmin"}},
	{"plesk", []string{"/usr/local/psa/version"}},
	{"cyberpanel", []string{"/usr/local/CyberCP/CyberCP/settings.py"}},
	{"cwp", []string{"/usr/local/cwpsrv"}},
	{"interworx", []string{"/usr/local/interworx/iworx.ini"}},
	{"hestia", []string{"/usr/local/hestia/bin"}},
	{"webuzo", []string{"/usr/local/webuzo/universal.php", "/usr/local/webuzo/cli.php"}},
	{"aapanel", []string{"/www/server/panel/class/common.py", "/www/server/panel/BT-Panel"}},
	{"ispconfig", []string{"/usr/local/ispconfig/server/server.php"}},
	{"cloudpanel", []string{"/usr/local/bin/clpctl", "/home/clp/htdocs/app"}},
}

// Root allows tests to point detection at a fake filesystem.
var Root = ""

// Detect returns the configured panel, or auto-detects it when configured is
// "auto". It returns "" when no panel is present.
func Detect(configured string) string {
	switch configured {
	case "none":
		return ""
	case "", "auto":
	default:
		return configured
	}
	for _, m := range markers {
		for _, p := range m.Paths {
			if _, err := os.Stat(Root + p); err == nil {
				return m.Name
			}
		}
	}
	return ""
}

// Names lists the supported panels.
func Names() []string {
	out := make([]string, len(markers))
	for i, m := range markers {
		out[i] = m.Name
	}
	return out
}
