// Package weblogs finds the access logs of the websites on the server, for
// rules that read them (files = ["%WEBLOGS%"]).
//
// Every hosting panel keeps them somewhere else, and several put nginx in
// front of Apache: then each request is written twice, once by nginx and
// once by Apache, and reading both would count every attempt twice. So for
// each panel one set of logs is chosen: the one written by the server that
// talks to the visitor (it always has the visitor's address).
package weblogs

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Macro is the entry of a rule's files replaced by the access logs.
const Macro = "%WEBLOGS%"

// MaxFiles caps how many logs are followed (one reader each).
const MaxFiles = 5000

// Root lets tests point the search at a fake filesystem.
var Root = ""

// Choice is the set of logs used on this server.
type Choice struct {
	Panel  string   // detected panel, "" for none
	Server string   // which web server writes them, e.g. "nginx (in front of Apache)"
	Globs  []string // the patterns searched
	Files  []string // the logs found
	Custom bool     // set by weblogs.files in mdshield.toml
}

// rotated or not access logs: compressed or numbered copies, error logs,
// byte counters and FTP logs that share the directory.
var skipRe = regexp.MustCompile(`(?i)(\.(gz|bz2|xz|zst|zip|bkup|bak|offset|old|pos|\d+)$|-\d{8}$|` +
	`(^|[._-])error([._-]|$)|error_log$|\.err$|-bytes_log$|\.bytes$|ftp_log$|^ftpxferlog)`)

type group struct {
	server string
	globs  []string
}

func exists(p string) bool { _, err := os.Stat(Root + p); return err == nil }

// Running reports whether a process with this name runs (from /proc).
var Running = func(name string) bool {
	dirs, _ := filepath.Glob("/proc/[0-9]*/comm")
	for _, d := range dirs {
		if b, err := os.ReadFile(d); err == nil && strings.TrimSpace(string(b)) == name {
			return true
		}
	}
	return false
}

func expand(globs []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, g := range globs {
		ms, _ := filepath.Glob(Root + g)
		sort.Strings(ms)
		for _, m := range ms {
			name := filepath.Base(m)
			if seen[m] || skipRe.MatchString(name) {
				continue
			}
			if st, err := os.Stat(m); err != nil || !st.Mode().IsRegular() {
				continue
			}
			seen[m] = true
			out = append(out, strings.TrimPrefix(m, Root))
			if len(out) >= MaxFiles {
				return out
			}
		}
	}
	return out
}

// first returns the first group that has logs (or the first group, with
// none found).
func first(gs []group) (group, []string) {
	for _, g := range gs {
		if fs := expand(g.globs); len(fs) > 0 {
			return g, fs
		}
	}
	return gs[0], nil
}

// daWebserver reads DirectAdmin's CustomBuild choice (webserver=...).
func daWebserver() string {
	f, err := os.Open(Root + "/usr/local/directadmin/custombuild/options.conf")
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(strings.TrimSpace(sc.Text()), "webserver="); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

var (
	nginxDomains  = group{"nginx", []string{"/var/log/nginx/domains/*.log"}}
	httpdDomains  = group{"Apache", []string{"/var/log/httpd/domains/*.log", "/var/log/apache2/domains/*.log"}}
	apacheDomlogs = group{"Apache", []string{"/usr/local/apache/domlogs/*", "/usr/local/apache/domlogs/*/*"}}
)

// Find returns the access logs for the panel; override (weblogs.files in
// mdshield.toml) replaces the automatic choice.
func Find(panel string, override []string) Choice {
	c := Choice{Panel: panel}
	if len(override) > 0 {
		c.Server, c.Custom, c.Globs = "set in mdshield.toml (weblogs.files)", true, override
		c.Files = expand(override)
		return c
	}
	var gs []group
	switch panel {
	case "cpanel":
		// Apache writes the visitor's address also behind ea-nginx
		// (cPanel sets mod_remoteip up for it).
		gs = []group{apacheDomlogs}
	case "directadmin":
		switch daWebserver() {
		case "nginx", "nginx_apache":
			gs = []group{{"nginx (CustomBuild webserver=" + daWebserver() + ")", nginxDomains.globs}, httpdDomains}
		default:
			gs = []group{httpdDomains, nginxDomains}
		}
	case "plesk":
		return plesk(c)
	case "cyberpanel":
		gs = []group{{"OpenLiteSpeed", []string{"/home/*/logs/*.access_log"}}}
	case "cwp":
		gs = []group{{"Apache", []string{"/usr/local/apache/domlogs/*.log"}}, {"nginx", []string{"/var/log/nginx/*access*"}}}
	case "interworx":
		gs = []group{{"Apache", []string{"/home/*/var/*/logs/transfer.log"}}}
	case "hestia":
		gs = []group{{"nginx (in front of Apache, or alone)", nginxDomains.globs}, httpdDomains}
	case "webuzo":
		// With nginx (or OpenResty) in front, Apache sees only 127.0.0.1:
		// the front's per-domain logs are the ones with the visitor.
		nginx := group{"nginx (in front of Apache, or alone)", []string{"/usr/local/apps/nginx/var/log/*.log", "/usr/local/apps/nginx/var/logs/*access*"}}
		openresty := group{"OpenResty (in front of Apache, or alone)", []string{"/usr/local/apps/openresty/var/log/*.log", "/usr/local/apps/openresty/var/logs/*access*"}}
		if Running("nginx") {
			gs = append(gs, nginx)
		}
		if Running("openresty") {
			gs = append(gs, openresty)
		}
		gs = append(gs,
			group{"Apache", []string{"/usr/local/apps/apache2/logs/*.log"}},
			group{"lighttpd", []string{"/usr/local/apps/lighttpd/var/logs/*access*", "/usr/local/apps/lighttpd/var/log/*.log"}},
			group{"LiteSpeed", []string{"/usr/local/lsws/logs/access.log"}},
		)
	case "aapanel":
		gs = []group{{"nginx or Apache", []string{"/www/wwwlogs/*.log"}}}
	case "ispconfig":
		gs = []group{{"Apache or nginx", []string{"/var/log/ispconfig/httpd/*/access.log"}}}
	case "cloudpanel":
		gs = []group{{"nginx", []string{"/home/*/logs/nginx/access.log"}}}
	default:
		// no panel: nginx first, as it is in front when both run
		gs = []group{
			{"nginx", []string{"/var/log/nginx/*access*", "/var/log/nginx/*/*access*"}},
			{"Apache", []string{"/var/log/httpd/*access_log", "/var/log/httpd/*access.log", "/var/log/apache2/*access.log",
				"/var/log/httpd/*/*access_log", "/var/log/httpd/*/*access.log"}},
			{"LiteSpeed", []string{"/usr/local/lsws/logs/access.log"}},
		}
	}
	g, fs := first(gs)
	c.Server, c.Globs, c.Files = g.server, g.globs, fs
	return c
}

// plesk keeps each site's logs in its own directory: nginx (in front by
// default) writes proxy_access*_log, Apache access*_log. Per site, the
// nginx logs win when they exist.
func plesk(c Choice) Choice {
	c.Globs = []string{"/var/www/vhosts/system/*/logs/proxy_access*log", "/var/www/vhosts/system/*/logs/access*log"}
	dirs, _ := filepath.Glob(Root + "/var/www/vhosts/system/*/logs")
	sort.Strings(dirs)
	nginx, apache := 0, 0
	for _, d := range dirs {
		d = strings.TrimPrefix(d, Root)
		fs := expand([]string{d + "/proxy_access_log", d + "/proxy_access_ssl_log"})
		if len(fs) > 0 {
			nginx++
		} else {
			fs = expand([]string{d + "/access_log", d + "/access_ssl_log"})
			if len(fs) > 0 {
				apache++
			}
		}
		for _, f := range fs {
			if len(c.Files) < MaxFiles {
				c.Files = append(c.Files, f)
			}
		}
	}
	switch {
	case nginx > 0 && apache > 0:
		c.Server = "nginx where it is in front, Apache for the other sites"
	case apache > 0:
		c.Server = "Apache"
	default:
		c.Server = "nginx (in front of Apache)"
	}
	return c
}
