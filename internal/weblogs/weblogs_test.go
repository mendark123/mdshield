package weblogs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func touch(t *testing.T, root string, paths ...string) {
	t.Helper()
	for _, p := range paths {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(p, "/") {
			continue
		}
		if err := os.WriteFile(full, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func find(t *testing.T, panel string, override []string, files ...string) Choice {
	t.Helper()
	Root = t.TempDir()
	defer func() { Root = "" }()
	touch(t, Root, files...)
	return Find(panel, override)
}

func names(c Choice) string { return strings.Join(c.Files, " ") }

func TestCPanel(t *testing.T) {
	c := find(t, "cpanel", nil,
		"/usr/local/apache/domlogs/example.com",
		"/usr/local/apache/domlogs/example.com-ssl_log",
		"/usr/local/apache/domlogs/example.com-bytes_log",
		"/usr/local/apache/domlogs/ftp.example.com-ftp_log",
		"/usr/local/apache/domlogs/ftpxferlog",
		"/usr/local/apache/domlogs/example.com-ssl_log.offset",
		"/usr/local/apache/domlogs/bob/shop.ro",
		"/usr/local/apache/domlogs/bob/shop.ro-ssl_log",
		"/usr/local/apache/domlogs/bob/shop.ro.gz",
		"/usr/local/apache/domlogs/terror-error.ro", // an "error" word inside a name is skipped
	)
	want := "/usr/local/apache/domlogs/example.com /usr/local/apache/domlogs/example.com-ssl_log " +
		"/usr/local/apache/domlogs/bob/shop.ro /usr/local/apache/domlogs/bob/shop.ro-ssl_log"
	if got := names(c); got != want {
		t.Fatalf("cpanel:\n got %s\nwant %s", got, want)
	}
}

func TestDirectAdminFollowsCustomBuild(t *testing.T) {
	logs := []string{"/var/log/httpd/domains/a.ro.log", "/var/log/httpd/domains/a.ro.error.log",
		"/var/log/httpd/domains/a.ro.bytes", "/var/log/nginx/domains/a.ro.log", "/var/log/nginx/domains/a.ro.error.log"}
	c := find(t, "directadmin", nil, logs...)
	if names(c) != "/var/log/httpd/domains/a.ro.log" {
		t.Fatalf("apache: %s", names(c))
	}
	Root = t.TempDir()
	touch(t, Root, logs...)
	os.MkdirAll(filepath.Join(Root, "/usr/local/directadmin/custombuild"), 0o755)
	os.WriteFile(filepath.Join(Root, "/usr/local/directadmin/custombuild/options.conf"), []byte("php1_release=8.3\nwebserver=nginx_apache\n"), 0o644)
	c = Find("directadmin", nil)
	Root = ""
	if names(c) != "/var/log/nginx/domains/a.ro.log" || !strings.Contains(c.Server, "nginx_apache") {
		t.Fatalf("nginx_apache: %s (%s)", names(c), c.Server)
	}
}

func TestPleskPerSite(t *testing.T) {
	c := find(t, "plesk", nil,
		"/var/www/vhosts/system/a.ro/logs/access_log",
		"/var/www/vhosts/system/a.ro/logs/access_ssl_log",
		"/var/www/vhosts/system/a.ro/logs/proxy_access_log",
		"/var/www/vhosts/system/a.ro/logs/proxy_access_ssl_log",
		"/var/www/vhosts/system/a.ro/logs/error_log",
		"/var/www/vhosts/system/b.ro/logs/access_ssl_log", // no nginx in front of this one
	)
	want := "/var/www/vhosts/system/a.ro/logs/proxy_access_log /var/www/vhosts/system/a.ro/logs/proxy_access_ssl_log " +
		"/var/www/vhosts/system/b.ro/logs/access_ssl_log"
	if names(c) != want || !strings.Contains(c.Server, "both") && !strings.Contains(c.Server, "where it is in front") {
		t.Fatalf("plesk: %s (%s)", names(c), c.Server)
	}
}

func TestHestiaPrefersNginx(t *testing.T) {
	c := find(t, "hestia", nil, "/var/log/httpd/domains/a.ro.log", "/var/log/nginx/domains/a.ro.log", "/var/log/nginx/domains/a.ro.error.log")
	if names(c) != "/var/log/nginx/domains/a.ro.log" {
		t.Fatalf("hestia: %s", names(c))
	}
	c = find(t, "hestia", nil, "/var/log/httpd/domains/a.ro.log")
	if names(c) != "/var/log/httpd/domains/a.ro.log" {
		t.Fatalf("hestia without nginx: %s", names(c))
	}
}

func TestOtherPanels(t *testing.T) {
	old := Running
	defer func() { Running = old }()
	Running = func(string) bool { return false }
	for _, tc := range []struct{ panel, file string }{
		{"cyberpanel", "/home/a.ro/logs/a.ro.access_log"},
		{"interworx", "/home/bob/var/a.ro/logs/transfer.log"},
		{"webuzo", "/usr/local/apps/apache2/logs/a.ro.log"}, // nginx not running
		{"aapanel", "/www/wwwlogs/a.ro.log"},
		{"ispconfig", "/var/log/ispconfig/httpd/a.ro/access.log"},
		{"cloudpanel", "/home/bob/logs/nginx/access.log"},
		{"cwp", "/usr/local/apache/domlogs/a.ro.log"},
		{"", "/var/log/nginx/access.log"},
	} {
		c := find(t, tc.panel, nil, tc.file, filepath.Dir(tc.file)+"/a.ro.error.log")
		if names(c) != tc.file {
			t.Errorf("%q: %s", tc.panel, names(c))
		}
	}
	// no panel, nginx and Apache both present: nginx is in front
	c := find(t, "", nil, "/var/log/nginx/access.log", "/var/log/httpd/access_log", "/var/log/nginx/access.log.1")
	if names(c) != "/var/log/nginx/access.log" {
		t.Fatalf("no panel: %s", names(c))
	}
}

func TestOverride(t *testing.T) {
	c := find(t, "cpanel", []string{"/srv/logs/*.log"}, "/srv/logs/x.log", "/usr/local/apache/domlogs/a.ro")
	if !c.Custom || names(c) != "/srv/logs/x.log" {
		t.Fatalf("override: %+v", c)
	}
}

func TestWebuzoNginxInFront(t *testing.T) {
	files := []string{
		"/usr/local/apps/apache2/logs/a.ro.log", "/usr/local/apps/apache2/logs/a.ro.err",
		"/usr/local/apps/nginx/var/log/a.ro.log", "/usr/local/apps/nginx/var/log/b.ro.log",
		"/usr/local/apps/nginx/var/log/error.log",
		"/usr/local/apps/nginx/var/log/a.ro.log-backup-2026-12-20-1797719598",
	}
	old := Running
	defer func() { Running = old }()
	Running = func(n string) bool { return n == "nginx" }
	c := find(t, "webuzo", nil, files...)
	if names(c) != "/usr/local/apps/nginx/var/log/a.ro.log /usr/local/apps/nginx/var/log/b.ro.log" || !strings.HasPrefix(c.Server, "nginx") {
		t.Fatalf("nginx in front: %s (%s)", names(c), c.Server)
	}
	// nginx stopped (old logs left behind): Apache alone
	Running = func(string) bool { return false }
	c = find(t, "webuzo", nil, files...)
	if names(c) != "/usr/local/apps/apache2/logs/a.ro.log" {
		t.Fatalf("apache alone: %s", names(c))
	}
}
