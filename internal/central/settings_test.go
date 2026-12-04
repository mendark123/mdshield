package central

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestLoadConfigAppliesSettings(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "central.toml")
	os.WriteFile(cfgPath, []byte("data_dir = \""+dir+"\"\n[alerts]\nemail = \"file@example.com\"\n[backup]\nkeep = 3\n"), 0o600)
	c, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if a, b := c.FromPanel(); a || b || c.Alerts.Email != "file@example.com" || len(c.Alerts.Notify) != 5 {
		t.Fatalf("file: %+v", c.Alerts)
	}
	a := c.Alerts
	a.Email, a.Notify = "panel@example.com", []string{"offline"}
	SaveSettings(dir, Settings{Alerts: &a})
	c, err = LoadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	fa, fb := c.FromPanel()
	if !fa || fb || c.Alerts.Email != "panel@example.com" || c.Backup.Keep != 3 || c.Alerts.Notifies("update") {
		t.Fatalf("panel: %+v %+v", c.Alerts, c.Backup)
	}
	if c.Alerts.Sendmail != "/usr/sbin/sendmail" {
		t.Fatal("sendmail lost")
	}
}

func TestMonitorNotifyFilter(t *testing.T) {
	a := Alerts{Email: "x@example.com", Notify: []string{"offline"}}
	if !a.Notifies("offline") || a.Notifies("update") {
		t.Fatal("notify")
	}
	if err := (Alerts{OfflineAfter: DefaultConfig().Alerts.OfflineAfter, Notify: []string{"nope"}}).Check(); err == nil {
		t.Fatal("unknown kind accepted")
	}
	if err := (Alerts{OfflineAfter: DefaultConfig().Alerts.OfflineAfter, Email: "not an address"}).Check(); err == nil {
		t.Fatal("bad address accepted")
	}
}

func TestSettingsPage(t *testing.T) {
	s, webURL, _ := setupPanel(t)
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get := func(path string) string {
		resp, err := c.Get(webURL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	csrfRe := regexp.MustCompile(`name="csrf" value="([^"]+)"`)
	post := func(form url.Values) string {
		form.Set("csrf", csrfRe.FindStringSubmatch(get("/settings"))[1])
		resp, err := c.PostForm(webURL+"/settings", form)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.Header.Get("Location") + string(b)
	}
	resp, _ := c.PostForm(webURL+"/login", url.Values{"user": {"admin"}, "password": {"correct horse battery"}})
	resp.Body.Close()

	page := get("/settings")
	if !strings.Contains(page, `name="notify_offline" checked`) || !strings.Contains(page, "Now read from central.toml") {
		t.Fatalf("page: %s", page[:min(len(page), 600)])
	}
	base := url.Values{"op": {"save"}, "email": {"me@example.com"}, "from": {""}, "smtp": {"smtps://mail.example.com:465"},
		"smtp_user": {"me"}, "password": {"s3cret"}, "offline_after": {"5m"}, "max_per_hour": {"10"},
		"notify_offline": {"on"}, "notify_update": {"on"}, "keep": {"7"}}
	// invalid values: nothing saved, values kept in the form
	bad := url.Values{}
	for k, v := range base {
		bad[k] = v
	}
	bad.Set("offline_after", "10s")
	bad.Set("smtp", "http://x")
	out := post(bad)
	if !strings.Contains(out, "Not saved") || !strings.Contains(out, "offline_after must be at least") || !strings.Contains(out, `value="me@example.com"`) {
		t.Fatalf("bad: %s", out[:min(len(out), 1500)])
	}
	if _, err := os.Stat(SettingsPath(s.cfg.DataDir)); err == nil {
		t.Fatal("saved despite errors")
	}
	if out := post(base); !strings.HasPrefix(out, "/settings") {
		t.Fatalf("save: %s", out[:min(len(out), 800)])
	}
	cur := s.conf()
	if cur.Alerts.Email != "me@example.com" || cur.Alerts.OfflineAfter.Duration != 5*time.Minute || cur.Backup.Daily ||
		cur.Backup.Keep != 7 || strings.Join(cur.Alerts.Notify, ",") != "offline,update" {
		t.Fatalf("applied: %+v %+v", cur.Alerts, cur.Backup)
	}
	if pw, _ := os.ReadFile(SMTPSecretPath(s.cfg.DataDir)); string(pw) != "s3cret\n" || cur.Alerts.SMTPPasswordFile != SMTPSecretPath(s.cfg.DataDir) {
		t.Fatal("password not stored")
	}
	page = get("/settings")
	if !strings.Contains(page, ">stored<") || strings.Contains(page, "s3cret") || !strings.Contains(page, "Saved by the panel") {
		t.Fatal("page after save")
	}
	// saved again without a password: the stored one stays
	base.Del("password")
	post(base)
	if s.conf().Alerts.SMTPPasswordFile != SMTPSecretPath(s.cfg.DataDir) {
		t.Fatal("password file lost")
	}
	// a viewer cannot save
	jar2, _ := cookiejar.New(nil)
	c2 := &http.Client{Jar: jar2, Transport: c.Transport, CheckRedirect: c.CheckRedirect}
	resp, _ = c2.PostForm(webURL+"/login", url.Values{"user": {"watch"}, "password": {"correct horse battery"}})
	resp.Body.Close()
	r2, _ := c2.Get(webURL + "/settings")
	b2, _ := io.ReadAll(r2.Body)
	r2.Body.Close()
	m := csrfRe.FindStringSubmatch(string(b2))
	form := url.Values{"op": {"save"}, "email": {"evil@example.com"}, "offline_after": {"5m"}, "max_per_hour": {"1"}, "keep": {"1"}, "csrf": {m[1]}}
	r3, _ := c2.PostForm(webURL+"/settings", form)
	r3.Body.Close()
	if s.conf().Alerts.Email != "me@example.com" {
		t.Fatal("viewer changed settings")
	}
}
