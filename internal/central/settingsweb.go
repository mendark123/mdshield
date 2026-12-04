package central

import (
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/mendark123/mdshield/internal/config"
	"github.com/mendark123/mdshield/internal/lists"
	"github.com/mendark123/mdshield/internal/webauth"
)

// conf is a copy of the configuration with the current settings.
func (s *Server) conf() *Config {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	c := *s.cfg
	c.Alerts.Notify = slices.Clone(s.cfg.Alerts.Notify)
	return &c
}

type kindRow struct {
	Kind, Label string
	On          bool
}

type settingsData struct {
	Alerts      Alerts
	Backup      Backup
	Offline     string // as typed
	Kinds       []kindRow
	HasPassword bool
	ConfigPath  string
	FromAlerts  bool
	FromBackup  bool
	Saved       string // where the settings are kept
	MinOffline  string
}

func (s *Server) settingsData(a Alerts, b Backup, offline string) settingsData {
	c := s.conf()
	d := settingsData{Alerts: a, Backup: b, Offline: offline, ConfigPath: c.path, Saved: SettingsPath(c.DataDir),
		MinOffline: config.Duration{Duration: OfflineTime}.String()}
	d.FromAlerts, d.FromBackup = c.FromPanel()
	if data, err := os.ReadFile(a.SMTPPasswordFile); err == nil && strings.TrimSpace(string(data)) != "" {
		d.HasPassword = true
	}
	for _, k := range ProblemKinds {
		d.Kinds = append(d.Kinds, kindRow{k, ProblemLabels[k], a.Notifies(k)})
	}
	return d
}

func (s *Server) settingsPage(w http.ResponseWriter, r *http.Request, sess *webauth.Session) {
	c := s.conf()
	s.view(w, sess, "settings", "settings", "Settings", s.settingsData(c.Alerts, c.Backup, c.Alerts.OfflineAfter.String()), "")
}

func (s *Server) settingsPost(w http.ResponseWriter, r *http.Request, sess *webauth.Session) {
	if r.PostFormValue("op") == "test" {
		a := s.conf().Alerts
		if a.Email == "" {
			s.flash(sess, false, "Set an e-mail address and save first.")
		} else if err := PanelMailer(a).Send("central: test alert", "This is a test alert from the MDShield central panel.\nIf you can read it, panel alerts work.\n"); err != nil {
			s.flash(sess, false, "The test e-mail was not sent: %s", err.Error())
		} else {
			s.hub.Log("INFO", "test alert sent", map[string]string{"user": sess.User, "to": a.Email})
			s.flash(sess, true, "Test e-mail sent to %s. Check the mailbox (and the spam folder).", a.Email)
		}
		http.Redirect(w, r, "/settings", http.StatusSeeOther)
		return
	}
	cur := s.conf()
	a := cur.Alerts
	a.Email = strings.TrimSpace(r.PostFormValue("email"))
	a.From = strings.TrimSpace(r.PostFormValue("from"))
	a.SMTP = strings.TrimSpace(r.PostFormValue("smtp"))
	a.SMTPUser = strings.TrimSpace(r.PostFormValue("smtp_user"))
	a.Notify = nil
	for _, k := range ProblemKinds {
		if r.PostFormValue("notify_"+k) == "on" {
			a.Notify = append(a.Notify, k)
		}
	}
	if a.Notify == nil {
		a.Notify = []string{} // none chosen: an explicit empty list
	}
	b := cur.Backup
	b.Daily = r.PostFormValue("daily") == "on"
	offline := strings.TrimSpace(r.PostFormValue("offline_after"))
	var problems []string
	if d, err := config.ParseDuration(offline); err != nil {
		problems = append(problems, "Offline after: use a duration such as 3m, 10m or 1h.")
	} else {
		a.OfflineAfter = config.Duration{Duration: d}
	}
	if n, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue("max_per_hour"))); err != nil {
		problems = append(problems, "E-mails per hour: a whole number (0 = no limit).")
	} else {
		a.MaxPerHour = n
	}
	if n, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue("keep"))); err != nil || n < 1 {
		problems = append(problems, "Backups to keep: a whole number, at least 1.")
	} else {
		b.Keep = n
	}
	if len(problems) == 0 {
		if err := a.Check(); err != nil {
			problems = append(problems, strings.Split(err.Error(), "\n")...)
		}
	}
	if len(problems) > 0 {
		s.view(w, sess, "settings", "settings", "Settings", s.settingsData(a, b, offline),
			"Not saved:\n"+strings.Join(problems, "\n"))
		return
	}
	// a new password goes into the panel's own data directory
	if pw := r.PostFormValue("password"); pw != "" {
		path := SMTPSecretPath(cur.DataDir)
		if err := lists.WriteAtomic(path, []byte(pw+"\n"), 0o600); err != nil {
			s.view(w, sess, "settings", "settings", "Settings", s.settingsData(a, b, offline), "Not saved: "+err.Error())
			return
		}
		a.SMTPPasswordFile = path
	}
	saveA, saveB := a, b
	saveA.Sendmail, saveB.Dir = "", ""
	if err := SaveSettings(cur.DataDir, Settings{Alerts: &saveA, Backup: &saveB}); err != nil {
		s.view(w, sess, "settings", "settings", "Settings", s.settingsData(a, b, offline), "Not saved: "+err.Error())
		return
	}
	s.cfgMu.Lock()
	s.cfg.apply(Settings{Alerts: &saveA, Backup: &saveB})
	s.cfgMu.Unlock()
	s.hub.Log("INFO", "panel settings changed", map[string]string{"user": sess.User,
		"email": orDash(a.Email), "notify": strings.Join(a.Notify, ","), "daily_backup": strconv.FormatBool(b.Daily)})
	msg := "Settings saved. They apply now."
	if a.Email != "" {
		msg += " Send a test e-mail to check the delivery."
	}
	s.flash(sess, true, "%s", msg)
	http.Redirect(w, r, "/settings", http.StatusSeeOther)
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
