package central

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/mendark123/mdshield/internal/alert"
	"github.com/mendark123/mdshield/internal/config"
)

// ProblemKinds are the server problems the panel can e-mail about.
var ProblemKinds = []string{"offline", "firewall", "testing", "conflict", "update"}

// ProblemLabels describe each kind for people.
var ProblemLabels = map[string]string{
	"offline":  "A server goes offline or comes back",
	"firewall": "The firewall of a server is off",
	"testing":  "New rules wait for confirmation (testing mode)",
	"conflict": "Another firewall runs next to MDShield",
	"update":   "An MDShield update failed",
}

// Settings are the panel settings changed in the web interface (Manage >
// Settings). They are kept in data_dir/settings.json, a place the panel
// may write to (its sandbox keeps /etc read-only). Once a section is saved
// there, it replaces that section of central.toml.
type Settings struct {
	Alerts *Alerts
	Backup *Backup
}

// SettingsPath is where the web interface keeps its settings.
func SettingsPath(dataDir string) string { return filepath.Join(dataDir, "settings.json") }

// SMTPSecretPath is where the web interface keeps the SMTP password.
func SMTPSecretPath(dataDir string) string { return filepath.Join(dataDir, "smtp.secret") }

// LoadSettings reads the saved settings; none saved yet is not an error.
func LoadSettings(dataDir string) (Settings, error) {
	var st Settings
	data, err := os.ReadFile(SettingsPath(dataDir))
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	var f settingsFile
	if err := json.Unmarshal(data, &f); err != nil {
		return st, fmt.Errorf("%s: %w", SettingsPath(dataDir), err)
	}
	if a := f.Alerts; a != nil {
		d, err := config.ParseDuration(a.OfflineAfter)
		if err != nil {
			return st, fmt.Errorf("%s: offline_after: %w", SettingsPath(dataDir), err)
		}
		st.Alerts = &Alerts{Email: a.Email, From: a.From, SMTP: a.SMTP, SMTPUser: a.SMTPUser,
			SMTPPasswordFile: a.SMTPPasswordFile, OfflineAfter: config.Duration{Duration: d},
			MaxPerHour: a.MaxPerHour, Notify: a.Notify}
		if st.Alerts.Notify == nil {
			st.Alerts.Notify = []string{}
		}
	}
	if b := f.Backup; b != nil {
		st.Backup = &Backup{Daily: b.Daily, Keep: b.Keep}
	}
	return st, nil
}

// settingsFile is the format of settings.json.
type settingsFile struct {
	Alerts *savedAlerts `json:"alerts,omitempty"`
	Backup *savedBackup `json:"backup,omitempty"`
}

type savedAlerts struct {
	Email            string   `json:"email"`
	From             string   `json:"from"`
	SMTP             string   `json:"smtp"`
	SMTPUser         string   `json:"smtp_user"`
	SMTPPasswordFile string   `json:"smtp_password_file"`
	OfflineAfter     string   `json:"offline_after"`
	MaxPerHour       int      `json:"max_per_hour"`
	Notify           []string `json:"notify"`
}

type savedBackup struct {
	Daily bool `json:"daily"`
	Keep  int  `json:"keep"`
}

// SaveSettings writes the settings.
func SaveSettings(dataDir string, st Settings) error {
	var f settingsFile
	if a := st.Alerts; a != nil {
		f.Alerts = &savedAlerts{a.Email, a.From, a.SMTP, a.SMTPUser, a.SMTPPasswordFile, a.OfflineAfter.String(), a.MaxPerHour, a.Notify}
	}
	if b := st.Backup; b != nil {
		f.Backup = &savedBackup{b.Daily, b.Keep}
	}
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	tmp := SettingsPath(dataDir) + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, SettingsPath(dataDir))
}

// apply puts saved settings over the ones read from central.toml.
func (c *Config) apply(st Settings) {
	if st.Alerts != nil {
		a := *st.Alerts
		a.Sendmail = c.Alerts.Sendmail // not a setting of the web interface
		if a.SMTPPasswordFile == "" {
			a.SMTPPasswordFile = c.Alerts.SMTPPasswordFile
		}
		c.Alerts = a
		c.fromPanel.Alerts = true
	}
	if st.Backup != nil {
		dir := c.Backup.Dir
		c.Backup = *st.Backup
		c.Backup.Dir = dir // not a setting of the web interface
		c.fromPanel.Backup = true
	}
}

// FromPanel reports which sections come from the web interface.
func (c *Config) FromPanel() (alerts, backup bool) {
	return c.fromPanel.Alerts, c.fromPanel.Backup
}

// Check validates the alert settings.
func (a Alerts) Check() error {
	var errs []error
	if a.Email != "" {
		for _, addr := range splitAddrs(a.Email) {
			if _, err := mail.ParseAddress(addr); err != nil {
				errs = append(errs, fmt.Errorf("email: %q is not an e-mail address", addr))
			}
		}
	}
	if a.From != "" {
		if _, err := mail.ParseAddress(a.From); err != nil {
			errs = append(errs, fmt.Errorf("from: %q is not an e-mail address", a.From))
		}
	}
	if err := alert.CheckSMTP(a.SMTP); err != nil {
		errs = append(errs, fmt.Errorf("smtp: %w", err))
	}
	if a.OfflineAfter.Duration < OfflineTime {
		errs = append(errs, fmt.Errorf("offline_after must be at least %s", OfflineTime))
	}
	if a.MaxPerHour < 0 {
		errs = append(errs, errors.New("max_per_hour cannot be negative"))
	}
	for _, k := range a.Notify {
		if !slices.Contains(ProblemKinds, k) {
			errs = append(errs, fmt.Errorf("notify: unknown kind %q (known: offline, firewall, testing, conflict, update)", k))
		}
	}
	return errors.Join(errs...)
}

// Notifies reports whether problems of this kind are e-mailed.
func (a Alerts) Notifies(kind string) bool { return slices.Contains(a.Notify, kind) }

func splitAddrs(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' })
}
