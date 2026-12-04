package central

import (
	"path/filepath"

	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/mendark123/mdshield/internal/config"
	"github.com/mendark123/mdshield/internal/toml"
)

// DefaultConfigPath is the panel's configuration file.
const DefaultConfigPath = "/etc/mdshield-central/central.toml"

// Config is /etc/mdshield-central/central.toml.
type Config struct {
	Listen         string          `toml:"listen"`       // web interface
	AllowFrom      []string        `toml:"allow_from"`   // who may open the web interface
	AgentListen    string          `toml:"agent_listen"` // where servers connect
	PublicURL      string          `toml:"public_url"`   // agent address shown in join commands
	CertFile       string          `toml:"cert_file"`    // web interface certificate (optional)
	KeyFile        string          `toml:"key_file"`
	SessionTimeout config.Duration `toml:"session_timeout"`
	DataDir        string          `toml:"data_dir"`
	Users          string          `toml:"users"`
	Alerts         Alerts          `toml:"alerts"`
	Backup         Backup          `toml:"backup"`

	path      string // the file it was read from
	fromPanel struct{ Alerts, Backup bool }
}

// Path is the configuration file the settings came from.
func (c *Config) Path() string { return c.path }

// Alerts are e-mails about the servers, sent by the panel.
type Alerts struct {
	Email            string          `toml:"email"`
	From             string          `toml:"from"`
	SMTP             string          `toml:"smtp"`
	SMTPUser         string          `toml:"smtp_user"`
	SMTPPasswordFile string          `toml:"smtp_password_file"`
	Sendmail         string          `toml:"sendmail"`
	OfflineAfter     config.Duration `toml:"offline_after"` // no contact for this long: offline
	MaxPerHour       int             `toml:"max_per_hour"`
	Notify           []string        `toml:"notify"` // problem kinds that are e-mailed
}

// Backup configures the panel's automatic backups.
type Backup struct {
	Daily bool   `toml:"daily"`
	Keep  int    `toml:"keep"`
	Dir   string `toml:"dir"`
}

// DefaultConfig is used for settings missing from the file.
func DefaultConfig() *Config {
	return &Config{
		Listen:         "0.0.0.0:8444",
		AllowFrom:      []string{},
		AgentListen:    "0.0.0.0:8445",
		SessionTimeout: config.Duration{Duration: 30 * time.Minute},
		DataDir:        "/var/lib/mdshield-central",
		Users:          "/etc/mdshield-central/users.toml",
		Alerts: Alerts{SMTPPasswordFile: "/etc/mdshield-central/smtp.secret", Sendmail: "/usr/sbin/sendmail",
			OfflineAfter: config.Duration{Duration: 3 * time.Minute}, MaxPerHour: 20,
			Notify: append([]string(nil), ProblemKinds...)},
		Backup: Backup{Daily: true, Keep: 14},
	}
}

// LoadConfig reads the panel configuration (a missing file means defaults).
func LoadConfig(path string) (*Config, error) {
	c := DefaultConfig()
	c.path = path
	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	if err == nil {
		if err := toml.Unmarshal(data, c); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	}
	for _, a := range []struct{ name, v string }{{"listen", c.Listen}, {"agent_listen", c.AgentListen}} {
		if _, _, err := net.SplitHostPort(a.v); err != nil {
			return nil, fmt.Errorf("%s: %s must be address:port", path, a.name)
		}
	}
	if c.PublicURL != "" {
		if u, err := url.Parse(c.PublicURL); err != nil || u.Scheme != "https" || u.Host == "" {
			return nil, fmt.Errorf("%s: public_url must look like https://panel.example.com:8445", path)
		}
	}
	if (c.CertFile == "") != (c.KeyFile == "") {
		return nil, fmt.Errorf("%s: set both cert_file and key_file, or neither", path)
	}
	if err := c.Alerts.Check(); err != nil {
		return nil, fmt.Errorf("%s: [alerts] %w", path, err)
	}
	if c.Backup.Keep < 1 {
		return nil, fmt.Errorf("%s: backup.keep must be at least 1", path)
	}
	if c.Backup.Dir == "" {
		c.Backup.Dir = filepath.Join(c.DataDir, "backups")
	}
	// settings saved in the web interface replace their sections
	st, err := LoadSettings(c.DataDir)
	if err != nil {
		return nil, err
	}
	c.apply(st)
	if c.SessionTimeout.Duration < time.Minute {
		return nil, fmt.Errorf("%s: session_timeout must be at least 1m", path)
	}
	return c, nil
}

// AgentURL is the address servers use, for join commands. Without
// public_url it is guessed from the host the browser used.
func (c *Config) AgentURL(browserHost string) string {
	if c.PublicURL != "" {
		return strings.TrimRight(c.PublicURL, "/")
	}
	_, port, _ := net.SplitHostPort(c.AgentListen)
	host := browserHost
	if h, _, err := net.SplitHostPort(browserHost); err == nil {
		host = h
	}
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	return "https://" + host + ":" + port
}
