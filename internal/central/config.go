package central

import (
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
	}
}

// LoadConfig reads the panel configuration (a missing file means defaults).
func LoadConfig(path string) (*Config, error) {
	c := DefaultConfig()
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
