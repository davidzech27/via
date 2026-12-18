package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
)

// AccessConfig identifies the Cloudflare Access application that protects the domain.
type AccessConfig struct {
	Team string `json:"team"` // "myteam" or "myteam.cloudflareaccess.com"
	Aud  string `json:"aud"`  // Application Audience (AUD) tag
}

type Config struct {
	Domain   string        `json:"domain"`
	Local    bool          `json:"local,omitempty"`  // no tunnel; only <name>.localhost
	Port     int           `json:"port"`             // trusted loopback listener
	Public   bool          `json:"public,omitempty"` // serve the tunnel without Access
	Access   *AccessConfig `json:"access,omitempty"`
	TunnelID string        `json:"tunnelId,omitempty"`
}

const defaultPort = 7180

func homeDir() string {
	if dir := os.Getenv("VIA_HOME"); dir != "" {
		return dir
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ".via"
	}
	return filepath.Join(home, ".via")
}

func configPath() string     { return filepath.Join(homeDir(), "config.json") }
func controlSocket() string  { return filepath.Join(homeDir(), "via.sock") }
func tunnelSocket() string   { return filepath.Join(homeDir(), "tunnel.sock") }
func cloudflaredYML() string { return filepath.Join(homeDir(), "cloudflared.yml") }

func loadConfig() (*Config, error) {
	data, err := os.ReadFile(configPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("via is not set up. Run `via setup <domain>` or `via setup --local`")
	}
	if err != nil {
		return nil, err
	}
	cfg := &Config{}
	if err := json.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", configPath(), err)
	}
	if cfg.Port == 0 {
		cfg.Port = defaultPort
	}
	if cfg.Local && cfg.Domain == "" {
		cfg.Domain = "localhost"
	}
	if cfg.Domain == "" {
		return nil, fmt.Errorf("%s has no domain", configPath())
	}
	return cfg, nil
}

func saveConfig(cfg *Config) error {
	if err := os.MkdirAll(homeDir(), 0o700); err != nil {
		return err
	}
	return writeJSON(configPath(), cfg)
}

func writeJSON(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

var nameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

var reserved = map[string]bool{
	"setup": true, "daemon": true, "ls": true, "list": true, "logs": true, "url": true,
	"stop": true, "start": true, "restart": true, "rm": true, "status": true, "help": true, "version": true, "mcp": true, "protect": true, "action": true,
}

func validName(name string) error {
	if !nameRE.MatchString(name) {
		return fmt.Errorf("%q cannot be a subdomain: use lowercase letters, digits and hyphens", name)
	}
	if reserved[name] {
		return fmt.Errorf("%q is a via command and cannot be a service name", name)
	}
	return nil
}

func (c *Config) publicURL(name string) string {
	if c.Local {
		return ""
	}
	if name == "" {
		return "https://" + c.Domain
	}
	return "https://" + name + "." + c.Domain
}

func (c *Config) localURL(name string) string {
	if name == "" {
		return fmt.Sprintf("http://localhost:%d", c.Port)
	}
	return fmt.Sprintf("http://%s.localhost:%d", name, c.Port)
}
