package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

func cloudflaredDir() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".cloudflared")
}

func attached(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}

func findTunnel(name string) (string, error) {
	out, err := exec.Command("cloudflared", "tunnel", "list", "--output", "json", "--name", name).Output()
	if err != nil {
		return "", fmt.Errorf("listing tunnels: %w", err)
	}
	var tunnels []struct{ ID, Name string }
	if err := json.Unmarshal(out, &tunnels); err != nil {
		return "", fmt.Errorf("listing tunnels: %w", err)
	}
	for _, t := range tunnels {
		if t.Name == name {
			return t.ID, nil
		}
	}
	return "", nil
}

func runSetup(args []string) error {
	var domain, team, aud, tunnelName string
	var local, public, noService bool
	port := 0
	tunnelName = "via"
	for i := 0; i < len(args); i++ {
		value := func() string {
			if i+1 >= len(args) {
				return ""
			}
			i++
			return args[i]
		}
		switch arg := args[i]; arg {
		case "--local":
			local = true
		case "--public":
			public = true
		case "--no-service":
			noService = true
		case "--team":
			team = value()
		case "--aud":
			aud = value()
		case "--tunnel-name":
			tunnelName = value()
		case "--port":
			fmt.Sscan(value(), &port)
		default:
			if strings.HasPrefix(arg, "-") || domain != "" {
				return fmt.Errorf("unexpected argument %q. Run `via help`", arg)
			}
			domain = strings.ToLower(arg)
		}
	}
	if local == (domain != "") {
		return errors.New("give either a domain (`via setup example.com`) or `--local`")
	}
	if (team == "") != (aud == "") {
		return errors.New("--team and --aud go together")
	}

	cfg := &Config{Port: defaultPort}
	if old, err := loadConfig(); err == nil && old.Domain == domain && !local {
		cfg = old // re-running setup keeps earlier answers
	}
	if port != 0 {
		cfg.Port = port
	}
	cfg.Local, cfg.Public = local, public
	if team != "" {
		cfg.Access = &AccessConfig{Team: team, Aud: aud}
	}
	if local {
		cfg.Domain = "localhost"
	} else {
		cfg.Domain = domain
		if _, err := exec.LookPath("cloudflared"); err != nil {
			return errors.New("cloudflared is not installed. Install it first (macOS: `brew install cloudflared`)")
		}
		if _, err := os.Stat(filepath.Join(cloudflaredDir(), "cert.pem")); err != nil {
			fmt.Println("Opening Cloudflare in your browser. Choose", domain, "when asked.")
			if err := attached("cloudflared", "tunnel", "login"); err != nil {
				return fmt.Errorf("cloudflared login: %w", err)
			}
		}
		id, err := findTunnel(tunnelName)
		if err != nil {
			return err
		}
		if id == "" {
			if err := attached("cloudflared", "tunnel", "create", tunnelName); err != nil {
				return fmt.Errorf("creating the tunnel: %w", err)
			}
			if id, err = findTunnel(tunnelName); err != nil || id == "" {
				return fmt.Errorf("the tunnel %q was not found after creating it (%v)", tunnelName, err)
			}
		}
		credentials := filepath.Join(cloudflaredDir(), id+".json")
		if _, err := os.Stat(credentials); err != nil {
			return fmt.Errorf("a tunnel named %q exists but its credentials are not on this machine.\nUse `--tunnel-name <other>` to create a separate tunnel here", tunnelName)
		}
		for _, hostname := range []string{domain, "*." + domain} {
			if err := attached("cloudflared", "tunnel", "route", "dns", "--overwrite-dns", id, hostname); err != nil {
				return fmt.Errorf("pointing %s at the tunnel: %w", hostname, err)
			}
		}
		cfg.TunnelID = id
		yml := tunnelConfig(id, credentials, domain, tunnelSocket())
		if err := os.MkdirAll(homeDir(), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(cloudflaredYML(), []byte(yml), 0o600); err != nil {
			return err
		}
	}
	if err := saveConfig(cfg); err != nil {
		return err
	}
	fmt.Println("Saved", configPath())

	if noService {
		fmt.Println("Not installing a background service. Run `via daemon` yourself (restart it if it is running).")
	} else if err := installService(); err != nil {
		fmt.Println("Could not install the background service:", err)
		fmt.Println("Run `via daemon` yourself instead.")
	}

	fmt.Println()
	if local {
		fmt.Printf("Local only. Index: %s   Services: http://<name>.localhost:%d\n", cfg.localURL(""), cfg.Port)
		return nil
	}
	fmt.Printf("Index: https://%s   Services: https://<name>.%s\n", domain, domain)
	switch {
	case cfg.Public:
		fmt.Println("WARNING: --public is set. Anyone on the internet can reach every service.")
	case cfg.Access == nil:
		fmt.Println("\nProtection is not configured yet, so via refuses all tunnel traffic. Next, run:")
		fmt.Println("  via protect <your email address>")
	default:
		fmt.Println("Protected by Cloudflare Access; via verifies the Access token on every request.")
	}
	return nil
}

// tunnelConfig is the cloudflared configuration: the bare domain and every
// subdomain go to via's tunnel socket, and nothing else is served.
func tunnelConfig(id, credentials, domain, socket string) string {
	return fmt.Sprintf("tunnel: %s\ncredentials-file: %s\ningress:\n  - hostname: %q\n    service: unix:%s\n  - hostname: %q\n    service: unix:%s\n  - service: http_status:404\n",
		id, credentials, domain, socket, "*."+domain, socket)
}

func installService() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	logPath := filepath.Join(homeDir(), "daemon.log")
	// Service managers start with a minimal PATH; keep the one that can find
	// cloudflared and the tools your commands use.
	env := map[string]string{"PATH": os.Getenv("PATH")}
	if dir := os.Getenv("VIA_HOME"); dir != "" {
		env["VIA_HOME"] = dir
	}
	switch runtime.GOOS {
	case "darwin":
		const label = "com.via.daemon"
		var vars strings.Builder
		for key, value := range env {
			fmt.Fprintf(&vars, "<key>%s</key><string>%s</string>", xmlEscape(key), xmlEscape(value))
		}
		plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>%s</string>
<key>ProgramArguments</key><array><string>%s</string><string>daemon</string></array>
<key>RunAtLoad</key><true/>
<key>KeepAlive</key><true/>
<key>EnvironmentVariables</key><dict>%s</dict>
<key>StandardOutPath</key><string>%s</string>
<key>StandardErrorPath</key><string>%s</string>
</dict></plist>
`, label, xmlEscape(exe), vars.String(), xmlEscape(logPath), xmlEscape(logPath))
		path := filepath.Join(home, "Library", "LaunchAgents", label+".plist")
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(path, []byte(plist), 0o644); err != nil {
			return err
		}
		domain := fmt.Sprintf("gui/%d", os.Getuid())
		target := domain + "/" + label
		exec.Command("launchctl", "bootout", target).Run() // absent on first install
		// bootout returns before the old instance is gone, and bootstrap fails
		// with "Input/output error" until it is.
		for i := 0; i < 50 && exec.Command("launchctl", "print", target).Run() == nil; i++ {
			time.Sleep(200 * time.Millisecond)
		}
		var out []byte
		for attempt := 0; ; attempt++ {
			if out, err = exec.Command("launchctl", "bootstrap", domain, path).CombinedOutput(); err == nil {
				break
			}
			if attempt == 4 {
				return fmt.Errorf("launchctl: %s", strings.TrimSpace(string(out)))
			}
			time.Sleep(time.Second)
		}
		if err := waitForDaemon(); err != nil {
			return fmt.Errorf("the service was installed but the daemon did not come up.\nLast lines of %s:\n%s", logPath, tailFile(logPath, 15))
		}
		fmt.Println("Installed the daemon as a login service (launchd). Log:", logPath)
		return nil
	case "linux":
		if _, err := exec.LookPath("systemctl"); err != nil {
			return errors.New("systemctl was not found")
		}
		var vars strings.Builder
		for key, value := range env {
			fmt.Fprintf(&vars, "Environment=\"%s=%s\"\n", key, strings.ReplaceAll(value, `"`, `\"`))
		}
		unit := fmt.Sprintf("[Unit]\nDescription=via daemon\nAfter=network-online.target\n\n[Service]\nExecStart=\"%s\" daemon\nRestart=always\nRestartSec=2\n%s\n[Install]\nWantedBy=default.target\n", exe, vars.String())
		path := filepath.Join(home, ".config", "systemd", "user", "via.service")
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(path, []byte(unit), 0o644); err != nil {
			return err
		}
		for _, args := range [][]string{{"daemon-reload"}, {"enable", "via.service"}, {"restart", "via.service"}} {
			if out, err := exec.Command("systemctl", append([]string{"--user"}, args...)...).CombinedOutput(); err != nil {
				return fmt.Errorf("systemctl %s: %s", args[0], strings.TrimSpace(string(out)))
			}
		}
		if err := waitForDaemon(); err != nil {
			return errors.New("the service was installed but the daemon did not come up. See: journalctl --user -u via -n 30")
		}
		fmt.Println("Installed the daemon as a user service (systemd). Logs: journalctl --user -u via")
		fmt.Println("To start it at boot before you log in: sudo loginctl enable-linger $USER")
		return nil
	}
	return fmt.Errorf("no service installer for %s", runtime.GOOS)
}

// waitForDaemon returns once the freshly started daemon answers, so that the
// next command does not race it.
func waitForDaemon() error {
	var err error
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		if err = call("GET", "/apps", nil, nil); err == nil {
			return nil
		}
	}
	return err
}

func tailFile(path string, lines int) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return "(could not read it: " + err.Error() + ")"
	}
	all := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	if len(all) > lines {
		all = all[len(all)-lines:]
	}
	return strings.Join(all, "\n")
}

func xmlEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(s)
}
