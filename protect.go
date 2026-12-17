package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// `via protect <email>` creates the Cloudflare Access application that puts a
// login in front of the domain, then tells the daemon how to verify it.

var cloudflareAPI = "https://api.cloudflare.com/client/v4"

const accessAppName = "via"

const tokenHelp = `Create an API token at https://dash.cloudflare.com/profile/api-tokens
(Create Token > Create Custom Token) with these permissions:
  Account > Access: Apps and Policies > Edit
  Account > Access: Organizations, Identity Providers, and Groups > Read
  Zone    > Zone > Read
The token is used once and is not saved.`

type cfClient struct{ token string }

// do calls the Cloudflare API and decodes the "result" field into result.
func (c *cfClient) do(method, path string, body, result any) error {
	var payload *bytes.Reader = bytes.NewReader(nil)
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		payload = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, cloudflareAPI+path, payload)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return fmt.Errorf("reaching Cloudflare: %w", err)
	}
	defer resp.Body.Close()
	var envelope struct {
		Success bool
		Errors  []struct {
			Code    int
			Message string
		}
		Result json.RawMessage
	}
	if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
		return fmt.Errorf("Cloudflare answered %s with an unreadable body", resp.Status)
	}
	if !envelope.Success {
		var messages []string
		for _, e := range envelope.Errors {
			messages = append(messages, fmt.Sprintf("%s (code %d)", e.Message, e.Code))
		}
		if len(messages) == 0 {
			messages = []string{resp.Status}
		}
		return &cfError{status: resp.StatusCode, message: strings.Join(messages, "; ")}
	}
	if result != nil {
		return json.Unmarshal(envelope.Result, result)
	}
	return nil
}

type cfError struct {
	status  int
	message string
}

func (e *cfError) Error() string { return "Cloudflare: " + e.message }

func readToken() (string, error) {
	if token := strings.TrimSpace(os.Getenv("CLOUDFLARE_API_TOKEN")); token != "" {
		return token, nil
	}
	fmt.Println(tokenHelp)
	fmt.Print("\nPaste the token (it will not be shown): ")
	// Hide the pasted token when a terminal is attached.
	quiet := exec.Command("stty", "-echo")
	quiet.Stdin = os.Stdin
	hidden := quiet.Run() == nil
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if hidden {
		restore := exec.Command("stty", "echo")
		restore.Stdin = os.Stdin
		restore.Run()
		fmt.Println()
	}
	if token := strings.TrimSpace(line); token != "" {
		return token, nil
	}
	if err != nil {
		return "", errors.New("no token given. Set CLOUDFLARE_API_TOKEN or paste one when asked")
	}
	return "", errors.New("no token given")
}

type accessDestination struct {
	Type string `json:"type"`
	URI  string `json:"uri"`
}

type accessApp struct {
	ID           string              `json:"id"`
	Name         string              `json:"name"`
	Aud          string              `json:"aud"`
	Domain       string              `json:"domain"`
	Destinations []accessDestination `json:"destinations"`
}

func (a accessApp) covers(hosts ...string) bool {
	have := map[string]bool{a.Domain: true}
	for _, d := range a.Destinations {
		have[d.URI] = true
	}
	for _, host := range hosts {
		if !have[host] {
			return false
		}
	}
	return true
}

func runProtect(args []string) error {
	if len(args) != 1 || !strings.Contains(args[0], "@") || strings.HasPrefix(args[0], "-") {
		return errors.New("usage: via protect <your email address>")
	}
	email := args[0]
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	if cfg.Local {
		return errors.New("via is set up for local use only; there is no domain to protect. Run `via setup <domain>` first")
	}
	token, err := readToken()
	if err != nil {
		return err
	}
	client := &cfClient{token: token}
	domain, wildcard := cfg.Domain, "*."+cfg.Domain

	var zones []struct {
		Name    string
		Account struct{ ID, Name string }
	}
	if err := client.do("GET", "/zones?name="+url.QueryEscape(domain), nil, &zones); err != nil {
		return fmt.Errorf("looking up %s: %w", domain, err)
	}
	if len(zones) == 0 {
		return fmt.Errorf("the token cannot see %s. Give it Zone > Zone > Read for that domain", domain)
	}
	account := zones[0].Account.ID

	var organization struct {
		AuthDomain string `json:"auth_domain"`
	}
	if err := client.do("GET", "/accounts/"+account+"/access/organizations", nil, &organization); err != nil || organization.AuthDomain == "" {
		var api *cfError
		if errors.As(err, &api) && api.status == http.StatusForbidden {
			return fmt.Errorf("%w\nThe token needs Account > Access: Organizations, Identity Providers, and Groups > Read", err)
		}
		return fmt.Errorf("Zero Trust is not enabled on this Cloudflare account yet (%v).\nOpen https://one.dash.cloudflare.com, choose a team name and the Free plan, then run this again", err)
	}

	var apps []accessApp
	query := "/accounts/" + account + "/access/apps?exact=true&name=" + url.QueryEscape(accessAppName)
	if err := client.do("GET", query, nil, &apps); err != nil {
		return fmt.Errorf("listing Access applications: %w", err)
	}
	var app *accessApp
	for i := range apps {
		if apps[i].Name == accessAppName && apps[i].covers(domain, wildcard) {
			app = &apps[i]
		}
	}
	if app != nil {
		fmt.Printf("An Access application named %q already covers %s and %s; using it.\n", accessAppName, domain, wildcard)
		fmt.Println("Its policy was left as it is. Change who may log in from the Zero Trust dashboard.")
	} else {
		app = &accessApp{}
		create := map[string]any{
			"name": accessAppName, "type": "self_hosted", "domain": domain, "session_duration": "720h",
			"destinations": []accessDestination{{"public", domain}, {"public", wildcard}},
			"policies": []map[string]any{{"name": "via owner", "decision": "allow", "precedence": 1,
				"include": []map[string]any{{"email": map[string]string{"email": email}}}}},
		}
		if err := client.do("POST", "/accounts/"+account+"/access/apps", create, app); err != nil {
			return fmt.Errorf("creating the Access application: %w", err)
		}
		fmt.Printf("Created the Access application %q: only %s may log in to %s and %s.\n", accessAppName, email, domain, wildcard)
	}
	if app.Aud == "" {
		return errors.New("Cloudflare did not return the application's audience tag")
	}

	cfg.Access = &AccessConfig{Team: organization.AuthDomain, Aud: app.Aud}
	cfg.Public = false
	if err := saveConfig(cfg); err != nil {
		return err
	}
	fmt.Println("Saved", configPath())
	if serviceInstalled() {
		if err := installService(); err != nil {
			return fmt.Errorf("restarting the daemon: %w", err)
		}
	} else {
		fmt.Println("Restart `via daemon` for this to take effect.")
	}
	fmt.Printf("\nOpen https://%s — Cloudflare will email %s a one-time code.\n", domain, email)
	return nil
}

func serviceInstalled() bool {
	home, err := os.UserHomeDir()
	if err != nil {
		return false
	}
	path := filepath.Join(home, ".config", "systemd", "user", "via.service")
	if runtime.GOOS == "darwin" {
		path = filepath.Join(home, "Library", "LaunchAgents", "com.via.daemon.plist")
	}
	_, err = os.Stat(path)
	return err == nil
}
