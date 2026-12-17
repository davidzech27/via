package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func fakeCloudflare(t *testing.T, existing []accessApp, organization string) (*httptest.Server, *map[string]any) {
	t.Helper()
	created := map[string]any{}
	answer := func(w http.ResponseWriter, result any) {
		json.NewEncoder(w).Encode(map[string]any{"success": true, "errors": []any{}, "result": result})
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret-token" {
			w.WriteHeader(403)
			json.NewEncoder(w).Encode(map[string]any{"success": false, "errors": []map[string]any{{"code": 10000, "message": "Authentication error"}}})
			return
		}
		switch r.Method + " " + r.URL.Path {
		case "GET /zones":
			if r.URL.Query().Get("name") != "example.com" {
				answer(w, []any{})
				return
			}
			answer(w, []map[string]any{{"name": "example.com", "account": map[string]string{"id": "acct1"}}})
		case "GET /accounts/acct1/access/organizations":
			if organization == "" {
				w.WriteHeader(404)
				json.NewEncoder(w).Encode(map[string]any{"success": false, "errors": []map[string]any{{"code": 9999, "message": "access.api.error.not_found"}}})
				return
			}
			answer(w, map[string]string{"auth_domain": organization})
		case "GET /accounts/acct1/access/apps":
			answer(w, existing)
		case "POST /accounts/acct1/access/apps":
			body, _ := io.ReadAll(r.Body)
			json.Unmarshal(body, &created)
			answer(w, map[string]any{"id": "app1", "name": "via", "aud": "new-aud"})
		default:
			t.Errorf("unexpected call %s %s", r.Method, r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(server.Close)
	old := cloudflareAPI
	cloudflareAPI = server.URL
	t.Cleanup(func() { cloudflareAPI = old })
	return server, &created
}

func protectSetup(t *testing.T, cfg *Config) {
	t.Helper()
	t.Setenv("VIA_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir()) // no installed service to restart
	t.Setenv("CLOUDFLARE_API_TOKEN", "secret-token")
	if err := saveConfig(cfg); err != nil {
		t.Fatal(err)
	}
}

func TestProtectCreatesApplication(t *testing.T) {
	protectSetup(t, &Config{Domain: "example.com", Port: 7180, Public: true})
	_, created := fakeCloudflare(t, nil, "myteam.cloudflareaccess.com")
	if err := runProtect([]string{"me@example.org"}); err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(*created)
	for _, want := range []string{`"type":"self_hosted"`, `"domain":"example.com"`, `{"type":"public","uri":"example.com"}`, `{"type":"public","uri":"*.example.com"}`, `"decision":"allow"`, `"include":[{"email":{"email":"me@example.org"}}]`} {
		if !strings.Contains(string(body), want) {
			t.Errorf("create request lacks %s:\n%s", want, body)
		}
	}
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Access == nil || cfg.Access.Aud != "new-aud" || cfg.Access.Team != "myteam.cloudflareaccess.com" || cfg.Public {
		t.Fatalf("config after protect: %+v %+v", cfg, cfg.Access)
	}
	if v := newAccessVerifier(cfg.Access); v.issuer != "https://myteam.cloudflareaccess.com" {
		t.Errorf("issuer = %s", v.issuer)
	}
	if data, _ := json.Marshal(cfg); strings.Contains(string(data), "secret-token") {
		t.Error("the API token was saved")
	}
}

func TestProtectReusesApplication(t *testing.T) {
	protectSetup(t, &Config{Domain: "example.com", Port: 7180})
	existing := []accessApp{
		{Name: "via", Aud: "other-domain", Domain: "else.net"},
		{Name: "via", Aud: "old-aud", Domain: "example.com", Destinations: []accessDestination{{"public", "example.com"}, {"public", "*.example.com"}}},
	}
	_, created := fakeCloudflare(t, existing, "t.cloudflareaccess.com")
	if err := runProtect([]string{"me@example.org"}); err != nil {
		t.Fatal(err)
	}
	if len(*created) != 0 {
		t.Errorf("created a second application: %v", *created)
	}
	if cfg, _ := loadConfig(); cfg.Access == nil || cfg.Access.Aud != "old-aud" {
		t.Fatalf("config: %+v", cfg.Access)
	}
}

func TestProtectFailures(t *testing.T) {
	protectSetup(t, &Config{Domain: "example.com", Port: 7180})
	fakeCloudflare(t, nil, "")
	if err := runProtect([]string{"me@example.org"}); err == nil || !strings.Contains(err.Error(), "Zero Trust is not enabled") {
		t.Errorf("no organization: %v", err)
	}
	t.Setenv("CLOUDFLARE_API_TOKEN", "wrong")
	if err := runProtect([]string{"me@example.org"}); err == nil || !strings.Contains(err.Error(), "Authentication error") {
		t.Errorf("bad token: %v", err)
	}
	if cfg, _ := loadConfig(); cfg.Access != nil {
		t.Errorf("a failed protect changed the config: %+v", cfg.Access)
	}
	if err := runProtect([]string{"not-an-email"}); err == nil {
		t.Error("accepted a non-email")
	}
	protectSetup(t, &Config{Domain: "localhost", Local: true, Port: 7180})
	if err := runProtect([]string{"me@example.org"}); err == nil || !strings.Contains(err.Error(), "local use only") {
		t.Errorf("local mode: %v", err)
	}
}
