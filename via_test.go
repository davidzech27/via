package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestMain lets the test binary stand in for a web app: with VIA_TEST_SERVER
// set it serves HTTP on a random port until it is killed.
func TestMain(m *testing.M) {
	if os.Getenv("VIA_TEST_SERVER") != "" {
		http.ListenAndServe("127.0.0.1:0", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "fixture") }))
		return
	}
	os.Exit(m.Run())
}

func TestValidName(t *testing.T) {
	for name, want := range map[string]bool{"web": true, "my-app2": true, "ls": false, "setup": false, "Web": false, "a.b": false, "-a": false, "": false} {
		if got := validName(name) == nil; got != want {
			t.Errorf("validName(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestParseLsof(t *testing.T) {
	got := parseLsof("p12\nf3\ntIPv4\nn*:3000\nf4\ntIPv6\nn*:3000\np20\nf9\ntIPv4\nn127.0.0.1:8080\nf10\ntIPv6\nn[::1]:9000\n")
	want := []listener{{12, "127.0.0.1", 3000}, {12, "[::1]", 3000}, {20, "127.0.0.1", 8080}, {20, "[::1]", 9000}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
}

func TestParseSS(t *testing.T) {
	got := parseSS("LISTEN 0 511 0.0.0.0:3000 0.0.0.0:* users:((\"node\",pid=7,fd=20),(\"node\",pid=8,fd=20))\nLISTEN 0 5 [::]:8000 [::]:* users:((\"python3\",pid=9,fd=3))\n")
	want := []listener{{7, "127.0.0.1", 3000}, {8, "127.0.0.1", 3000}, {9, "[::1]", 8000}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
}

func TestOwnedPIDs(t *testing.T) {
	tree := map[int]procInfo{10: {1, 10}, 11: {10, 10}, 12: {11, 12}, 13: {1, 10}, 50: {1, 50}, 51: {50, 50}}
	got := ownedPIDs(tree, 10)
	want := map[int]bool{10: true, 11: true, 12: true, 13: true}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
}

func TestInject(t *testing.T) {
	cases := map[string]string{
		"<!doctype html><html><HEAD lang=x><title>a</title></head></html>": "<!doctype html><html><HEAD lang=x>" + scriptTag + "<title>a</title></head></html>",
		"<header>not head</header>":                                        scriptTag + "<header>not head</header>",
		"<!DOCTYPE html><p>hi":                                             "<!DOCTYPE html>" + scriptTag + "<p>hi",
		"<html class=a><body>x":                                            "<html class=a>" + scriptTag + "<body>x",
		"":                                                                 scriptTag,
	}
	for in, want := range cases {
		got, err := io.ReadAll(&injectReader{src: io.NopCloser(iotestOneByte{strings.NewReader(in)})})
		if err != nil || string(got) != want {
			t.Errorf("inject(%q) = %q, %v", in, got, err)
		}
	}
	big := strings.Repeat("x", injectLimit+5000) + "<head>"
	got, _ := io.ReadAll(&injectReader{src: io.NopCloser(strings.NewReader(big))})
	if len(got) != len(big)+len(scriptTag) || !strings.HasPrefix(string(got), scriptTag) {
		t.Errorf("large body without an early head was not passed through intact")
	}
}

type iotestOneByte struct{ r io.Reader }

func (o iotestOneByte) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return o.r.Read(p[:1])
}

func b64(v any) string {
	data, _ := json.Marshal(v)
	return base64.RawURLEncoding.EncodeToString(data)
}

func signToken(t *testing.T, key *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	body := b64(map[string]string{"alg": "RS256", "kid": kid}) + "." + b64(claims)
	digest := sha256.Sum256([]byte(body))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return body + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// testServer returns a Server with one ready app that proxies to upstream.
func testServer(t *testing.T, cfg *Config, upstream http.Handler) *Server {
	t.Helper()
	t.Setenv("VIA_HOME", t.TempDir())
	m, err := newManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	app := newApp(AppSpec{Name: "web"}, t.TempDir())
	if upstream != nil {
		backend := httptest.NewServer(upstream)
		t.Cleanup(backend.Close)
		app.target, _ = url.Parse(backend.URL)
		app.status = "ready"
	}
	m.apps["web"] = app
	return newServer(cfg, m)
}

func get(h http.Handler, host, path string, header map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", "http://"+host+path, nil)
	for k, v := range header {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestTunnelRequiresAccess(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	certs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kid": "k1", "n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes())}}})
	}))
	defer certs.Close()

	var seen http.Header
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { seen = r.Header.Clone(); fmt.Fprint(w, "app") })

	// Fail closed: a tunnel with no Access configuration serves nothing.
	s := testServer(t, &Config{Domain: "example.com", Port: 1}, upstream)
	if rec := get(s.handler(true), "web.example.com", "/", nil); rec.Code != 403 {
		t.Fatalf("unconfigured tunnel served %d", rec.Code)
	}
	if rec := get(s.handler(true), "example.com", "/", nil); rec.Code != 403 {
		t.Fatalf("unconfigured tunnel served the index: %d", rec.Code)
	}

	s = testServer(t, &Config{Domain: "example.com", Port: 1, Access: &AccessConfig{Team: "team", Aud: "aud1"}}, upstream)
	s.access.certsURL = certs.URL
	exp := time.Now().Add(time.Hour).Unix()
	good := signToken(t, key, "k1", map[string]any{"aud": []string{"aud1"}, "iss": "https://team.cloudflareaccess.com", "exp": exp})
	tokens := map[string]string{
		"none":      "",
		"garbage":   "a.b.c",
		"wrong key": signToken(t, other, "k1", map[string]any{"aud": []string{"aud1"}, "iss": "https://team.cloudflareaccess.com", "exp": exp}),
		"wrong aud": signToken(t, key, "k1", map[string]any{"aud": []string{"aud2"}, "iss": "https://team.cloudflareaccess.com", "exp": exp}),
		"wrong iss": signToken(t, key, "k1", map[string]any{"aud": []string{"aud1"}, "iss": "https://evil.cloudflareaccess.com", "exp": exp}),
		"expired":   signToken(t, key, "k1", map[string]any{"aud": []string{"aud1"}, "iss": "https://team.cloudflareaccess.com", "exp": time.Now().Add(-time.Minute).Unix()}),
	}
	for name, token := range tokens {
		if rec := get(s.handler(true), "web.example.com", "/", map[string]string{"Cf-Access-Jwt-Assertion": token}); rec.Code != 403 {
			t.Errorf("%s token: got %d, want 403", name, rec.Code)
		}
	}
	rec := get(s.handler(true), "web.example.com", "/", map[string]string{"Cf-Access-Jwt-Assertion": good, "Cookie": "CF_Authorization=" + good + "; session=1"})
	if rec.Code != 200 || rec.Body.String() != "app" {
		t.Fatalf("valid token: %d %q", rec.Code, rec.Body)
	}
	if seen.Get("Cf-Access-Jwt-Assertion") != "" || seen.Get("Cookie") != "session=1" {
		t.Errorf("Access credentials reached the app: %v", seen)
	}
	// Hosts outside the domain are not routed, and *.localhost is local-only.
	for _, host := range []string{"web.localhost", "evil.com", "a.web.example.com"} {
		if rec := get(s.handler(true), host, "/", map[string]string{"Cf-Access-Jwt-Assertion": good}); rec.Code != 404 {
			t.Errorf("tunnel host %s: got %d, want 404", host, rec.Code)
		}
	}
}

func TestProxyRewrites(t *testing.T) {
	var backendHost string
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backendHost = r.Host
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "http://"+r.Host+"/next?a=1", http.StatusFound)
		case "/cookie":
			w.Header().Add("Set-Cookie", "a=1; Domain=localhost; Path=/")
			if r.Header.Get("Origin") != "http://"+r.Host {
				t.Errorf("Origin not adapted: %q", r.Header.Get("Origin"))
			}
		case "/api":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"head":"<head>"}`)
		default:
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, "<html><head></head><body>ok</body></html>")
		}
	})
	s := testServer(t, &Config{Domain: "localhost", Local: true, Port: 7180}, upstream)
	h := s.handler(false)

	rec := get(h, "web.localhost:7180", "/", map[string]string{"Accept": "text/html"})
	if !strings.Contains(rec.Body.String(), "<head>"+scriptTag) {
		t.Errorf("script not injected: %q", rec.Body)
	}
	if strings.Contains(backendHost, "web.localhost") {
		t.Errorf("app saw public host %q", backendHost)
	}
	if rec := get(h, "web.localhost:7180", "/redirect", nil); rec.Header().Get("Location") != "http://web.localhost:7180/next?a=1" {
		t.Errorf("Location = %q", rec.Header().Get("Location"))
	}
	if rec := get(h, "web.localhost:7180", "/cookie", map[string]string{"Origin": "http://web.localhost:7180"}); rec.Header().Get("Set-Cookie") != "a=1; Path=/" {
		t.Errorf("Set-Cookie = %q", rec.Header().Get("Set-Cookie"))
	}
	if rec := get(h, "web.localhost:7180", "/api", nil); rec.Body.String() != `{"head":"<head>"}` {
		t.Errorf("non-HTML body was altered: %q", rec.Body)
	}
	if rec := get(h, "missing.localhost:7180", "/", nil); rec.Code != 404 {
		t.Errorf("unknown service: %d", rec.Code)
	}
	if rec := get(h, "localhost:7180", "/__via/state", nil); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"name":"web"`) {
		t.Errorf("state: %d %q", rec.Code, rec.Body)
	}
}

// TestSupervisor runs a real command and checks it is found, restarted and stopped.
func TestSupervisor(t *testing.T) {
	if _, err := scanListeners(); err != nil {
		t.Skip(err)
	}
	t.Setenv("VIA_HOME", t.TempDir())
	cfg := &Config{Domain: "localhost", Local: true, Port: 7180}
	m, err := newManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	go m.detectLoop(ctx)
	// The service is this test binary in server mode, started through a shell so
	// the listener belongs to a descendant rather than the process via launched.
	app, err := m.Put(AppSpec{Name: "web", Argv: []string{"sh", "-c", "echo started; \"$0\" & wait", os.Args[0]}, Cwd: t.TempDir(), Env: append(os.Environ(), "VIA_TEST_SERVER=1")})
	if err != nil {
		t.Fatal(err)
	}
	defer m.StopAll()
	waitFor := func(what string, ok func(AppInfo) bool) AppInfo {
		t.Helper()
		for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
			if info := app.info(cfg); ok(info) {
				return info
			}
		}
		entries, _ := app.logsAfter(0)
		for _, entry := range entries {
			t.Logf("log: %s %s", entry.Source, entry.Text)
		}
		began := time.Now()
		tree, treeErr := scanProcs()
		listeners, listenErr := scanListeners()
		info := app.info(cfg)
		t.Logf("scan took %s; errors %v %v; owned %v; listeners %v", time.Since(began), treeErr, listenErr, ownedPIDs(tree, info.PID), listeners)
		ps, _ := exec.Command("ps", "-axo", "pid,ppid,pgid,stat,command").Output()
		for _, line := range strings.Split(string(ps), "\n") {
			if strings.Contains(line, "http.server") || strings.Contains(line, "ython") {
				t.Logf("ps: %s", line)
			}
		}
		t.Fatalf("timed out waiting for %s: %+v", what, info)
		return AppInfo{}
	}
	first := waitFor("ready", func(i AppInfo) bool { return i.Status == "ready" && i.Port != 0 })
	entries, _ := app.logsAfter(0)
	if !strings.Contains(fmt.Sprint(entries), "started") {
		t.Errorf("stdout not captured: %v", entries)
	}
	// Kill the whole group behind via's back: it must come back on its own.
	syscall.Kill(-first.PID, syscall.SIGKILL)
	second := waitFor("restart", func(i AppInfo) bool { return i.Status == "ready" && i.PID != first.PID })
	if second.Restarts != 1 {
		t.Errorf("restarts = %d", second.Restarts)
	}
	m.SetStopped(app, true)
	if info := app.info(cfg); info.Status != "stopped" || info.PID != 0 {
		t.Errorf("after stop: %+v", info)
	}
	if _, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/", second.Port)); err == nil {
		t.Errorf("port %d still answers after stop", second.Port)
	}
}

func TestIndexStopAndStart(t *testing.T) {
	s := testServer(t, &Config{Domain: "example.com", Port: 7180, Public: true}, nil)
	app := s.m.Get("web")
	app.spec.Argv, app.spec.Env = []string{"sleep", "60"}, os.Environ()
	t.Cleanup(s.m.StopAll)
	h := s.handler(true)
	post := func(path, origin, fetchSite string) int {
		req := httptest.NewRequest("POST", "https://example.com"+path, nil)
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if fetchSite != "" {
			req.Header.Set("Sec-Fetch-Site", fetchSite)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	// Anything but the index page itself is refused, above all a sibling service.
	refused := [][2]string{{"", ""}, {"https://web.example.com", "same-site"}, {"https://evil.com", "cross-site"}, {"https://example.com", "same-site"}, {"null", ""}}
	for _, c := range refused {
		if code := post("/__via/apps/web/start", c[0], c[1]); code != 403 {
			t.Errorf("origin %q (%s): got %d, want 403", c[0], c[1], code)
		}
	}
	if info := app.info(s.cfg); info.Status != "stopped" || info.PID != 0 {
		t.Fatalf("a refused request changed the service: %+v", info)
	}
	if rec := get(h, "example.com", "/__via/apps/web/start", map[string]string{"Origin": "https://example.com"}); rec.Code != 405 {
		t.Errorf("GET: %d", rec.Code)
	}
	if code := post("/__via/apps/web/start", "https://example.com", "same-origin"); code != 200 {
		t.Fatalf("start from the index page: %d", code)
	}
	for deadline := time.Now().Add(5 * time.Second); app.info(s.cfg).PID == 0 && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
	}
	if info := app.info(s.cfg); info.PID == 0 || info.Status == "stopped" {
		t.Fatalf("after start: %+v", info)
	}
	if code := post("/__via/apps/web/stop", "https://example.com", ""); code != 200 {
		t.Fatalf("stop from the index page: %d", code)
	}
	if info := app.info(s.cfg); info.Status != "stopped" || info.PID != 0 {
		t.Fatalf("after stop: %+v", info)
	}
	for path, want := range map[string]int{"/__via/apps/web/rm": 404, "/__via/apps/ghost/stop": 404, "/__via/apps/web/restart": 404} {
		if code := post(path, "https://example.com", ""); code != want {
			t.Errorf("%s: got %d, want %d", path, code, want)
		}
	}
	// The same paths on a service's own subdomain are not control endpoints.
	req := httptest.NewRequest("POST", "https://web.example.com/__via/apps/web/stop", nil)
	req.Header.Set("Origin", "https://web.example.com")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 404 {
		t.Errorf("control path on a service subdomain: %d", rec.Code)
	}
}

func TestActions(t *testing.T) {
	s := testServer(t, &Config{Domain: "example.com", Port: 7180, Public: true}, nil)
	app := s.m.Get("web")
	dir := t.TempDir()
	app.spec.Argv, app.spec.Env, app.spec.Cwd = []string{"sleep", "60"}, append(os.Environ(), "VIA_ACTION_TEST=from-the-service"), dir
	t.Cleanup(s.m.StopAll)
	run := func(name string) ActionResult {
		t.Helper()
		done, err := s.m.StartAction(app, name, "a test")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		select {
		case result := <-done:
			return result
		case <-time.After(10 * time.Second):
			t.Fatalf("%s did not finish", name)
			return ActionResult{}
		}
	}
	status := func(name string) string {
		for _, action := range app.info(s.cfg).Actions {
			if action.Name == name {
				return action.Status
			}
		}
		return "missing"
	}
	put := func(action ActionSpec) {
		t.Helper()
		if err := s.m.PutAction(app, action); err != nil {
			t.Fatal(err)
		}
	}
	put(ActionSpec{Name: "where", Argv: []string{"sh", "-c", "pwd; echo $VIA_ACTION_TEST; echo warning >&2"}})
	put(ActionSpec{Name: "bad", Argv: []string{"sh", "-c", "exit 3"}, Restart: true})
	put(ActionSpec{Name: "missing-binary", Argv: []string{"/no/such/command"}})
	put(ActionSpec{Name: "again", Argv: []string{"true"}, Restart: true})

	// It runs in the service's directory and environment, and its output is logged.
	result := run("where")
	if realDir, _ := filepath.EvalSymlinks(dir); result.ExitCode != 0 || result.Restarted || len(result.Output) != 4 || result.Output[1] != realDir || result.Output[2] != "from-the-service" || result.Output[3] != "warning" {
		t.Errorf("where: %+v", result)
	}
	if got := status("where"); got != "idle" {
		t.Errorf("status after success: %s", got)
	}

	// A failure leaves the service alone and is shown until the next success.
	if err := s.m.SetStopped(app, false); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); app.info(s.cfg).PID == 0 && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
	}
	pid := app.info(s.cfg).PID
	if result := run("bad"); result.ExitCode != 3 || result.Restarted {
		t.Errorf("bad: %+v", result)
	}
	if result := run("missing-binary"); result.ExitCode == 0 {
		t.Errorf("missing-binary: %+v", result)
	}
	if got := app.info(s.cfg).PID; got != pid || pid == 0 {
		t.Errorf("a failed action restarted the service: pid %d -> %d", pid, got)
	}
	if got := status("bad"); got != "failed" {
		t.Errorf("status after failure: %s", got)
	}

	// Success with --restart replaces the process.
	if result := run("again"); result.ExitCode != 0 || !result.Restarted {
		t.Errorf("again: %+v", result)
	}
	for deadline := time.Now().Add(5 * time.Second); app.info(s.cfg).PID == 0 && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
	}
	if got := app.info(s.cfg).PID; got == pid || got == 0 {
		t.Errorf("after a restarting action: pid %d -> %d", pid, got)
	}

	// A stopped service stays stopped.
	if err := s.m.SetStopped(app, true); err != nil {
		t.Fatal(err)
	}
	if result := run("again"); result.ExitCode != 0 || result.Restarted || app.info(s.cfg).Status != "stopped" {
		t.Errorf("again on a stopped service: %+v, %s", result, app.info(s.cfg).Status)
	}

	// One action does not run twice at once.
	put(ActionSpec{Name: "slow", Argv: []string{"sleep", "0.5"}})
	first, err := s.m.StartAction(app, "slow", "a test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.StartAction(app, "slow", "a test"); !errors.Is(err, errActionRunning) {
		t.Errorf("second run: %v", err)
	}
	if got := status("slow"); got != "running" {
		t.Errorf("status while running: %s", got)
	}
	<-first

	// The index page can run an action by name, and only from its own origin.
	h := s.handler(true)
	post := func(path, origin string) int {
		req := httptest.NewRequest("POST", "https://example.com"+path, strings.NewReader(`{"argv":["touch","pwned"]}`))
		req.Header.Set("Origin", origin)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := post("/__via/apps/web/actions/where", "https://web.example.com"); code != 403 {
		t.Errorf("action from a sibling service: %d", code)
	}
	if code := post("/__via/apps/web/actions/nope", "https://example.com"); code != 404 {
		t.Errorf("unknown action: %d", code)
	}
	if code := post("/__via/apps/web/actions/where", "https://example.com"); code != 200 {
		t.Errorf("action from the index page: %d", code)
	}
	for deadline := time.Now().Add(5 * time.Second); status("where") == "running" && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
	}
	if _, err := os.Stat(filepath.Join(dir, "pwned")); err == nil {
		t.Error("the index page defined a command")
	}

	// Registering the service again keeps its actions; removing one forgets it.
	if _, err := s.m.Put(AppSpec{Name: "web", Argv: []string{"sleep", "60"}, Cwd: dir, Env: os.Environ()}); err != nil {
		t.Fatal(err)
	}
	if got := len(app.info(s.cfg).Actions); got != 5 {
		t.Errorf("actions after registering again: %d", got)
	}
	if found, err := s.m.RemoveAction(app, "bad"); !found || err != nil || status("bad") != "missing" {
		t.Errorf("remove: %v %v", found, err)
	}
}
