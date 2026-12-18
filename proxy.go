package main

import (
	"bytes"
	"crypto/tls"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

//go:embed web/client.js
var clientJS []byte

//go:embed web/index.html
var indexHTML []byte

const (
	reservedPrefix = "/__via/"
	scriptTag      = `<script src="/__via/client.js"></script>`
)

type Server struct {
	cfg       *Config
	m         *Manager
	access    *accessVerifier
	transport http.RoundTripper
}

func newServer(cfg *Config, m *Manager) *Server {
	s := &Server{cfg: cfg, m: m}
	if cfg.Access != nil && cfg.Access.Team != "" && cfg.Access.Aud != "" {
		s.access = newAccessVerifier(cfg.Access)
	}
	s.transport = &http.Transport{
		// Apps are on loopback and may use self-signed development certificates.
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true},
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		ResponseHeaderTimeout: 0,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       60 * time.Second,
	}
	return s
}

func hostOnly(hostport string) string {
	host := strings.ToLower(hostport)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.TrimSuffix(host, ".")
}

// route maps a Host header to the index (apex) or a service name.
func (s *Server) route(host string, tunnel bool) (name string, apex, ok bool) {
	suffixes := []string{s.cfg.Domain}
	if !tunnel {
		if host == "127.0.0.1" || host == "::1" {
			return "", true, true
		}
		suffixes = append(suffixes, "localhost")
	}
	for _, suffix := range suffixes {
		if host == suffix {
			return "", true, true
		}
		if label, found := strings.CutSuffix(host, "."+suffix); found && !strings.Contains(label, ".") {
			return label, false, true
		}
	}
	return "", false, false
}

// handler serves the tunnel (untrusted, Access enforced) or the loopback port (trusted).
func (s *Server) handler(tunnel bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name, apex, ok := s.route(hostOnly(r.Host), tunnel)
		if !ok {
			http.Error(w, "via: unknown host", http.StatusNotFound)
			return
		}
		if tunnel && !s.cfg.Public {
			if s.access == nil {
				http.Error(w, "via: this domain has no protection configured, so nothing is served.\nRun `via protect <your email address>` on the machine running via.", http.StatusForbidden)
				return
			}
			if err := s.access.verify(accessToken(r)); err != nil {
				http.Error(w, "via: "+err.Error(), http.StatusForbidden)
				return
			}
		}
		if apex {
			s.serveIndex(w, r)
			return
		}
		app := s.m.Get(name)
		if app == nil {
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprintf(w, "via: no service named %q\n", name)
			return
		}
		switch {
		case r.URL.Path == reservedPrefix+"client.js":
			w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
			w.Header().Set("Cache-Control", "no-cache")
			w.Write(clientJS)
		case r.URL.Path == reservedPrefix+"log":
			s.browserLog(w, r, app)
		case strings.HasPrefix(r.URL.Path, reservedPrefix):
			http.NotFound(w, r)
		default:
			s.proxy(w, r, app, tunnel)
		}
	})
}

func (s *Server) serveIndex(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.Write(indexHTML)
	case reservedPrefix + "state":
		infos := []AppInfo{}
		for _, a := range s.m.List() {
			infos = append(infos, a.info(s.cfg))
		}
		writeJSONResponse(w, 200, map[string]any{"domain": s.cfg.Domain, "apps": infos})
	case reservedPrefix + "logs":
		app := s.m.Get(r.URL.Query().Get("app"))
		if app == nil {
			http.NotFound(w, r)
			return
		}
		after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
		entries, _ := app.logsAfter(after)
		writeJSONResponse(w, 200, map[string]any{"entries": entries})
	default:
		if name, action, ok := strings.Cut(strings.TrimPrefix(r.URL.Path, reservedPrefix+"apps/"), "/"); ok && strings.HasPrefix(r.URL.Path, reservedPrefix+"apps/") {
			s.control(w, r, name, action)
			return
		}
		http.NotFound(w, r)
	}
}

// control lets the index page stop and start a service and run its actions.
// It never accepts a command: an action is defined with `via action` in a
// terminal and only named here. Every service runs on
// a sibling subdomain whose scripts could send this request with the visitor's
// login attached, so it is accepted only when the browser says it came from
// the index page itself.
func (s *Server) control(w http.ResponseWriter, r *http.Request, name, action string) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	origin, err := url.Parse(r.Header.Get("Origin"))
	if err != nil || origin.Host == "" || origin.Host != r.Host || (r.Header.Get("Sec-Fetch-Site") != "" && r.Header.Get("Sec-Fetch-Site") != "same-origin") {
		http.Error(w, "via: this action is only accepted from the index page", http.StatusForbidden)
		return
	}
	app := s.m.Get(name)
	if actionName, ok := strings.CutPrefix(action, "actions/"); ok && app != nil {
		if _, err := s.m.StartAction(app, actionName, "the index page"); errors.Is(err, errActionRunning) {
			http.Error(w, "via: "+actionName+" is already running", http.StatusConflict)
		} else if err != nil {
			http.NotFound(w, r)
		} else {
			writeJSONResponse(w, 200, app.info(s.cfg))
		}
		return
	}
	if app == nil || (action != "stop" && action != "start") {
		http.NotFound(w, r)
		return
	}
	if err := s.m.SetStopped(app, action == "stop"); err != nil {
		http.Error(w, "via: "+err.Error(), http.StatusInternalServerError)
		return
	}
	app.log("system", "", action+" requested from the index page")
	writeJSONResponse(w, 200, app.info(s.cfg))
}

func writeJSONResponse(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(value)
}

func (s *Server) browserLog(w http.ResponseWriter, r *http.Request, app *App) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Entries []struct{ Level, Text string } `json:"entries"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil {
		http.Error(w, "bad log body", http.StatusBadRequest)
		return
	}
	levels := map[string]bool{"log": true, "info": true, "warn": true, "error": true, "debug": true}
	for i, entry := range body.Entries {
		if i >= 50 {
			break
		}
		if !levels[entry.Level] {
			entry.Level = "log"
		}
		app.log("browser", entry.Level, entry.Text)
	}
	w.WriteHeader(http.StatusNoContent)
}

func statusPage(w http.ResponseWriter, status int, name, message string, refresh bool) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	meta := ""
	if refresh {
		meta = `<meta http-equiv="refresh" content="2">`
	}
	fmt.Fprintf(w, `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">%s<title>%s — via</title>%s<style>body{font-family:system-ui,sans-serif;max-width:640px;margin:18vh auto;padding:0 24px;color:#333}h1{font-weight:500;letter-spacing:-.03em}p{color:#777}@media (prefers-color-scheme:dark){body{background:#161815;color:#ddd}}</style></head><body><h1>%s</h1><p>%s</p></body></html>`,
		meta, html.EscapeString(name), scriptTag, html.EscapeString(name), html.EscapeString(message))
}

var cookieDomain = regexp.MustCompile(`(?i);\s*domain=(localhost|127\.0\.0\.1|\[::1\])[^;]*`)

func isLoopbackName(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

func (s *Server) proxy(w http.ResponseWriter, r *http.Request, app *App, tunnel bool) {
	target := app.currentTarget()
	wantsHTML := r.Method == http.MethodGet && strings.Contains(r.Header.Get("Accept"), "text/html") && r.Header.Get("Upgrade") == ""
	if target == nil {
		info := app.info(s.cfg)
		if !wantsHTML {
			http.Error(w, "via: "+info.Name+" is "+info.Status, http.StatusServiceUnavailable)
			return
		}
		message := "Waiting for the service to listen on a port…"
		if info.Status == "stopped" {
			message = "This service is stopped. Start it with `via start " + info.Name + "`."
		}
		statusPage(w, http.StatusServiceUnavailable, info.Name, message, info.Status != "stopped")
		return
	}
	scheme := "http"
	if tunnel {
		scheme = "https"
	}
	publicHost := r.Host
	publicOrigin := scheme + "://" + publicHost
	targetOrigin := target.Scheme + "://" + target.Host

	rp := &httputil.ReverseProxy{
		Transport:     s.transport,
		FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target) // also sets Host, which dev servers check against an allow-list
			pr.Out.Header.Set("X-Forwarded-Host", publicHost)
			pr.Out.Header.Set("X-Forwarded-Proto", scheme)
			// Access credentials are for via, not for the app.
			pr.Out.Header.Del("Cf-Access-Jwt-Assertion")
			if cookies := pr.Out.Header.Get("Cookie"); strings.Contains(cookies, "CF_Authorization") {
				var kept []string
				for _, part := range strings.Split(cookies, ";") {
					if part = strings.TrimSpace(part); part != "" && !strings.HasPrefix(part, "CF_Authorization=") {
						kept = append(kept, part)
					}
				}
				if len(kept) == 0 {
					pr.Out.Header.Del("Cookie")
				} else {
					pr.Out.Header.Set("Cookie", strings.Join(kept, "; "))
				}
			}
			if pr.Out.Header.Get("Origin") == publicOrigin {
				pr.Out.Header.Set("Origin", targetOrigin)
			}
			if wantsHTML {
				// Let the transport negotiate gzip and hand us plain HTML to inject into.
				pr.Out.Header.Del("Accept-Encoding")
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			if location := resp.Header.Get("Location"); location != "" {
				if u, err := url.Parse(location); err == nil && u.IsAbs() && isLoopbackName(u.Hostname()) && u.Port() == target.Port() {
					u.Scheme, u.Host = scheme, publicHost
					resp.Header.Set("Location", u.String())
				}
			}
			if cookies := resp.Header.Values("Set-Cookie"); len(cookies) > 0 {
				resp.Header.Del("Set-Cookie")
				for _, cookie := range cookies {
					resp.Header.Add("Set-Cookie", cookieDomain.ReplaceAllString(cookie, ""))
				}
			}
			if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") && resp.Header.Get("Content-Encoding") == "" && resp.Body != nil && r.Method != http.MethodHead {
				resp.Body = &injectReader{src: resp.Body}
				resp.Header.Del("Content-Length")
				resp.ContentLength = -1
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if wantsHTML {
				statusPage(w, http.StatusBadGateway, app.spec.Name, "The service did not answer. It may be restarting.", true)
				return
			}
			http.Error(w, "via: "+err.Error(), http.StatusBadGateway)
		},
	}
	rp.ServeHTTP(w, r)
}

var (
	headOpen = regexp.MustCompile(`(?i)<head(\s[^>]*)?>`)
	htmlOpen = regexp.MustCompile(`(?i)<html(\s[^>]*)?>`)
	doctype  = regexp.MustCompile(`(?i)<!doctype[^>]*>`)
)

// injectReader streams an HTML body, inserting the log-capture script at the
// start of <head> so it is installed before the page's own scripts run.
type injectReader struct {
	src  io.ReadCloser
	buf  bytes.Buffer
	done bool
	err  error
}

const injectLimit = 64 << 10

func (r *injectReader) insertAt(i int) {
	data := append([]byte(nil), r.buf.Bytes()...)
	r.buf.Reset()
	r.buf.Write(data[:i])
	r.buf.WriteString(scriptTag)
	r.buf.Write(data[i:])
	r.done = true
}

func (r *injectReader) Read(p []byte) (int, error) {
	chunk := make([]byte, 4096)
	for !r.done {
		if loc := headOpen.FindIndex(r.buf.Bytes()); loc != nil {
			r.insertAt(loc[1])
			break
		}
		if r.err != nil || r.buf.Len() >= injectLimit {
			// No <head>: fall back to the earliest safe place. Never before the
			// doctype, which would put the page in quirks mode.
			if loc := htmlOpen.FindIndex(r.buf.Bytes()); loc != nil {
				r.insertAt(loc[1])
			} else if loc := doctype.FindIndex(r.buf.Bytes()); loc != nil {
				r.insertAt(loc[1])
			} else {
				r.insertAt(0)
			}
			break
		}
		n, err := r.src.Read(chunk)
		r.buf.Write(chunk[:n])
		r.err = err
	}
	if r.buf.Len() > 0 {
		return r.buf.Read(p)
	}
	if r.err != nil {
		return 0, r.err
	}
	return r.src.Read(p)
}

func (r *injectReader) Close() error { return r.src.Close() }
