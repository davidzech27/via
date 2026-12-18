package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"syscall"
	"time"
)

func runDaemon() error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(homeDir(), 0o700); err != nil {
		return err
	}
	if conn, err := net.Dial("unix", controlSocket()); err == nil {
		conn.Close()
		return errors.New("the via daemon is already running")
	}
	listenUnix := func(path string) (net.Listener, error) {
		os.Remove(path)
		l, err := net.Listen("unix", path)
		if err != nil {
			return nil, err
		}
		return l, os.Chmod(path, 0o600)
	}
	control, err := listenUnix(controlSocket())
	if err != nil {
		return err
	}
	defer os.Remove(controlSocket())
	local, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", cfg.Port))
	if err != nil {
		return fmt.Errorf("local port %d is unavailable: %w", cfg.Port, err)
	}
	var tunnel net.Listener
	if !cfg.Local {
		if tunnel, err = listenUnix(tunnelSocket()); err != nil {
			return err
		}
		defer os.Remove(tunnelSocket())
	}

	m, err := newManager(cfg)
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer cancel()
	go m.detectLoop(ctx)

	s := newServer(cfg, m)
	go http.Serve(local, s.handler(false))
	// Browsers may resolve *.localhost to ::1 first.
	if local6, err := net.Listen("tcp", fmt.Sprintf("[::1]:%d", cfg.Port)); err == nil {
		go http.Serve(local6, s.handler(false))
	}
	if tunnel != nil {
		go http.Serve(tunnel, s.handler(true))
		go runCloudflared(ctx)
		log.Printf("serving %s and *.%s through the tunnel", cfg.Domain, cfg.Domain)
	}
	go http.Serve(control, controlAPI(m, cfg))
	log.Printf("via daemon ready; index at %s", cfg.localURL(""))

	<-ctx.Done()
	log.Printf("stopping services")
	m.StopAll()
	return nil
}

// runCloudflared keeps the tunnel connector alive for as long as the daemon runs.
func runCloudflared(ctx context.Context) {
	delay := time.Second
	for ctx.Err() == nil {
		started := time.Now()
		cmd := exec.CommandContext(ctx, "cloudflared", "tunnel", "--no-autoupdate", "--config", cloudflaredYML(), "run")
		cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
		cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
		cmd.WaitDelay = 5 * time.Second
		err := cmd.Run()
		if ctx.Err() != nil {
			return
		}
		if time.Since(started) > time.Minute {
			delay = time.Second
		}
		log.Printf("cloudflared exited (%v); restarting in %s", err, delay)
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		if delay *= 2; delay > 30*time.Second {
			delay = 30 * time.Second
		}
	}
}

func controlAPI(m *Manager, cfg *Config) http.Handler {
	mux := http.NewServeMux()
	fail := func(w http.ResponseWriter, status int, message string) {
		writeJSONResponse(w, status, map[string]string{"error": message})
	}
	find := func(w http.ResponseWriter, r *http.Request) *App {
		app := m.Get(r.PathValue("name"))
		if app == nil {
			fail(w, 404, fmt.Sprintf("no service named %q", r.PathValue("name")))
		}
		return app
	}
	mux.HandleFunc("GET /apps", func(w http.ResponseWriter, r *http.Request) {
		infos := []AppInfo{}
		for _, a := range m.List() {
			infos = append(infos, a.info(cfg))
		}
		writeJSONResponse(w, 200, map[string]any{"domain": cfg.Domain, "local": cfg.Local, "index": cfg.publicURL(""), "localIndex": cfg.localURL(""), "apps": infos})
	})
	mux.HandleFunc("POST /apps", func(w http.ResponseWriter, r *http.Request) {
		var spec AppSpec
		if err := json.NewDecoder(r.Body).Decode(&spec); err != nil {
			fail(w, 400, err.Error())
			return
		}
		if err := validName(spec.Name); err != nil {
			fail(w, 400, err.Error())
			return
		}
		if len(spec.Argv) == 0 || spec.Argv[0] == "" {
			fail(w, 400, "a command is required")
			return
		}
		spec.Stopped = false
		app, err := m.Put(spec)
		if err != nil {
			fail(w, 500, err.Error())
			return
		}
		writeJSONResponse(w, 200, app.info(cfg))
	})
	mux.HandleFunc("GET /apps/{name}", func(w http.ResponseWriter, r *http.Request) {
		if app := find(w, r); app != nil {
			writeJSONResponse(w, 200, app.info(cfg))
		}
	})
	mux.HandleFunc("DELETE /apps/{name}", func(w http.ResponseWriter, r *http.Request) {
		if app := find(w, r); app != nil {
			if err := m.Remove(app.spec.Name); err != nil {
				fail(w, 500, err.Error())
				return
			}
			writeJSONResponse(w, 200, map[string]string{"removed": app.spec.Name})
		}
	})
	mux.HandleFunc("POST /apps/{name}/{action}", func(w http.ResponseWriter, r *http.Request) {
		app := find(w, r)
		if app == nil {
			return
		}
		var err error
		switch r.PathValue("action") {
		case "stop":
			err = m.SetStopped(app, true)
		case "start", "restart":
			err = m.SetStopped(app, false)
		default:
			fail(w, 404, "unknown action")
			return
		}
		if err != nil {
			fail(w, 500, err.Error())
			return
		}
		writeJSONResponse(w, 200, app.info(cfg))
	})
	mux.HandleFunc("PUT /apps/{name}/actions/{action}", func(w http.ResponseWriter, r *http.Request) {
		app := find(w, r)
		if app == nil {
			return
		}
		var action ActionSpec
		if err := json.NewDecoder(r.Body).Decode(&action); err != nil {
			fail(w, 400, err.Error())
			return
		}
		action.Name = r.PathValue("action")
		if !nameRE.MatchString(action.Name) {
			fail(w, 400, fmt.Sprintf("%q cannot be an action name: use lowercase letters, digits and hyphens", action.Name))
			return
		}
		if len(action.Argv) == 0 || action.Argv[0] == "" {
			fail(w, 400, "a command is required")
			return
		}
		if err := m.PutAction(app, action); err != nil {
			fail(w, 500, err.Error())
			return
		}
		writeJSONResponse(w, 200, app.info(cfg))
	})
	mux.HandleFunc("DELETE /apps/{name}/actions/{action}", func(w http.ResponseWriter, r *http.Request) {
		app := find(w, r)
		if app == nil {
			return
		}
		found, err := m.RemoveAction(app, r.PathValue("action"))
		if err != nil {
			fail(w, 500, err.Error())
		} else if !found {
			fail(w, 404, fmt.Sprintf("%s has no action named %q", app.spec.Name, r.PathValue("action")))
		} else {
			writeJSONResponse(w, 200, app.info(cfg))
		}
	})
	// Runs the action and answers when it has finished.
	mux.HandleFunc("POST /apps/{name}/actions/{action}", func(w http.ResponseWriter, r *http.Request) {
		app := find(w, r)
		if app == nil {
			return
		}
		done, err := m.StartAction(app, r.PathValue("action"), "the command line")
		if errors.Is(err, errActionRunning) {
			fail(w, 409, r.PathValue("action")+" is already running")
		} else if err != nil {
			fail(w, 404, err.Error())
		} else {
			writeJSONResponse(w, 200, <-done)
		}
	})
	mux.HandleFunc("GET /apps/{name}/logs", func(w http.ResponseWriter, r *http.Request) {
		app := find(w, r)
		if app == nil {
			return
		}
		query := r.URL.Query()
		after, _ := strconv.ParseInt(query.Get("after"), 10, 64)
		follow := query.Get("follow") != ""
		// wait=N holds an empty answer open for up to N seconds until an entry arrives.
		wait, _ := strconv.ParseFloat(query.Get("wait"), 64)
		deadline := time.After(time.Duration(wait * float64(time.Second)))
		w.Header().Set("Content-Type", "application/x-ndjson")
		encoder := json.NewEncoder(w)
		first := true
		for {
			entries, changed := app.logsAfter(after)
			if tail, err := strconv.Atoi(query.Get("tail")); first && err == nil && tail >= 0 && len(entries) > tail {
				entries = entries[len(entries)-tail:]
			}
			first = false
			for _, entry := range entries {
				encoder.Encode(entry)
				after = entry.ID
			}
			if !follow && (len(entries) > 0 || wait <= 0) {
				return
			}
			if flusher, ok := w.(http.Flusher); ok {
				flusher.Flush()
			}
			select {
			case <-changed:
			case <-deadline:
				return
			case <-r.Context().Done():
				return
			}
		}
	})
	return mux
}
