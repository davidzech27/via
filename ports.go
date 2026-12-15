package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"net/url"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type procInfo struct{ parent, group int }

type listener struct {
	pid  int
	host string // loopback address to dial, already bracketed for IPv6
	port int
}

func scanProcs() (map[int]procInfo, error) {
	out, err := exec.Command("ps", "-axo", "pid=,ppid=,pgid=").Output()
	if err != nil {
		return nil, fmt.Errorf("ps: %w", err)
	}
	tree := map[int]procInfo{}
	for _, line := range strings.Split(string(out), "\n") {
		var pid, parent, group int
		if n, _ := fmt.Sscan(line, &pid, &parent, &group); n == 3 {
			tree[pid] = procInfo{parent, group}
		}
	}
	return tree, nil
}

// ownedPIDs is the root's process group plus every descendant of a member.
func ownedPIDs(tree map[int]procInfo, root int) map[int]bool {
	owned := map[int]bool{root: true}
	for pid, info := range tree {
		if info.group == root {
			owned[pid] = true
		}
	}
	for changed := true; changed; {
		changed = false
		for pid, info := range tree {
			if !owned[pid] && owned[info.parent] {
				owned[pid] = true
				changed = true
			}
		}
	}
	return owned
}

func scanListeners() ([]listener, error) {
	if path, err := exec.LookPath("lsof"); err == nil {
		// lsof exits 1 when nothing matches; the output is still what we want.
		out, _ := exec.Command(path, "-nP", "-iTCP", "-sTCP:LISTEN", "-Fpnt").Output()
		return parseLsof(string(out)), nil
	}
	if path, err := exec.LookPath("ss"); err == nil {
		out, err := exec.Command(path, "-ltnpH").Output()
		if err != nil {
			return nil, fmt.Errorf("ss: %w", err)
		}
		return parseSS(string(out)), nil
	}
	return nil, fmt.Errorf("neither lsof nor ss is installed; cannot find listening ports")
}

func splitHostPort(addr string) (string, int, bool) {
	i := strings.LastIndex(addr, ":")
	if i < 0 {
		return "", 0, false
	}
	port, err := strconv.Atoi(addr[i+1:])
	if err != nil {
		return "", 0, false
	}
	return addr[:i], port, true
}

func parseLsof(out string) []listener {
	var list []listener
	pid, v6 := 0, false
	for _, line := range strings.Split(out, "\n") {
		if line == "" {
			continue
		}
		switch line[0] {
		case 'p':
			pid, _ = strconv.Atoi(line[1:])
		case 't':
			v6 = line[1:] == "IPv6"
		case 'n':
			host, port, ok := splitHostPort(line[1:])
			if !ok || pid == 0 {
				continue
			}
			if host == "*" || host == "0.0.0.0" || host == "[::]" {
				host = "127.0.0.1"
				if v6 {
					host = "[::1]"
				}
			}
			list = append(list, listener{pid, host, port})
		}
	}
	return list
}

var ssPID = regexp.MustCompile(`pid=(\d+)`)

func parseSS(out string) []listener {
	var list []listener
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		host, port, ok := splitHostPort(fields[3])
		if !ok {
			continue
		}
		if i := strings.Index(host, "%"); i >= 0 { // 127.0.0.53%lo
			host = host[:i]
		}
		switch host {
		case "*", "0.0.0.0":
			host = "127.0.0.1"
		case "[::]":
			host = "[::1]"
		}
		for _, match := range ssPID.FindAllStringSubmatch(line, -1) {
			pid, _ := strconv.Atoi(match[1])
			list = append(list, listener{pid, host, port})
		}
	}
	return list
}

var probeClient = &http.Client{
	Timeout:       2 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	Transport:     &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DisableKeepAlives: true},
}

// probe reports whether address answers HTTP or HTTPS, and whether it served HTML.
func probe(address string) (scheme string, html bool) {
	try := func(scheme string) (ok bool, status int, html bool) {
		resp, err := probeClient.Get(scheme + "://" + address + "/")
		if err != nil {
			return false, 0, false
		}
		resp.Body.Close()
		return true, resp.StatusCode, strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html")
	}
	ok, status, isHTML := try("http")
	if ok && status != http.StatusBadRequest {
		return "http", isHTML
	}
	if okTLS, _, htmlTLS := try("https"); okTLS {
		return "https", htmlTLS
	}
	if ok {
		return "http", isHTML
	}
	return "", false
}

// detectLoop keeps each running app's proxy target pointed at a port it listens on.
func (m *Manager) detectLoop(ctx context.Context) {
	warned := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
		type running struct {
			app *App
			pid int
		}
		var apps []running
		for _, a := range m.List() {
			a.mu.Lock()
			if a.pid > 0 && !a.probing {
				apps = append(apps, running{a, a.pid})
			}
			a.mu.Unlock()
		}
		if len(apps) == 0 {
			continue
		}
		tree, err := scanProcs()
		var listeners []listener
		if err == nil {
			listeners, err = scanListeners()
		}
		if err != nil {
			if !warned {
				warned = true
				for _, r := range apps {
					r.app.log("system", "error", err.Error())
				}
			}
			continue
		}
		for _, r := range apps {
			owned := ownedPIDs(tree, r.pid)
			seen := map[string]bool{}
			var candidates []listener
			for _, l := range listeners {
				key := l.host + ":" + strconv.Itoa(l.port)
				if owned[l.pid] && !seen[key] {
					seen[key] = true
					candidates = append(candidates, l)
				}
			}
			r.app.updateTarget(r.pid, candidates)
		}
	}
}

func (a *App) updateTarget(pid int, candidates []listener) {
	a.mu.Lock()
	if a.pid != pid {
		a.mu.Unlock()
		return
	}
	hint := a.spec.Port
	if a.target != nil {
		for _, l := range candidates {
			if a.target.Host == l.host+":"+strconv.Itoa(l.port) {
				a.mu.Unlock()
				return // still listening where we already route
			}
		}
		a.target, a.status = nil, "starting"
	}
	if hint != 0 {
		var match []listener
		for _, l := range candidates {
			if l.port == hint {
				match = append(match, l)
			}
		}
		candidates = match
	}
	if len(candidates) == 0 {
		a.mu.Unlock()
		return
	}
	a.probing = true
	a.mu.Unlock()

	go func() {
		sort.Slice(candidates, func(i, j int) bool { return candidates[i].port < candidates[j].port })
		var chosen *url.URL
		for _, l := range candidates {
			address := l.host + ":" + strconv.Itoa(l.port)
			scheme, html := probe(address)
			if scheme == "" {
				continue
			}
			if chosen == nil || html {
				chosen = &url.URL{Scheme: scheme, Host: address}
			}
			if html {
				break
			}
		}
		a.mu.Lock()
		a.probing = false
		set := chosen != nil && a.pid == pid
		if set {
			a.target, a.status = chosen, "ready"
		}
		a.mu.Unlock()
		if set {
			a.log("system", "", "serving "+chosen.String())
		}
	}()
}
