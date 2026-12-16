package main

import (
	"bufio"
	"compress/gzip"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWebSocketUpgrade(t *testing.T) {
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") != "websocket" || r.Header.Get("Origin") != "http://"+r.Host {
			t.Errorf("upgrade headers at the app: Upgrade=%q Origin=%q Host=%q", r.Header.Get("Upgrade"), r.Header.Get("Origin"), r.Host)
		}
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		rw.Flush()
		io.Copy(conn, rw) // echo raw bytes both ways after the handshake
	})
	s := testServer(t, &Config{Domain: "localhost", Local: true, Port: 7180}, upstream)
	front := httptest.NewServer(s.handler(false))
	defer front.Close()

	conn, err := net.Dial("tcp", front.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprint(conn, "GET /socket HTTP/1.1\r\nHost: web.localhost:7180\r\nOrigin: http://web.localhost:7180\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, nil)
	if err != nil || resp.StatusCode != 101 {
		t.Fatalf("handshake: %v %v", resp, err)
	}
	for _, message := range []string{"ping-1", "ping-2"} {
		fmt.Fprint(conn, message)
		got := make([]byte, len(message))
		if _, err := io.ReadFull(reader, got); err != nil || string(got) != message {
			t.Fatalf("echo %q: got %q, %v", message, got, err)
		}
	}
}

// A streamed response must arrive piece by piece, not when the app finishes.
func TestStreamingIsNotBuffered(t *testing.T) {
	release := make(chan struct{})
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: one\n\n")
		w.(http.Flusher).Flush()
		<-release
		fmt.Fprint(w, "data: two\n\n")
	})
	s := testServer(t, &Config{Domain: "localhost", Local: true, Port: 7180}, upstream)
	front := httptest.NewServer(s.handler(false))
	defer front.Close()

	req, _ := http.NewRequest("GET", front.URL+"/events", nil)
	req.Host = "web.localhost:7180"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	reader := bufio.NewReader(resp.Body)
	first := make(chan string, 1)
	go func() { line, _ := reader.ReadString('\n'); first <- line }()
	select {
	case line := <-first:
		if line != "data: one\n" {
			t.Fatalf("first event = %q", line)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the first event was held back until the response ended")
	}
	close(release)
	rest, _ := io.ReadAll(reader)
	if !strings.Contains(string(rest), "data: two") {
		t.Fatalf("second event missing: %q", rest)
	}
}

func TestCompressedHTMLIsInjected(t *testing.T) {
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			t.Errorf("app was not offered gzip: %q", r.Header.Get("Accept-Encoding"))
		}
		w.Header().Set("Content-Encoding", "gzip")
		zw := gzip.NewWriter(w)
		fmt.Fprint(zw, "<html><head><title>z</title></head></html>")
		zw.Close()
	})
	s := testServer(t, &Config{Domain: "localhost", Local: true, Port: 7180}, upstream)
	rec := get(s.handler(false), "web.localhost:7180", "/", map[string]string{"Accept": "text/html", "Accept-Encoding": "br, gzip"})
	if rec.Header().Get("Content-Encoding") != "" || rec.Body.String() != "<html><head>"+scriptTag+"<title>z</title></head></html>" {
		t.Fatalf("encoding=%q body=%q", rec.Header().Get("Content-Encoding"), rec.Body)
	}
}

// Has cloudflared itself check the configuration `via setup` writes.
func TestTunnelConfigValidates(t *testing.T) {
	cloudflared, err := exec.LookPath("cloudflared")
	if err != nil {
		t.Skip("cloudflared is not installed")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "cloudflared.yml")
	yml := tunnelConfig("6ff42ae2-765d-4adf-8112-31c55c1551ef", filepath.Join(dir, "creds.json"), "example.com", filepath.Join(dir, "tunnel.sock"))
	if err := os.WriteFile(path, []byte(yml), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(cloudflared, "tunnel", "--config", path, "ingress", "validate").CombinedOutput(); err != nil {
		t.Fatalf("cloudflared rejected the config: %v\n%s\n%s", err, out, yml)
	}
	for url, want := range map[string]string{"https://example.com": "unix:", "https://app.example.com/x": "unix:", "https://other.org": "http_status:404"} {
		out, _ := exec.Command(cloudflared, "tunnel", "--config", path, "ingress", "rule", url).CombinedOutput()
		if !strings.Contains(string(out), want) {
			t.Errorf("%s should route to %s:\n%s", url, want, out)
		}
	}
}
