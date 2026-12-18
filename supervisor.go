package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	maxLogEntries = 1000
	maxLogBytes   = 16 << 10
	maxLogFile    = 5 << 20
)

// AppSpec is what `via <name> <command…>` records; it survives daemon restarts.
type AppSpec struct {
	Name    string       `json:"name"`
	Argv    []string     `json:"argv"`
	Cwd     string       `json:"cwd"`
	Env     []string     `json:"env"`
	Port    int          `json:"port,omitempty"`
	Stopped bool         `json:"stopped,omitempty"`
	Actions []ActionSpec `json:"actions,omitempty"`
}

type LogEntry struct {
	ID     int64     `json:"id"`
	Time   time.Time `json:"time"`
	Source string    `json:"source"` // stdout, stderr, browser, action, system
	Level  string    `json:"level,omitempty"`
	Text   string    `json:"text"`
}

type AppInfo struct {
	Name     string       `json:"name"`
	Status   string       `json:"status"` // starting, ready, crashed, stopped
	Command  []string     `json:"command"`
	Cwd      string       `json:"cwd"`
	PID      int          `json:"pid,omitempty"`
	Port     int          `json:"port,omitempty"`
	URL      string       `json:"url,omitempty"`
	LocalURL string       `json:"localUrl"`
	Restarts int          `json:"restarts"`
	Actions  []ActionInfo `json:"actions"`
}

type App struct {
	mu           sync.Mutex
	spec         AppSpec
	status       string
	pid          int
	target       *url.URL
	probing      bool
	gen          int
	done         chan struct{} // closed when the current process has exited
	wake         chan struct{} // closed to interrupt a restart delay
	logs         []LogEntry
	nextID       int64
	changed      chan struct{} // closed whenever a log entry is added
	file         *os.File
	fileSize     int64
	filePath     string
	restarts     int
	actionStatus map[string]string // action name -> running or failed; idle when absent
}

func newApp(spec AppSpec, logDir string) *App {
	a := &App{spec: spec, status: "stopped", wake: make(chan struct{}), changed: make(chan struct{})}
	a.filePath = filepath.Join(logDir, spec.Name+".log")
	if data, err := os.ReadFile(a.filePath); err == nil {
		lines := bytes.Split(bytes.TrimSpace(data), []byte("\n"))
		if len(lines) > maxLogEntries {
			lines = lines[len(lines)-maxLogEntries:]
		}
		for _, line := range lines {
			var e LogEntry
			if json.Unmarshal(line, &e) == nil && e.ID > 0 {
				a.logs = append(a.logs, e)
				a.nextID = e.ID
			}
		}
		a.fileSize = int64(len(data))
	}
	a.file, _ = os.OpenFile(a.filePath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	return a
}

func (a *App) log(source, level, text string) {
	text = string(bytes.TrimRight([]byte(text), "\r\n"))
	if len(text) > maxLogBytes {
		text = text[:maxLogBytes] + "…"
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.nextID++
	e := LogEntry{ID: a.nextID, Time: time.Now().UTC(), Source: source, Level: level, Text: text}
	a.logs = append(a.logs, e)
	if len(a.logs) > maxLogEntries {
		a.logs = append([]LogEntry(nil), a.logs[len(a.logs)-maxLogEntries:]...)
	}
	if a.file != nil {
		if a.fileSize > maxLogFile {
			a.file.Close()
			os.Rename(a.filePath, a.filePath+".1")
			a.file, _ = os.OpenFile(a.filePath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
			a.fileSize = 0
		}
		if line, err := json.Marshal(e); err == nil && a.file != nil {
			n, _ := a.file.Write(append(line, '\n'))
			a.fileSize += int64(n)
		}
	}
	close(a.changed)
	a.changed = make(chan struct{})
}

// logsAfter returns entries newer than id and a channel closed on the next entry.
func (a *App) logsAfter(id int64) ([]LogEntry, <-chan struct{}) {
	a.mu.Lock()
	defer a.mu.Unlock()
	i := sort.Search(len(a.logs), func(i int) bool { return a.logs[i].ID > id })
	return append([]LogEntry(nil), a.logs[i:]...), a.changed
}

func (a *App) pump(r *os.File, source string) {
	defer r.Close()
	br := bufio.NewReaderSize(r, 64<<10)
	var line []byte
	for {
		chunk, more, err := br.ReadLine()
		if len(line) <= maxLogBytes {
			line = append(line, chunk...)
		}
		if err != nil {
			if len(line) > 0 {
				a.log(source, "", string(line))
			}
			return
		}
		if !more {
			a.log(source, "", string(line))
			line = line[:0]
		}
	}
}

func (a *App) Start() {
	a.mu.Lock()
	a.gen++
	gen := a.gen
	a.status = "starting"
	a.mu.Unlock()
	go a.loop(gen)
}

// Stop ends the process group and waits for it to exit.
func (a *App) Stop() {
	a.mu.Lock()
	a.gen++
	pid, done := a.pid, a.done
	a.pid, a.target, a.status = 0, nil, "stopped"
	close(a.wake)
	a.wake = make(chan struct{})
	a.mu.Unlock()
	if pid == 0 {
		return
	}
	syscall.Kill(-pid, syscall.SIGTERM)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		syscall.Kill(-pid, syscall.SIGKILL)
		<-done
	}
	// The leader is gone; make sure nothing in its group lingers on the port.
	syscall.Kill(-pid, syscall.SIGKILL)
	a.log("system", "", "stopped")
}

func (a *App) current(gen int) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.gen == gen
}

func (a *App) loop(gen int) {
	delay := time.Second
	for {
		a.mu.Lock()
		if a.gen != gen {
			a.mu.Unlock()
			return
		}
		spec, wake := a.spec, a.wake
		a.mu.Unlock()

		started := time.Now()
		if err := a.runOnce(gen, spec); err != nil {
			a.log("system", "error", err.Error())
		}
		a.mu.Lock()
		if a.gen != gen {
			a.mu.Unlock()
			return
		}
		a.pid, a.target, a.status = 0, nil, "crashed"
		a.restarts++
		a.mu.Unlock()

		if time.Since(started) > 30*time.Second {
			delay = time.Second
		}
		a.log("system", "", fmt.Sprintf("restarting in %s", delay))
		select {
		case <-time.After(delay):
		case <-wake:
			return
		}
		if delay *= 2; delay > 30*time.Second {
			delay = 30 * time.Second
		}
	}
}

func (a *App) runOnce(gen int, spec AppSpec) error {
	cmd := exec.Command(spec.Argv[0], spec.Argv[1:]...)
	cmd.Dir, cmd.Env = spec.Cwd, spec.Env
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	outR, outW, err := os.Pipe()
	if err != nil {
		return err
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		outR.Close()
		outW.Close()
		return err
	}
	cmd.Stdout, cmd.Stderr = outW, errW
	err = cmd.Start()
	outW.Close()
	errW.Close()
	if err != nil {
		outR.Close()
		errR.Close()
		return fmt.Errorf("could not start: %w", err)
	}
	done := make(chan struct{})
	a.mu.Lock()
	if a.gen != gen { // stopped while the process was being created
		a.mu.Unlock()
		syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		cmd.Wait()
		outR.Close()
		errR.Close()
		return nil
	}
	a.pid, a.done, a.status = cmd.Process.Pid, done, "starting"
	a.mu.Unlock()
	go a.pump(outR, "stdout")
	go a.pump(errR, "stderr")
	werr := cmd.Wait()
	close(done)
	if !a.current(gen) {
		return nil
	}
	var exit *exec.ExitError
	if errors.As(werr, &exit) {
		return fmt.Errorf("exited: %s", exit.ProcessState)
	}
	return errors.New("exited with status 0")
}

func (a *App) info(cfg *Config) AppInfo {
	a.mu.Lock()
	defer a.mu.Unlock()
	info := AppInfo{Name: a.spec.Name, Status: a.status, Command: a.spec.Argv, Cwd: a.spec.Cwd, PID: a.pid, Restarts: a.restarts,
		URL: cfg.publicURL(a.spec.Name), LocalURL: cfg.localURL(a.spec.Name), Actions: a.actionInfos()}
	if a.target != nil {
		fmt.Sscanf(a.target.Port(), "%d", &info.Port)
	}
	return info
}

func (a *App) currentTarget() *url.URL {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.target
}

// Manager owns the registered apps and their persisted specs.
type Manager struct {
	mu   sync.Mutex
	apps map[string]*App
	cfg  *Config
	dir  string
}

func newManager(cfg *Config) (*Manager, error) {
	m := &Manager{apps: map[string]*App{}, cfg: cfg, dir: homeDir()}
	if err := os.MkdirAll(filepath.Join(m.dir, "logs"), 0o700); err != nil {
		return nil, err
	}
	var specs []AppSpec
	if data, err := os.ReadFile(filepath.Join(m.dir, "apps.json")); err == nil {
		if err := json.Unmarshal(data, &specs); err != nil {
			return nil, fmt.Errorf("apps.json: %w", err)
		}
	}
	for _, spec := range specs {
		a := newApp(spec, filepath.Join(m.dir, "logs"))
		m.apps[spec.Name] = a
		if !spec.Stopped {
			a.Start()
		}
	}
	return m, nil
}

func (m *Manager) save() error { // caller holds m.mu
	specs := []AppSpec{}
	for _, a := range m.apps {
		a.mu.Lock()
		specs = append(specs, a.spec)
		a.mu.Unlock()
	}
	sort.Slice(specs, func(i, j int) bool { return specs[i].Name < specs[j].Name })
	return writeJSON(filepath.Join(m.dir, "apps.json"), specs)
}

func (m *Manager) Get(name string) *App {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.apps[name]
}

func (m *Manager) List() []*App {
	m.mu.Lock()
	defer m.mu.Unlock()
	list := make([]*App, 0, len(m.apps))
	for _, a := range m.apps {
		list = append(list, a)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].spec.Name < list[j].spec.Name })
	return list
}

// Put registers a command under a name, replacing and restarting any previous
// one. Actions recorded for the name are kept.
func (m *Manager) Put(spec AppSpec) (*App, error) {
	a := m.Get(spec.Name)
	if a != nil {
		a.Stop()
		a.mu.Lock()
		spec.Actions = a.spec.Actions
		a.spec, a.restarts = spec, 0
		a.mu.Unlock()
	} else {
		a = newApp(spec, filepath.Join(m.dir, "logs"))
	}
	m.mu.Lock()
	m.apps[spec.Name] = a
	err := m.save()
	m.mu.Unlock()
	a.log("system", "", "registered: "+strings.Join(spec.Argv, " "))
	a.Start()
	return a, err
}

func (m *Manager) SetStopped(a *App, stopped bool) error {
	a.Stop()
	a.mu.Lock()
	a.spec.Stopped = stopped
	a.restarts = 0
	a.mu.Unlock()
	m.mu.Lock()
	err := m.save()
	m.mu.Unlock()
	if !stopped {
		a.Start()
	}
	return err
}

func (m *Manager) Remove(name string) error {
	a := m.Get(name)
	if a == nil {
		return nil
	}
	a.Stop()
	m.mu.Lock()
	delete(m.apps, name)
	err := m.save()
	m.mu.Unlock()
	os.Remove(a.filePath)
	os.Remove(a.filePath + ".1")
	return err
}

func (m *Manager) StopAll() {
	var wg sync.WaitGroup
	for _, a := range m.List() {
		wg.Add(1)
		go func() { defer wg.Done(); a.Stop() }()
	}
	wg.Wait()
}
