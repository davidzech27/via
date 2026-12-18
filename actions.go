package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// An action is a command recorded for a service with `via action`. The index
// page shows a button for each one; it can run them but never define them.
type ActionSpec struct {
	Name    string   `json:"name"`
	Argv    []string `json:"argv"`
	Restart bool     `json:"restart,omitempty"` // restart the service when the command exits 0
}

type ActionInfo struct {
	Name    string   `json:"name"`
	Command []string `json:"command"`
	Restart bool     `json:"restart"`
	Status  string   `json:"status"` // idle, running, failed (the last run did not exit 0)
}

type ActionResult struct {
	Name      string   `json:"name"`
	ExitCode  int      `json:"exitCode"`
	Seconds   float64  `json:"seconds"`
	Restarted bool     `json:"restarted"`
	Output    []string `json:"output"`
}

const actionTimeout = 10 * time.Minute

var errActionRunning = errors.New("already running")

func (a *App) action(name string) (ActionSpec, bool) { // caller holds a.mu
	for _, action := range a.spec.Actions {
		if action.Name == name {
			return action, true
		}
	}
	return ActionSpec{}, false
}

func (a *App) actionInfos() []ActionInfo { // caller holds a.mu
	infos := []ActionInfo{}
	for _, action := range a.spec.Actions {
		status := a.actionStatus[action.Name]
		if status == "" {
			status = "idle"
		}
		infos = append(infos, ActionInfo{Name: action.Name, Command: action.Argv, Restart: action.Restart, Status: status})
	}
	return infos
}

// PutAction records an action, replacing one of the same name.
func (m *Manager) PutAction(a *App, action ActionSpec) error {
	a.mu.Lock()
	actions := []ActionSpec{}
	replaced := false
	for _, existing := range a.spec.Actions {
		if existing.Name == action.Name {
			existing, replaced = action, true
		}
		actions = append(actions, existing)
	}
	if !replaced {
		actions = append(actions, action)
	}
	a.spec.Actions = actions
	if a.actionStatus[action.Name] == "failed" {
		delete(a.actionStatus, action.Name)
	}
	a.mu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.save()
}

func (m *Manager) RemoveAction(a *App, name string) (bool, error) {
	a.mu.Lock()
	actions := []ActionSpec{}
	for _, existing := range a.spec.Actions {
		if existing.Name != name {
			actions = append(actions, existing)
		}
	}
	found := len(actions) != len(a.spec.Actions)
	a.spec.Actions = actions
	a.mu.Unlock()
	if !found {
		return false, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return true, m.save()
}

// StartAction runs an action in the background and delivers its result on the
// returned channel. One action runs at most once at a time.
func (m *Manager) StartAction(a *App, name, origin string) (<-chan ActionResult, error) {
	a.mu.Lock()
	action, ok := a.action(name)
	if !ok {
		a.mu.Unlock()
		return nil, fmt.Errorf("%s has no action named %q", a.spec.Name, name)
	}
	if a.actionStatus[name] == "running" {
		a.mu.Unlock()
		return nil, errActionRunning
	}
	if a.actionStatus == nil {
		a.actionStatus = map[string]string{}
	}
	a.actionStatus[name] = "running"
	spec := a.spec
	a.mu.Unlock()

	done := make(chan ActionResult, 1)
	go func() {
		result := m.runAction(a, spec, action, origin)
		a.mu.Lock()
		if result.ExitCode == 0 {
			delete(a.actionStatus, name)
		} else {
			a.actionStatus[name] = "failed"
		}
		a.mu.Unlock()
		done <- result
	}()
	return done, nil
}

func (m *Manager) runAction(a *App, spec AppSpec, action ActionSpec, origin string) ActionResult {
	a.log("system", "", fmt.Sprintf("%s requested from %s", action.Name, origin))
	a.mu.Lock()
	firstID := a.nextID
	a.mu.Unlock()
	a.log("action", "", "$ "+strings.Join(action.Argv, " "))

	started := time.Now()
	exitCode, err := a.execAction(spec, action)
	result := ActionResult{Name: action.Name, ExitCode: exitCode, Seconds: time.Since(started).Seconds(), Output: []string{}}
	entries, _ := a.logsAfter(firstID)
	for _, entry := range entries {
		if entry.Source == "action" {
			result.Output = append(result.Output, entry.Text)
		}
	}

	a.mu.Lock()
	stopped := a.spec.Stopped
	a.mu.Unlock()
	took := fmt.Sprintf("in %.1fs", result.Seconds)
	switch {
	case err != nil:
		a.log("system", "error", fmt.Sprintf("%s failed %s: %v", action.Name, took, err)+notRestarted(spec.Name, action))
	case exitCode != 0:
		a.log("system", "error", fmt.Sprintf("%s failed %s (exit %d)", action.Name, took, exitCode)+notRestarted(spec.Name, action))
	case action.Restart && stopped:
		a.log("system", "", fmt.Sprintf("%s finished %s (exit 0); %s is stopped, so it was not restarted", action.Name, took, spec.Name))
	case action.Restart && m.Get(spec.Name) == a:
		a.log("system", "", fmt.Sprintf("%s finished %s (exit 0); restarting %s", action.Name, took, spec.Name))
		if err := m.SetStopped(a, false); err != nil {
			a.log("system", "error", err.Error())
		}
		result.Restarted = true
	default:
		a.log("system", "", fmt.Sprintf("%s finished %s (exit 0)", action.Name, took))
	}
	return result
}

func notRestarted(service string, action ActionSpec) string {
	if action.Restart {
		return "; " + service + " was not restarted"
	}
	return ""
}

// execAction runs the command in the service's directory and environment, with
// its output in the service's log. The error is set when there is no exit code
// to report: the command could not start, was killed, or ran out of time.
func (a *App) execAction(spec AppSpec, action ActionSpec) (int, error) {
	cmd := exec.Command(action.Argv[0], action.Argv[1:]...)
	cmd.Dir, cmd.Env = spec.Cwd, spec.Env
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	r, w, err := os.Pipe()
	if err != nil {
		return -1, err
	}
	cmd.Stdout, cmd.Stderr = w, w
	err = cmd.Start()
	w.Close()
	if err != nil {
		r.Close()
		return -1, fmt.Errorf("could not start: %w", err)
	}
	pumped := make(chan struct{})
	go func() { a.pump(r, "action"); close(pumped) }()
	var timedOut atomic.Bool
	timer := time.AfterFunc(actionTimeout, func() {
		timedOut.Store(true)
		syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	})
	werr := cmd.Wait()
	timer.Stop()
	// Anything the command left behind would hold the log pipe open.
	syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	<-pumped
	if timedOut.Load() {
		return -1, fmt.Errorf("stopped after %s", actionTimeout)
	}
	if code := cmd.ProcessState.ExitCode(); code >= 0 {
		return code, nil
	}
	return -1, werr
}
