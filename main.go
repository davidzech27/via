package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
)

const version = "0.1.0"

const help = `via — run commands as services, each at its own subdomain

  via <name> <command…>     Register a command as a service and start it,
                            served at https://<name>.<your domain>
  via ls                    List services
  via logs <name> [-f]      Show process output and browser console logs
  via url <name>            Print a service's address
  via stop|start|restart <name>
  via rm <name>             Stop a service and forget it

  via action <name> <action> [--restart] <command…>
                            Record a command as a button on the index page. It runs
                            in the service's directory and environment; --restart
                            restarts the service when the command exits 0
  via action <name> <action>         Run it now and print its output
  via action <name> <action> --rm    Forget it
  via action <name>                  List a service's actions

  via setup <domain>        Connect a Cloudflare domain and install the daemon
  via protect <email>       Put a Cloudflare login in front of the domain,
                            letting in only that email address
  via setup --local         No tunnel: services at http://<name>.localhost:7180
  via daemon                Run the daemon in the foreground
  via mcp                   Serve these operations to an agent as MCP tools (stdio)

Options for ` + "`via <name> <command…>`" + `
  --port N       Route to this port when the command listens on several
  --no-wait      Return at once instead of waiting until the service answers
  --timeout S    How long to wait (default 30 seconds)

Options for ` + "`via logs`" + `
  -f             Keep following        -n N   Start from the last N entries (default 50)

Add --json to run, ls, logs, url, stop, start, restart or action for machine-readable output.
Exit status: 0 ready, 1 error or the command crashed, 2 still starting at the timeout.
`

type exitError struct {
	code    int
	message string
}

func (e *exitError) Error() string { return e.message }

var daemonClient = &http.Client{Transport: &http.Transport{
	DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", controlSocket())
	},
}}

func call(method, path string, body, into any) error {
	var reader io.Reader
	if body != nil {
		data, _ := json.Marshal(body)
		reader = bytes.NewReader(data)
	}
	req, _ := http.NewRequest(method, "http://via"+path, reader)
	resp, err := daemonClient.Do(req)
	if err != nil {
		return errors.New("the via daemon is not running. Run `via setup`, or `via daemon` in another terminal")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		var failure struct{ Error string }
		json.NewDecoder(resp.Body).Decode(&failure)
		if failure.Error == "" {
			failure.Error = resp.Status
		}
		return errors.New(failure.Error)
	}
	if into != nil {
		return json.NewDecoder(resp.Body).Decode(into)
	}
	return nil
}

func printJSON(value any) {
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	encoder.Encode(value)
}

func address(info AppInfo) string {
	if info.URL != "" {
		return info.URL
	}
	return info.LocalURL
}

// takeFlag removes a boolean flag from args wherever it appears.
func takeFlag(args []string, names ...string) ([]string, bool) {
	found := false
	rest := args[:0:0]
	for _, arg := range args {
		match := false
		for _, name := range names {
			match = match || arg == name
		}
		if match {
			found = true
		} else {
			rest = append(rest, arg)
		}
	}
	return rest, found
}

func oneName(args []string, usage string) (string, error) {
	if len(args) != 1 {
		return "", errors.New("usage: " + usage)
	}
	return args[0], nil
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		code := 1
		var exit *exitError
		if errors.As(err, &exit) {
			code = exit.code
		}
		if err.Error() != "" {
			fmt.Fprintln(os.Stderr, "via:", err)
		}
		os.Exit(code)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		fmt.Print(help)
		return nil
	}
	command, rest := args[0], args[1:]
	switch command {
	case "help", "--help", "-h":
		fmt.Print(help)
		return nil
	case "version", "--version":
		fmt.Println(version)
		return nil
	case "daemon":
		return runDaemon()
	case "setup":
		return runSetup(rest)
	case "protect":
		return runProtect(rest)
	case "ls", "list", "status":
		rest, asJSON := takeFlag(rest, "--json")
		if len(rest) > 0 {
			return errors.New("usage: via ls [--json]")
		}
		var state struct {
			Domain, Index, LocalIndex string
			Local                     bool
			Apps                      []AppInfo
		}
		if err := call("GET", "/apps", nil, &state); err != nil {
			return err
		}
		if asJSON {
			printJSON(map[string]any{"domain": state.Domain, "local": state.Local, "index": state.Index, "localIndex": state.LocalIndex, "apps": state.Apps})
			return nil
		}
		if len(state.Apps) == 0 {
			fmt.Println("No services. Register one with: via <name> <command…>")
			return nil
		}
		table := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(table, "NAME\tSTATUS\tPORT\tURL\tCOMMAND")
		for _, app := range state.Apps {
			port := "-"
			if app.Port != 0 {
				port = strconv.Itoa(app.Port)
			}
			fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%s\n", app.Name, app.Status, port, address(app), strings.Join(app.Command, " "))
		}
		return table.Flush()
	case "url":
		rest, asJSON := takeFlag(rest, "--json")
		rest, localOnly := takeFlag(rest, "--local")
		name, err := oneName(rest, "via url <name> [--local]")
		if err != nil {
			return err
		}
		var info AppInfo
		if err := call("GET", "/apps/"+name, nil, &info); err != nil {
			return err
		}
		switch {
		case asJSON:
			printJSON(map[string]string{"url": info.URL, "localUrl": info.LocalURL})
		case localOnly:
			fmt.Println(info.LocalURL)
		default:
			fmt.Println(address(info))
		}
		return nil
	case "stop", "start", "restart":
		rest, asJSON := takeFlag(rest, "--json")
		name, err := oneName(rest, "via "+command+" <name>")
		if err != nil {
			return err
		}
		var info AppInfo
		if err := call("POST", "/apps/"+name+"/"+command, nil, &info); err != nil {
			return err
		}
		if asJSON {
			printJSON(info)
		} else {
			fmt.Println(info.Name, info.Status)
		}
		return nil
	case "rm":
		name, err := oneName(rest, "via rm <name>")
		if err != nil {
			return err
		}
		if err := call("DELETE", "/apps/"+name, nil, nil); err != nil {
			return err
		}
		fmt.Println("removed", name)
		return nil
	case "logs":
		return runLogs(rest)
	case "action":
		return runAction(rest)
	case "mcp":
		return runMCP(os.Stdin, os.Stdout)
	}
	if strings.HasPrefix(command, "-") {
		return fmt.Errorf("unknown option %s. Run `via help`", command)
	}
	return runRegister(command, rest)
}

func runAction(args []string) error {
	const usage = "usage: via action <name> [<action> [--restart] [<command…>]] [--rm]"
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return errors.New(usage)
	}
	name, args := args[0], args[1:]
	if len(args) == 0 || (len(args) == 1 && args[0] == "--json") {
		var info AppInfo
		if err := call("GET", "/apps/"+name, nil, &info); err != nil {
			return err
		}
		if len(args) == 1 {
			printJSON(info.Actions)
			return nil
		}
		if len(info.Actions) == 0 {
			fmt.Printf("%s has no actions. Record one with: via action %s <action> <command…>\n", name, name)
			return nil
		}
		table := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(table, "ACTION\tSTATUS\tTHEN\tCOMMAND")
		for _, action := range info.Actions {
			then := "-"
			if action.Restart {
				then = "restart"
			}
			fmt.Fprintf(table, "%s\t%s\t%s\t%s\n", action.Name, action.Status, then, strings.Join(action.Command, " "))
		}
		return table.Flush()
	}
	if strings.HasPrefix(args[0], "-") {
		return errors.New(usage)
	}
	action, args := args[0], args[1:]
	path := "/apps/" + name + "/actions/" + action
	// Options come before the command, so the command keeps its own flags.
	var restart, remove, asJSON bool
	for len(args) > 0 {
		switch args[0] {
		case "--restart":
			restart = true
		case "--rm":
			remove = true
		case "--json":
			asJSON = true
		default:
			if strings.HasPrefix(args[0], "-") {
				return fmt.Errorf("unknown option %s. %s", args[0], usage)
			}
			goto parsed
		}
		args = args[1:]
	}
parsed:
	switch {
	case remove:
		if restart || len(args) > 0 {
			return errors.New(usage)
		}
		if err := call("DELETE", path, nil, nil); err != nil {
			return err
		}
		fmt.Println("removed", action, "from", name)
		return nil
	case len(args) > 0:
		var info AppInfo
		if err := call("PUT", path, ActionSpec{Argv: args, Restart: restart}, &info); err != nil {
			return err
		}
		if asJSON {
			printJSON(info.Actions)
			return nil
		}
		fmt.Printf("%s has a %s button on the index page", name, action)
		if restart {
			fmt.Printf("; %s restarts when it succeeds", name)
		}
		fmt.Println()
		return nil
	case restart:
		return errors.New("--restart needs a command: via action " + name + " " + action + " --restart <command…>")
	}
	var result ActionResult
	if err := call("POST", path, nil, &result); err != nil {
		return err
	}
	if asJSON {
		printJSON(result)
	} else {
		for _, line := range result.Output {
			fmt.Println(line)
		}
	}
	if result.ExitCode != 0 {
		return &exitError{1, fmt.Sprintf("%s failed (exit %d)", action, result.ExitCode)}
	}
	if !asJSON && result.Restarted {
		fmt.Println("restarted", name)
	}
	return nil
}

func runLogs(args []string) error {
	args, asJSON := takeFlag(args, "--json")
	args, follow := takeFlag(args, "-f", "--follow")
	tail := 50
	var names []string
	for i := 0; i < len(args); i++ {
		if args[i] == "-n" && i+1 < len(args) {
			n, err := strconv.Atoi(args[i+1])
			if err != nil || n < 0 {
				return errors.New("-n needs a number")
			}
			tail = n
			i++
		} else {
			names = append(names, args[i])
		}
	}
	name, err := oneName(names, "via logs <name> [-f] [-n N] [--json]")
	if err != nil {
		return err
	}
	path := fmt.Sprintf("/apps/%s/logs?tail=%d", name, tail)
	if follow {
		path += "&follow=1"
	}
	req, _ := http.NewRequest("GET", "http://via"+path, nil)
	resp, err := daemonClient.Do(req)
	if err != nil {
		return errors.New("the via daemon is not running. Run `via setup`, or `via daemon` in another terminal")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		var failure struct{ Error string }
		json.NewDecoder(resp.Body).Decode(&failure)
		return errors.New(failure.Error)
	}
	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 64<<10), 1<<20)
	for scanner.Scan() {
		if asJSON {
			fmt.Println(scanner.Text())
			continue
		}
		var entry LogEntry
		if json.Unmarshal(scanner.Bytes(), &entry) == nil {
			fmt.Println(formatEntry(entry))
		}
	}
	return nil
}

func formatEntry(entry LogEntry) string {
	source := entry.Source
	if entry.Level != "" {
		source += "." + entry.Level
	}
	return fmt.Sprintf("%s %-13s %s", entry.Time.Local().Format("15:04:05"), source, entry.Text)
}

func runRegister(name string, args []string) error {
	if err := validName(name); err != nil {
		return err
	}
	spec := AppSpec{Name: name, Env: os.Environ()}
	wait, asJSON, timeout := true, false, 30.0
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		flag := args[0]
		args = args[1:]
		if flag == "--" {
			break
		}
		switch flag {
		case "--no-wait":
			wait = false
		case "--json":
			asJSON = true
		case "--port", "--timeout":
			if len(args) == 0 {
				return fmt.Errorf("%s needs a value", flag)
			}
			value, err := strconv.ParseFloat(args[0], 64)
			args = args[1:]
			if flag == "--port" {
				if err != nil || value < 1 || value > 65535 || value != float64(int(value)) {
					return errors.New("--port needs a port between 1 and 65535")
				}
				spec.Port = int(value)
			} else {
				if err != nil || value < 0 {
					return errors.New("--timeout needs a number of seconds")
				}
				timeout = value
			}
		default:
			return fmt.Errorf("unknown option %s. Run `via help`", flag)
		}
	}
	if len(args) == 0 {
		return fmt.Errorf("%q is not a via command, and registering a service needs a command: via %s <command…>", name, name)
	}
	spec.Argv = args
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	spec.Cwd = cwd

	info, err := register(spec, wait, timeout)
	if err != nil {
		return err
	}
	if asJSON {
		printJSON(info)
	} else {
		fmt.Printf("%s  %s  %s\n", info.Name, info.Status, address(info))
		if info.URL != "" {
			fmt.Printf("local: %s\n", info.LocalURL)
		}
	}
	if !wait || info.Status == "ready" {
		return nil
	}
	if info.Restarts > 0 || info.Status == "crashed" {
		entries, _ := fetchLogs(name, "tail=15")
		for _, entry := range entries {
			fmt.Fprintln(os.Stderr, formatEntry(entry))
		}
		return &exitError{1, "the command exited; via keeps retrying it. Fix it and register again, or `via rm " + name + "`"}
	}
	return &exitError{2, fmt.Sprintf("%s is running but has not answered on a port yet. Check `via logs %s`", name, name)}
}

// register hands a command to the daemon and, if asked, waits until it
// answers on a port, crashes, or the timeout passes.
func register(spec AppSpec, wait bool, timeout float64) (AppInfo, error) {
	var info AppInfo
	if err := call("POST", "/apps", spec, &info); err != nil {
		return info, err
	}
	deadline := time.Now().Add(time.Duration(timeout * float64(time.Second)))
	for wait && info.Status == "starting" && info.Restarts == 0 && time.Now().Before(deadline) {
		time.Sleep(200 * time.Millisecond)
		if err := call("GET", "/apps/"+spec.Name, nil, &info); err != nil {
			return info, err
		}
	}
	return info, nil
}

func fetchLogs(name, query string) ([]LogEntry, error) {
	req, _ := http.NewRequest("GET", "http://via/apps/"+name+"/logs?"+query, nil)
	resp, err := daemonClient.Do(req)
	if err != nil {
		return nil, errors.New("the via daemon is not running. Run `via setup`, or `via daemon` in another terminal")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		var failure struct{ Error string }
		json.NewDecoder(resp.Body).Decode(&failure)
		return nil, errors.New(failure.Error)
	}
	entries := []LogEntry{}
	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 64<<10), 1<<20)
	for scanner.Scan() {
		var entry LogEntry
		if json.Unmarshal(scanner.Bytes(), &entry) == nil {
			entries = append(entries, entry)
		}
	}
	return entries, nil
}
