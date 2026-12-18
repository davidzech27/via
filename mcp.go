package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"sync"
	"time"
)

// `via mcp` exposes the daemon to an agent as Model Context Protocol tools
// over stdio (newline-delimited JSON-RPC 2.0).

type object = map[string]any

func prop(kind, description string) object { return object{"type": kind, "description": description} }

var appSchema = object{"type": "object", "properties": object{
	"name": prop("string", "Service name and subdomain"), "status": prop("string", "starting, ready, crashed or stopped"),
	"command": object{"type": "array", "items": object{"type": "string"}}, "cwd": prop("string", ""),
	"pid": prop("integer", ""), "port": prop("integer", "Port the command listens on, once ready"),
	"url":        prop("string", "Public address; requires a Cloudflare Access login"),
	"localUrl":   prop("string", "Address on this machine; needs no login. Fetch this one."),
	"restarts":   prop("integer", "Times the command has exited and been restarted"),
	"actions":    object{"type": "array", "items": object{"type": "object"}, "description": "Commands recorded with `via action`, each with name, command, restart and status"},
	"recentLogs": object{"type": "array", "items": object{"type": "object"}, "description": "Last log entries, included when the command crashed"},
}}

var nameOnly = object{"type": "object", "required": []string{"name"}, "properties": object{"name": prop("string", "Service name")}}

var mcpTools = []object{
	{"name": "via_run", "title": "Run a command as a service",
		"description": "Register a command as a long-running service and start it. It is served at its own subdomain, restarted if it exits, and survives reboots. Waits until the command answers on a port. Replaces any service with the same name. Use for dev servers and web apps, not one-off commands. No shell is involved: pass [\"sh\",\"-c\",\"…\"] for shell syntax.",
		"inputSchema": object{"type": "object", "required": []string{"name", "command"}, "properties": object{
			"name":            prop("string", "Service name; becomes the subdomain. Lowercase letters, digits and hyphens."),
			"command":         object{"type": "array", "items": object{"type": "string"}, "minItems": 1, "description": "Program and arguments, e.g. [\"bun\",\"dev\"]"},
			"cwd":             prop("string", "Absolute working directory. Defaults to the directory the MCP server was started in."),
			"port":            prop("integer", "Route to this port when the command listens on several. Usually unnecessary: the port is detected."),
			"timeout_seconds": prop("number", "How long to wait for the service to answer. Default 30. 0 returns at once."),
		}},
		"outputSchema": appSchema},
	{"name": "via_list", "title": "List services", "description": "List every registered service with its status, port and addresses.",
		"inputSchema":  object{"type": "object", "properties": object{}},
		"outputSchema": object{"type": "object", "properties": object{"domain": prop("string", ""), "index": prop("string", "Address of the index page"), "apps": object{"type": "array", "items": appSchema}}},
		"annotations":  object{"readOnlyHint": true}},
	{"name": "via_logs", "title": "Read a service's logs",
		"description": "Read a service's log: its stdout and stderr, plus console output, uncaught errors and unhandled rejections from any browser that loaded its pages. Pass the returned last_id as after_id to read only what is new. Set wait_seconds to block until a matching entry arrives, e.g. to wait for a browser error after loading a page.",
		"inputSchema": object{"type": "object", "required": []string{"name"}, "properties": object{
			"name":         prop("string", "Service name"),
			"after_id":     prop("integer", "Only entries with a larger id"),
			"tail":         prop("integer", "At most this many of the newest entries. Default 50."),
			"sources":      object{"type": "array", "items": object{"type": "string", "enum": []string{"stdout", "stderr", "browser", "action", "system"}}, "description": "Only entries from these sources"},
			"wait_seconds": prop("number", "If nothing matches yet, wait up to this long for an entry. Maximum 300."),
		}},
		"outputSchema": object{"type": "object", "properties": object{
			"entries": object{"type": "array", "items": object{"type": "object", "properties": object{
				"id": prop("integer", ""), "time": prop("string", ""), "source": prop("string", "stdout, stderr, browser, action or system"),
				"level": prop("string", "For browser entries: log, info, warn, error or debug"), "text": prop("string", "")}}},
			"last_id": prop("integer", "Pass as after_id next time")}},
		"annotations": object{"readOnlyHint": true}},
	{"name": "via_start", "title": "Start or restart a service", "description": "Start a stopped service, or restart a running one.", "inputSchema": nameOnly, "outputSchema": appSchema},
	{"name": "via_stop", "title": "Stop a service", "description": "Stop a service. It stays registered and stays stopped until via_start.", "inputSchema": nameOnly, "outputSchema": appSchema},
	{"name": "via_remove", "title": "Remove a service", "description": "Stop a service and forget it, deleting its logs.", "inputSchema": nameOnly,
		"outputSchema": object{"type": "object", "properties": object{"removed": prop("string", "")}}, "annotations": object{"destructiveHint": true}},
}

func toObject(value any) object {
	data, _ := json.Marshal(value)
	out := object{}
	json.Unmarshal(data, &out)
	return out
}

func mcpCall(name string, raw json.RawMessage) (object, error) {
	var args struct {
		Name     string   `json:"name"`
		Command  []string `json:"command"`
		Cwd      string   `json:"cwd"`
		Port     int      `json:"port"`
		Timeout  *float64 `json:"timeout_seconds"`
		AfterID  int64    `json:"after_id"`
		Tail     *int     `json:"tail"`
		Sources  []string `json:"sources"`
		WaitSecs float64  `json:"wait_seconds"`
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &args); err != nil {
			return nil, fmt.Errorf("bad arguments: %w", err)
		}
	}
	if name != "via_list" {
		if err := validName(args.Name); err != nil {
			return nil, err
		}
	}
	switch name {
	case "via_run":
		if len(args.Command) == 0 || args.Command[0] == "" {
			return nil, errors.New("command needs at least the program to run")
		}
		if args.Cwd == "" {
			args.Cwd, _ = os.Getwd()
		}
		if info, err := os.Stat(args.Cwd); err != nil || !info.IsDir() {
			return nil, fmt.Errorf("cwd %q is not a directory", args.Cwd)
		}
		timeout := 30.0
		if args.Timeout != nil {
			timeout = *args.Timeout
		}
		info, err := register(AppSpec{Name: args.Name, Argv: args.Command, Cwd: args.Cwd, Port: args.Port, Env: os.Environ()}, timeout > 0, timeout)
		if err != nil {
			return nil, err
		}
		result := toObject(info)
		if info.Status == "crashed" || info.Restarts > 0 {
			entries, _ := fetchLogs(args.Name, "tail=15")
			result["recentLogs"] = entries
		}
		return result, nil
	case "via_list":
		var state object
		return state, call("GET", "/apps", nil, &state)
	case "via_logs":
		tail := 50
		if args.Tail != nil && *args.Tail >= 0 {
			tail = *args.Tail
		}
		wanted := map[string]bool{}
		for _, source := range args.Sources {
			wanted[source] = true
		}
		if args.WaitSecs > 300 {
			args.WaitSecs = 300
		}
		deadline := time.Now().Add(time.Duration(args.WaitSecs * float64(time.Second)))
		after, matched := args.AfterID, []LogEntry{}
		for {
			query := url.Values{"after": {fmt.Sprint(after)}}
			if remaining := time.Until(deadline).Seconds(); remaining > 0 {
				query.Set("wait", fmt.Sprintf("%.2f", remaining))
			}
			entries, err := fetchLogs(args.Name, query.Encode())
			if err != nil {
				return nil, err
			}
			for _, entry := range entries {
				after = entry.ID
				if len(wanted) == 0 || wanted[entry.Source] {
					matched = append(matched, entry)
				}
			}
			if len(matched) > 0 || !time.Now().Before(deadline) {
				break
			}
		}
		if len(matched) > tail {
			matched = matched[len(matched)-tail:]
		}
		return object{"entries": matched, "last_id": after}, nil
	case "via_start", "via_stop":
		var info AppInfo
		action := map[string]string{"via_start": "restart", "via_stop": "stop"}[name]
		if err := call("POST", "/apps/"+args.Name+"/"+action, nil, &info); err != nil {
			return nil, err
		}
		return toObject(info), nil
	case "via_remove":
		if err := call("DELETE", "/apps/"+args.Name, nil, nil); err != nil {
			return nil, err
		}
		return object{"removed": args.Name}, nil
	}
	return nil, fmt.Errorf("unknown tool %q", name)
}

func runMCP(in io.Reader, out io.Writer) error {
	var writeLock sync.Mutex
	var pending sync.WaitGroup
	reply := func(id json.RawMessage, result any, rpcError object) {
		message := object{"jsonrpc": "2.0", "id": id}
		if rpcError != nil {
			message["error"] = rpcError
		} else {
			message["result"] = result
		}
		data, _ := json.Marshal(message)
		writeLock.Lock()
		defer writeLock.Unlock()
		out.Write(append(data, '\n'))
	}
	supported := map[string]bool{"2024-11-05": true, "2025-03-26": true, "2025-06-18": true}
	reader := bufio.NewReaderSize(in, 1<<20)
	for {
		line, err := reader.ReadBytes('\n')
		if len(line) > 1 {
			var request struct {
				ID     json.RawMessage `json:"id"`
				Method string          `json:"method"`
				Params json.RawMessage `json:"params"`
			}
			if json.Unmarshal(line, &request) != nil {
				reply(json.RawMessage("null"), nil, object{"code": -32700, "message": "parse error"})
			} else if request.ID != nil { // notifications carry no id and get no reply
				switch request.Method {
				case "initialize":
					var params struct {
						ProtocolVersion string `json:"protocolVersion"`
					}
					json.Unmarshal(request.Params, &params)
					if !supported[params.ProtocolVersion] {
						params.ProtocolVersion = "2025-06-18"
					}
					reply(request.ID, object{"protocolVersion": params.ProtocolVersion, "capabilities": object{"tools": object{}},
						"serverInfo":   object{"name": "via", "version": version},
						"instructions": "via runs commands as long-lived services, each at its own subdomain. Start a dev server with via_run, fetch its localUrl, and read via_logs to see process output and browser console errors."}, nil)
				case "ping":
					reply(request.ID, object{}, nil)
				case "tools/list":
					reply(request.ID, object{"tools": mcpTools}, nil)
				case "tools/call":
					var params struct {
						Name      string          `json:"name"`
						Arguments json.RawMessage `json:"arguments"`
					}
					json.Unmarshal(request.Params, &params)
					pending.Add(1)
					go func() { // a waiting via_logs must not hold up other calls
						defer pending.Done()
						result, err := mcpCall(params.Name, params.Arguments)
						if err != nil {
							reply(request.ID, object{"isError": true, "content": []object{{"type": "text", "text": err.Error()}}}, nil)
							return
						}
						text, _ := json.Marshal(result)
						reply(request.ID, object{"content": []object{{"type": "text", "text": string(text)}}, "structuredContent": result}, nil)
					}()
				default:
					reply(request.ID, nil, object{"code": -32601, "message": "method not found: " + request.Method})
				}
			}
		}
		if err != nil {
			pending.Wait()
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
}
