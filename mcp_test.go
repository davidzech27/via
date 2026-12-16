package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestMCPProtocol(t *testing.T) {
	t.Setenv("VIA_HOME", t.TempDir()) // no daemon here
	in := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":"x","method":"nope"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"via_stop","arguments":{"name":"Bad Name"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"via_list","arguments":{}}}`,
	}, "\n") + "\n"
	var out bytes.Buffer
	if err := runMCP(strings.NewReader(in), &out); err != nil {
		t.Fatal(err)
	}
	replies := map[string]map[string]any{}
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var message map[string]any
		if err := json.Unmarshal([]byte(line), &message); err != nil {
			t.Fatalf("not JSON: %q", line)
		}
		id, _ := json.Marshal(message["id"])
		replies[string(id)] = message
	}
	if len(replies) != 5 {
		t.Fatalf("want 5 replies (none for the notification), got %d:\n%s", len(replies), out.String())
	}
	if v := replies["1"]["result"].(map[string]any)["protocolVersion"]; v != "2025-03-26" {
		t.Errorf("protocolVersion = %v", v)
	}
	tools := replies["2"]["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 6 {
		t.Errorf("tools = %d", len(tools))
	}
	for _, tool := range tools {
		tool := tool.(map[string]any)
		if tool["description"] == "" || tool["inputSchema"].(map[string]any)["type"] != "object" || tool["outputSchema"].(map[string]any)["type"] != "object" {
			t.Errorf("incomplete tool: %v", tool["name"])
		}
	}
	if replies[`"x"`]["error"].(map[string]any)["code"] != float64(-32601) {
		t.Errorf("unknown method: %v", replies[`"x"`])
	}
	// Tool failures are results the agent can read, not protocol errors.
	for _, id := range []string{"3", "4"} {
		result, _ := replies[id]["result"].(map[string]any)
		if result["isError"] != true {
			t.Errorf("call %s should be a tool error: %v", id, replies[id])
		}
	}
}
