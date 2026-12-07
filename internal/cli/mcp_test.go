package cli

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pigfox/pigfox-guard/internal/policy/policytest"
)

func mcpLine(id int, tool string, args map[string]any) string {
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": "tools/call",
		"params": map[string]any{"name": tool, "arguments": args}})
	return string(b)
}

// mcpSession runs `pigfox-guard mcp` over the given lines and returns the
// structuredContent of each tools/call response.
func mcpSession(t *testing.T, args []string, lines ...string) []map[string]any {
	t.Helper()
	r := run(strings.Join(lines, "\n")+"\n", append([]string{"mcp"}, args...)...)
	if r.code != 0 {
		t.Fatalf("mcp: %+v", r)
	}
	var out []map[string]any
	sc := bufio.NewScanner(strings.NewReader(r.stdout))
	sc.Buffer(nil, 4<<20)
	for sc.Scan() {
		var resp struct {
			Result struct {
				StructuredContent map[string]any `json:"structuredContent"`
			} `json:"result"`
		}
		if err := json.Unmarshal(sc.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		out = append(out, resp.Result.StructuredContent)
	}
	return out
}

var writeTools = map[string]bool{"Write": true, "Edit": true, "MultiEdit": true, "NotebookEdit": true}

// For every case in the shared bypass tables, the MCP server's answer is the
// hook's decision: allow is allow, ask is needs_approval (confirm), a call
// held for a signed approval is needs_approval (signed), and every other
// deny is deny, with the same reason.
func TestMCPAnswerEqualsHookDecision(t *testing.T) {
	f := policytest.New(t)
	t.Setenv("HOME", f.Home)
	state := filepath.Join(f.Root, StateDirName)
	if r := run("", "init", "--dir", state); r.code != 0 {
		t.Fatalf("init: %+v", r)
	}
	type pair struct {
		c    policytest.Case
		hook map[string]any
	}
	var cases []pair
	var lines []string
	for _, c := range append(policytest.Commands(f), policytest.Files(f)...) {
		switch {
		case c.Tool == "Bash":
			lines = append(lines, mcpLine(len(lines), "check_command", map[string]any{"command": c.Input, "cwd": f.Root}))
			cases = append(cases, pair{c, map[string]any{"command": c.Input}})
		case c.Tool == "Read" || writeTools[c.Tool]:
			intent := "write"
			if c.Tool == "Read" {
				intent = "read"
			}
			lines = append(lines, mcpLine(len(lines), "check_path", map[string]any{"path": c.Input, "intent": intent, "cwd": f.Root}))
			cases = append(cases, pair{c, map[string]any{"file_path": c.Input}})
		}
	}
	if len(cases) < 120 {
		t.Fatalf("only %d comparable cases", len(cases))
	}
	answers := mcpSession(t, []string{"--dir", state}, lines...)
	if len(answers) != len(cases) {
		t.Fatalf("%d answers for %d cases", len(answers), len(cases))
	}
	for i, p := range cases {
		d, reason := decision(t, run(hookJSON(f.Root, p.c.Tool, p.hook), "hook", "--dir", state))
		a := answers[i]
		want := d
		switch {
		case d == "ask":
			want = "needs_approval"
		case d == "deny" && strings.Contains(reason, ". Approval id ap-"):
			want = "needs_approval"
		}
		if a["decision"] != want || !strings.HasPrefix(reason, "pigfox-guard: "+a["reason"].(string)) {
			t.Errorf("%s %q: hook %s (%s), mcp %v (%v)", p.c.Tool, p.c.Input, d, reason, a["decision"], a["reason"])
		}
		if d != want && a["approval"] != map[string]string{"ask": "confirm", "deny": "signed"}[d] {
			t.Errorf("%s %q: approval kind %v", p.c.Tool, p.c.Input, a["approval"])
		}
	}
}

func TestMCPCommand(t *testing.T) {
	root, state := project(t)
	before, _ := os.ReadFile(filepath.Join(state, LedgerFile))
	chdir(t, root)
	got := mcpSession(t, nil, mcpLine(1, "check_command", map[string]any{"command": "git status"}),
		mcpLine(2, "verify_ledger", nil))
	if got[0]["decision"] != "allow" || got[1]["ok"] != true {
		t.Errorf("mcp from the project: %v", got)
	}
	got = mcpSession(t, []string{"--cwd", root}, mcpLine(1, "check_path", map[string]any{"path": ".env", "intent": "read"}))
	if got[0]["decision"] != "deny" {
		t.Errorf("--cwd: %v", got)
	}
	after, _ := os.ReadFile(filepath.Join(state, LedgerFile))
	if !bytes.Equal(before, after) {
		t.Error("the ledger changed while query recording was off")
	}

	// With mcp.record_queries the server records each check.
	pol, _ := os.ReadFile(filepath.Join(state, PolicyFile))
	os.WriteFile(filepath.Join(state, PolicyFile), append(pol, []byte("\nmcp:\n  record_queries: true\n")...), 0o644)
	mcpSession(t, []string{"--dir", state}, mcpLine(1, "check_command", map[string]any{"command": "git status"}))
	if r := run("", "verify", "--dir", state); !strings.Contains(r.stdout, "chain OK: 1 rows") {
		t.Errorf("query row: %+v", r)
	}

	// Errors opening the state directory come back as tool errors.
	for name, setup := range map[string]func(dir string){
		"bad policy": func(dir string) { os.WriteFile(filepath.Join(dir, PolicyFile), []byte("nope: 1"), 0o644) },
		"no key":     func(dir string) { os.WriteFile(filepath.Join(dir, PolicyFile), examplePolicy, 0o644) },
		"no ledger": func(dir string) {
			os.WriteFile(filepath.Join(dir, PolicyFile), examplePolicy, 0o644)
			os.WriteFile(filepath.Join(dir, KeyFile), []byte(strings.Repeat("ab", 32)), 0o600)
		},
	} {
		dir := t.TempDir()
		setup(dir)
		got := mcpSession(t, []string{"--dir", dir}, mcpLine(1, "verify_ledger", nil))
		if got[0]["error"] == nil {
			t.Errorf("%s: %v", name, got)
		}
	}

	// No state directory, and a failing stdin.
	t.Setenv("AGENTGUARD_DIR", "")
	if r := run("", "mcp", "--cwd", t.TempDir()); r.code != 1 || !strings.Contains(r.stderr, "no .pigfox-guard") {
		t.Errorf("no state dir: %+v", r)
	}
	var out, errb bytes.Buffer
	if code := Run([]string{"mcp", "--dir", state}, errReader{}, &out, &errb); code != 1 || !strings.Contains(errb.String(), "read failed") {
		t.Errorf("read error: %d %q", code, errb.String())
	}
}
