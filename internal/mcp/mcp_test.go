package mcp

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pigfox/pigfox-guard/internal/guard"
	"github.com/pigfox/pigfox-guard/internal/ledger"
	"github.com/pigfox/pigfox-guard/internal/policy"
)

var update = flag.Bool("update", false, "rewrite the golden files in testdata")

const pol = `
version: 1
commands:
  allow: ["git status"]
  ask: ["go mod tidy"]
  approval:
    - {form: "git push origin main", action: publish, reason: "pushing to main publishes the change"}
paths:
  writable: ["."]
  forbidden: [".env"]
tools:
  allow: [Read]
`

var key = []byte(strings.Repeat("k", 32))

type env struct {
	root, ledgerPath string
	record           bool
	readOnly         bool
}

func newEnv(t *testing.T) *env {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	e := &env{root: root, ledgerPath: filepath.Join(root, "ledger.db")}
	l, err := ledger.Open(e.ledgerPath)
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
	return e
}

func (e *env) open() (*guard.Guard, error) {
	text := pol
	if e.record {
		text += "mcp:\n  record_queries: true\n"
	}
	p, err := policy.Parse([]byte(text), e.root, filepath.Join(e.root, ".pigfox-guard"), "")
	if err != nil {
		return nil, err
	}
	open := ledger.Open
	if e.readOnly {
		open = ledger.OpenReadOnly
	}
	l, err := open(e.ledgerPath)
	if err != nil {
		return nil, err
	}
	now := func() time.Time { return time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC) }
	l.SetClock(now)
	return &guard.Guard{Policy: p, Ledger: l, Key: key, Now: now, NewID: func() (string, error) { return "ap-000000000001", nil }}, nil
}

func (e *env) server() *Server { return &Server{Open: e.open, Cwd: e.root, Version: "test"} }

// session sends lines to a fresh server and returns one decoded response
// per output line.
func session(t *testing.T, s *Server, lines ...string) []map[string]any {
	t.Helper()
	var out bytes.Buffer
	if err := s.Serve(strings.NewReader(strings.Join(lines, "\n")), &out); err != nil {
		t.Fatal(err)
	}
	var resps []map[string]any
	sc := bufio.NewScanner(&out)
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatalf("bad response line %q: %v", sc.Text(), err)
		}
		resps = append(resps, m)
	}
	return resps
}

func req(id any, method string, params any) string {
	m := map[string]any{"jsonrpc": "2.0", "id": id, "method": method}
	if params != nil {
		m["params"] = params
	}
	b, _ := json.Marshal(m)
	return string(b)
}

func callReq(id int, tool string, args any) string {
	return req(id, "tools/call", map[string]any{"name": tool, "arguments": args})
}

// structured returns the structuredContent of a tools/call response and
// checks that the text content carries the same JSON.
func structured(t *testing.T, resp map[string]any) (map[string]any, bool) {
	t.Helper()
	res, ok := resp["result"].(map[string]any)
	if !ok {
		t.Fatalf("no result: %v", resp)
	}
	sc := res["structuredContent"].(map[string]any)
	text := res["content"].([]any)[0].(map[string]any)["text"].(string)
	var back map[string]any
	if err := json.Unmarshal([]byte(text), &back); err != nil || len(back) != len(sc) {
		t.Errorf("text content %q does not match structured content %v", text, sc)
	}
	return sc, res["isError"].(bool)
}

func golden(t *testing.T, name string, v any) {
	t.Helper()
	got, _ := json.MarshalIndent(v, "", "  ")
	got = append(got, '\n')
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s differs from the golden file (run go test ./internal/mcp -update):\n%s", name, got)
	}
}

func TestInitializeAndListGolden(t *testing.T) {
	e := newEnv(t)
	r := session(t, e.server(),
		req(1, "initialize", map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "golden-client", "version": "1"}}),
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		req(2, "tools/list", nil),
		req("p", "ping", nil),
	)
	if len(r) != 3 {
		t.Fatalf("want 3 responses (the notification gets none), got %v", r)
	}
	golden(t, "initialize.json", r[0])
	golden(t, "tools-list.json", r[1])
	if r[2]["id"] != "p" || len(r[2]["result"].(map[string]any)) != 0 {
		t.Errorf("ping: %v", r[2])
	}
}

func TestProtocolVersionNegotiation(t *testing.T) {
	e := newEnv(t)
	for asked, want := range map[string]string{"2024-11-05": "2024-11-05", "2025-03-26": "2025-03-26", "1999-01-01": "2025-06-18", "": "2025-06-18"} {
		r := session(t, e.server(), req(1, "initialize", map[string]any{"protocolVersion": asked}))
		if got := r[0]["result"].(map[string]any)["protocolVersion"]; got != want {
			t.Errorf("asked %q: got %v, want %s", asked, got, want)
		}
	}
}

func errCode(resp map[string]any) float64 {
	e, ok := resp["error"].(map[string]any)
	if !ok {
		return 0
	}
	return e["code"].(float64)
}

func TestProtocolErrorsKeepServing(t *testing.T) {
	e := newEnv(t)
	s := e.server()
	s.MaxLine = 4096
	long := req(9, "ping", map[string]any{"pad": strings.Repeat("x", 10000)})
	r := session(t, s,
		`{"jsonrpc":"2.0","id":1,"method":`, // malformed JSON
		`not json at all`,
		`[{"jsonrpc":"2.0","id":2,"method":"ping"}]`, // batch
		`[1,`,             // malformed batch
		`"just a string"`, // valid JSON, not a request
		`{"jsonrpc":"2.0","id":{"x":1},"method":"ping"}`,      // bad id
		`{"jsonrpc":"2.0","id":null,"method":"ping"}`,         // null id
		`{"jsonrpc":"1.0","id":3,"method":"ping"}`,            // wrong version
		`{"jsonrpc":"2.0","id":4}`,                            // no method
		req(5, "resources/list", nil),                         // unknown method
		req(6, "tools/call", map[string]any{"name": "rm_rf"}), // unknown tool
		req(7, "tools/call", map[string]any{}),                // no name
		req(8, "tools/call", "nope"),                          // params not an object
		callReq(10, "verify_ledger", []int{1}),                // arguments not an object
		long,                                                  // oversize line
		`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{}}`,
		"   ",
		req(11, "ping", nil), // still serving
	)
	want := []struct {
		id   any
		code float64
	}{
		{nil, CodeParse}, {nil, CodeParse}, {nil, CodeInvalidRequest}, {nil, CodeParse}, {nil, CodeInvalidRequest},
		{nil, CodeInvalidRequest}, {nil, CodeInvalidRequest}, {3.0, CodeInvalidRequest}, {4.0, CodeInvalidRequest},
		{5.0, CodeMethodNotFound}, {6.0, CodeInvalidParams}, {7.0, CodeInvalidParams}, {8.0, CodeInvalidParams},
		{10.0, CodeInvalidParams}, {nil, CodeInvalidRequest}, {11.0, 0},
	}
	if len(r) != len(want) {
		t.Fatalf("got %d responses, want %d: %v", len(r), len(want), r)
	}
	for i, w := range want {
		if r[i]["id"] != w.id || errCode(r[i]) != w.code || r[i]["jsonrpc"] != "2.0" {
			t.Errorf("response %d: %v, want id %v code %v", i, r[i], w.id, w.code)
		}
	}
	if msg := r[14]["error"].(map[string]any)["message"].(string); !strings.Contains(msg, "longer than 4096 bytes") {
		t.Errorf("oversize message: %s", msg)
	}
}

func TestDefaultMaxLineIsOneMiB(t *testing.T) {
	e := newEnv(t)
	pad := strings.Repeat("x", MaxLine)
	r := session(t, e.server(), req(1, "ping", map[string]any{"pad": pad}), req(2, "ping", nil))
	if len(r) != 2 || errCode(r[0]) != CodeInvalidRequest || r[1]["id"] != 2.0 {
		t.Errorf("1 MiB line: %v", r)
	}
	// Exactly at the limit is accepted.
	line := req(3, "ping", nil)
	line = line[:len(line)-1] + `,"pad":"` + strings.Repeat("y", MaxLine-len(line)-9) + `"}`
	if len(line) != MaxLine {
		t.Fatalf("line is %d bytes", len(line))
	}
	if r := session(t, e.server(), line); len(r) != 1 || errCode(r[0]) != 0 {
		t.Errorf("line at the limit: %v", r)
	}
}

func TestCheckTools(t *testing.T) {
	e := newEnv(t)
	r := session(t, e.server(),
		callReq(1, "check_command", map[string]any{"command": "git status"}),
		callReq(2, "check_command", map[string]any{"command": "cat .env"}),
		callReq(3, "check_command", map[string]any{"command": "go mod tidy"}),
		callReq(4, "check_command", map[string]any{"command": "git push origin main", "cwd": "sub"}),
		callReq(5, "check_path", map[string]any{"path": "notes.md", "intent": "write"}),
		callReq(6, "check_path", map[string]any{"path": ".env", "intent": "read", "cwd": e.root}),
		callReq(7, "check_path", map[string]any{"path": "/etc/hosts", "intent": "write"}),
		callReq(8, "list_approvals_needed", nil),
		callReq(9, "verify_ledger", map[string]any{}),
	)
	type want struct{ decision, outcome, approval string }
	wants := []want{
		{"allow", "allow", ""}, {"deny", "deny", ""}, {"needs_approval", "ask", "confirm"},
		{"needs_approval", "approval-required", "signed"}, {"allow", "allow", ""}, {"deny", "deny", ""}, {"deny", "deny", ""},
	}
	for i, w := range wants {
		sc, isErr := structured(t, r[i])
		if isErr || sc["decision"] != w.decision || sc["policy_outcome"] != w.outcome || (sc["approval"] != nil && sc["approval"] != w.approval) {
			t.Errorf("call %d: %v", i+1, sc)
		}
	}
	if sc, _ := structured(t, r[3]); sc["approval_id"] != nil || !strings.Contains(sc["next"].(string), "trying the call records a request") {
		t.Errorf("approval without a pending request: %v", sc)
	}
	if sc, _ := structured(t, r[7]); sc["count"] != 0.0 {
		t.Errorf("pending: %v", sc)
	}
	if sc, _ := structured(t, r[8]); sc["ok"] != true || sc["rows"] != 0.0 {
		t.Errorf("verify: %v", sc)
	}

	// Nothing was written: query recording is off.
	l, _ := ledger.Open(e.ledgerPath)
	defer l.Close()
	if rows, _ := l.Query(""); len(rows) != 0 {
		t.Errorf("ledger rows after checks: %d", len(rows))
	}
}

// The MCP answer follows the ledger: a pending request's id, then a usable
// signed approval, are reported, all without using the approval up.
func TestCheckFollowsApprovals(t *testing.T) {
	e := newEnv(t)
	g, _ := e.open()
	push := guard.Call{Tool: "Bash", Input: map[string]any{"command": "git push origin main"}, Cwd: e.root, Actor: "session:x"}
	if _, err := g.Evaluate(push); err != nil {
		t.Fatal(err)
	}
	g.Ledger.Close()
	check := callReq(1, "check_command", map[string]any{"command": "git push origin main"})
	pending := callReq(2, "list_approvals_needed", nil)
	r := session(t, e.server(), check, pending)
	sc, _ := structured(t, r[0])
	if sc["approval_id"] != "ap-000000000001" || !strings.Contains(sc["next"].(string), "pigfox-guard approve ap-000000000001") {
		t.Errorf("pending approval: %v", sc)
	}
	if sc, _ := structured(t, r[1]); sc["count"] != 1.0 || sc["pending"].([]any)[0].(map[string]any)["target"] != "git push origin main" {
		t.Errorf("list: %v", sc)
	}
	g, _ = e.open()
	if _, err := g.Approve("ap-000000000001", "Jane Doe"); err != nil {
		t.Fatal(err)
	}
	g.Ledger.Close()
	for i := 0; i < 2; i++ { // asking twice does not use the approval
		r = session(t, e.server(), check)
		if sc, _ := structured(t, r[0]); sc["decision"] != "allow" || !strings.Contains(sc["reason"].(string), "would be used once") {
			t.Errorf("approved: %v", sc)
		}
	}
	g, _ = e.open()
	defer g.Ledger.Close()
	if res, _ := g.Evaluate(push); res.Outcome != policy.Allow {
		t.Errorf("the approval was used up by a check: %+v", res)
	}
}

func fileSum(t *testing.T, path string) [32]byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return sha256.Sum256(b)
}

// With query recording off the server opens the ledger read-only: the file
// does not change and SQLite would refuse any write.
func TestReadOnlyLedger(t *testing.T) {
	e := newEnv(t)
	g, _ := e.open()
	g.Evaluate(guard.Call{Tool: "Bash", Input: map[string]any{"command": "git push origin main"}, Cwd: e.root})
	g.Ledger.Close()
	if err := os.Chmod(e.ledgerPath, 0o444); err != nil {
		t.Fatal(err)
	}
	before := fileSum(t, e.ledgerPath)
	e.readOnly = true
	var lines []string
	for i, c := range []string{"git status", "git push origin main", "go mod tidy", "cat .env"} {
		lines = append(lines, callReq(i, "check_command", map[string]any{"command": c}))
	}
	lines = append(lines, callReq(10, "check_path", map[string]any{"path": "x", "intent": "write"}),
		callReq(11, "list_approvals_needed", nil), callReq(12, "verify_ledger", nil))
	for i, resp := range session(t, e.server(), lines...) {
		if _, isErr := structured(t, resp); isErr {
			t.Errorf("call %d failed on a read-only ledger: %v", i, resp)
		}
	}
	if fileSum(t, e.ledgerPath) != before {
		t.Error("the ledger file changed")
	}
	g, _ = e.open()
	defer g.Ledger.Close()
	if _, err := g.Ledger.Append(ledger.Entry{Kind: "decision"}); err == nil {
		t.Error("a read-only ledger accepted a write")
	}
}

func TestRecordQueries(t *testing.T) {
	e := newEnv(t)
	e.record = true
	r := session(t, e.server(),
		req(1, "initialize", map[string]any{"clientInfo": map[string]any{"name": "Claude Code/2 (beta)" + strings.Repeat("z", 80)}}),
		callReq(2, "check_command", map[string]any{"command": "cat .env"}),
		callReq(3, "check_path", map[string]any{"path": "a.txt", "intent": "write"}),
		callReq(4, "verify_ledger", nil),
		callReq(5, "list_approvals_needed", nil),
	)
	if len(r) != 5 {
		t.Fatalf("responses: %v", r)
	}
	l, _ := ledger.Open(e.ledgerPath)
	defer l.Close()
	rows, _ := l.Query("")
	if len(rows) != 2 || rows[0].Kind != ledger.KindQuery || rows[0].Decision != "deny" || rows[0].Command != "cat .env" ||
		rows[1].Path != "a.txt" || rows[1].Tool != "Write" || !strings.Contains(rows[1].Detail, "check_path") {
		t.Fatalf("query rows: %+v", rows)
	}
	if want := "mcp:Claude-Code-2-beta-" + strings.Repeat("z", 45); rows[0].Actor != want {
		t.Errorf("actor = %q, want %q", rows[0].Actor, want)
	}
	if res, _ := l.Verify(); !res.OK {
		t.Errorf("verify: %+v", res)
	}
}

func TestToolErrors(t *testing.T) {
	e := newEnv(t)
	cases := []struct {
		tool string
		args any
		msg  string
	}{
		{"check_command", map[string]any{}, `"command" is required`},
		{"check_command", map[string]any{"command": 5}, `"command" must be a string`},
		{"check_command", map[string]any{"command": "ls", "cwd": 1}, `"cwd" must be a string`},
		{"check_path", map[string]any{"intent": "read"}, `"path" is required`},
		{"check_path", map[string]any{"path": "x"}, `"intent" is required`},
		{"check_path", map[string]any{"path": "x", "intent": "delete"}, `must be "read" or "write"`},
		{"check_path", map[string]any{"path": "x", "intent": "read", "cwd": false}, `"cwd" must be a string`},
	}
	for i, c := range cases {
		r := session(t, e.server(), callReq(i, c.tool, c.args))
		sc, isErr := structured(t, r[0])
		if !isErr || !strings.Contains(sc["error"].(string), c.msg) {
			t.Errorf("%s %v: %v", c.tool, c.args, sc)
		}
	}
	// The policy or ledger cannot be opened.
	s := &Server{Open: func() (*guard.Guard, error) { return nil, errors.New("no policy here") }}
	if sc, isErr := structured(t, session(t, s, callReq(1, "verify_ledger", nil))[0]); !isErr || sc["error"] != "no policy here" {
		t.Errorf("open error: %v", sc)
	}
}

// failing is a ledger store whose reads or writes fail.
type failing struct {
	guard.Store
	failQuery, failAppend bool
}

var errBoom = errors.New("boom")

func (f failing) Query(w string, a ...any) ([]ledger.Entry, error) {
	if f.failQuery {
		return nil, errBoom
	}
	return f.Store.Query(w, a...)
}

func (f failing) Append(en ledger.Entry) (ledger.Entry, error) {
	if f.failAppend {
		return en, errBoom
	}
	return f.Store.Append(en)
}

func TestStoreErrorsBecomeToolErrors(t *testing.T) {
	e := newEnv(t)
	wrap := func(record, q, a bool) *Server {
		e.record = record
		return &Server{Cwd: e.root, Open: func() (*guard.Guard, error) {
			g, err := e.open()
			if err != nil {
				return nil, err
			}
			g.Ledger = failing{g.Ledger, q, a}
			return g, nil
		}}
	}
	for _, c := range []struct {
		srv  *Server
		line string
	}{
		{wrap(false, true, false), callReq(1, "check_command", map[string]any{"command": "git push origin main"})},
		{wrap(false, true, false), callReq(2, "list_approvals_needed", nil)},
		{wrap(false, true, false), callReq(3, "verify_ledger", nil)},
		{wrap(true, false, true), callReq(4, "check_command", map[string]any{"command": "git status"})},
	} {
		sc, isErr := structured(t, session(t, c.srv, c.line)[0])
		if !isErr || sc["error"] != "boom" {
			t.Errorf("%s: %v", c.line, sc)
		}
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("read failed") }

type errWriter struct{}

func (errWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func TestIOErrors(t *testing.T) {
	e := newEnv(t)
	if err := e.server().Serve(errReader{}, &bytes.Buffer{}); err == nil || err.Error() != "read failed" {
		t.Errorf("read error: %v", err)
	}
	if err := e.server().Serve(strings.NewReader(req(1, "ping", nil)+"\n"), errWriter{}); err == nil || err.Error() != "write failed" {
		t.Errorf("write error: %v", err)
	}
}

func TestAnswerOf(t *testing.T) {
	a := AnswerOf(guard.Result{Outcome: policy.Deny, Reason: "r"})
	if a.Decision != DecisionDeny || a.Approval != "" || a.Next != "" {
		t.Errorf("deny: %+v", a)
	}
}
