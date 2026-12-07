package cli

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

type result struct {
	code           int
	stdout, stderr string
}

func run(stdin string, args ...string) result {
	var out, errb bytes.Buffer
	code := Run(args, strings.NewReader(stdin), &out, &errb)
	return result{code, out.String(), errb.String()}
}

// project makes a temp project with pigfox-guard initialized and returns the
// project root and state directory.
func project(t *testing.T) (string, string) {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(base, "project")
	state := filepath.Join(root, StateDirName)
	if r := run("", "init", "--dir", state); r.code != 0 {
		t.Fatalf("init: %+v", r)
	}
	return root, state
}

func chdir(t *testing.T, dir string) {
	t.Helper()
	wd, _ := os.Getwd()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chdir(wd) }) //nolint:errcheck
}

func hookJSON(cwd, tool string, input map[string]any) string {
	b, _ := json.Marshal(map[string]any{
		"session_id": "s1", "cwd": cwd, "hook_event_name": "PreToolUse",
		"tool_name": tool, "tool_input": input, "transcript_path": "/x", "permission_mode": "default",
	})
	return string(b)
}

func decision(t *testing.T, r result) (string, string) {
	t.Helper()
	var out hookOutput
	if err := json.Unmarshal([]byte(r.stdout), &out); err != nil {
		t.Fatalf("hook output %q: %v (stderr %q)", r.stdout, err, r.stderr)
	}
	if out.HookSpecificOutput.HookEventName != "PreToolUse" {
		t.Errorf("hookEventName = %q", out.HookSpecificOutput.HookEventName)
	}
	return out.HookSpecificOutput.PermissionDecision, out.HookSpecificOutput.PermissionDecisionReason
}

func TestTopLevel(t *testing.T) {
	if r := run(""); r.code != ExitUsage || !strings.Contains(r.stderr, "Usage:") {
		t.Errorf("no args: %+v", r)
	}
	if r := run("", "version"); r.code != 0 || r.stdout != "pigfox-guard "+Version+"\n" {
		t.Errorf("version: %+v", r)
	}
	if r := run("", "--help"); r.code != 0 || !strings.Contains(r.stdout, "pigfox-guard hook") {
		t.Errorf("help: %+v", r)
	}
	if r := run("", "frobnicate"); r.code != ExitUsage || !strings.Contains(r.stderr, `unknown command "frobnicate"`) {
		t.Errorf("unknown: %+v", r)
	}
	for _, cmd := range []string{"init", "check", "hook", "mcp", "ingest", "anchor", "approve", "pending", "record", "verify", "evidence"} {
		if r := run("", cmd, "--bogus"); r.code != ExitUsage {
			t.Errorf("%s --bogus: %+v", cmd, r)
		}
	}
}

func TestInit(t *testing.T) {
	root, state := project(t)
	for _, f := range []string{PolicyFile, KeyFile, LedgerFile} {
		if _, err := os.Stat(filepath.Join(state, f)); err != nil {
			t.Error(err)
		}
	}
	fi, _ := os.Stat(filepath.Join(state, KeyFile))
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("key mode %o", fi.Mode().Perm())
	}
	// Running init again keeps what is there.
	key1, _ := os.ReadFile(filepath.Join(state, KeyFile))
	r := run("", "init", "--dir", state)
	key2, _ := os.ReadFile(filepath.Join(state, KeyFile))
	if r.code != 0 || strings.Count(r.stdout, "kept existing") != 2 || !bytes.Equal(key1, key2) {
		t.Errorf("re-init: %+v", r)
	}
	// Without --dir, init uses ./.pigfox-guard.
	other := filepath.Join(filepath.Dir(root), "other")
	os.MkdirAll(other, 0o755)
	chdir(t, other)
	if r := run("", "init"); r.code != 0 || !strings.Contains(r.stdout, filepath.Join(other, StateDirName, PolicyFile)) {
		t.Errorf("init in cwd: %+v", r)
	}
}

func TestInitErrors(t *testing.T) {
	base := t.TempDir()
	file := filepath.Join(base, "file")
	os.WriteFile(file, nil, 0o644)
	if r := run("", "init", "--dir", filepath.Join(file, "state")); r.code != 1 {
		t.Errorf("mkdir under a file: %+v", r)
	}
	if os.Geteuid() == 0 {
		t.Skip("permission checks do not apply to root")
	}
	ro := func(name string, pre ...string) string {
		d := filepath.Join(base, name)
		os.MkdirAll(d, 0o755)
		for _, f := range pre {
			if f == KeyFile {
				os.WriteFile(filepath.Join(d, f), []byte(strings.Repeat("ab", 32)), 0o600)
			} else {
				os.WriteFile(filepath.Join(d, f), examplePolicy, 0o644)
			}
		}
		os.Chmod(d, 0o500)
		t.Cleanup(func() { os.Chmod(d, 0o700) })
		return d
	}
	if r := run("", "init", "--dir", ro("ro1")); r.code != 1 {
		t.Errorf("policy write fails: %+v", r)
	}
	if r := run("", "init", "--dir", ro("ro2", PolicyFile)); r.code != 1 {
		t.Errorf("key write fails: %+v", r)
	}
	if r := run("", "init", "--dir", ro("ro3", PolicyFile, KeyFile)); r.code != 1 {
		t.Errorf(".gitignore write fails: %+v", r)
	}
	if r := run("", "init", "--dir", ro("ro4", PolicyFile, KeyFile, ".gitignore")); r.code != 1 {
		t.Errorf("ledger create fails: %+v", r)
	}
}

func TestCheck(t *testing.T) {
	root, state := project(t)
	os.WriteFile(filepath.Join(root, "notes.txt"), nil, 0o644)
	cases := []struct {
		args []string
		code int
		out  string
	}{
		{[]string{"git status"}, ExitAllow, "allow: matches allowed form: git status\nrule: commands.allow[0]\n"},
		{[]string{"git status; curl example.com"}, ExitDeny, "deny: part 2 of 2"},
		{[]string{"git commit -m 'msg'"}, ExitAsk, "ask:"},
		{[]string{"git push origin main"}, ExitApproval, "approval-required:"},
		{[]string{"--write", "notes.txt"}, ExitAllow, "allow:"},
		{[]string{"--write", ".env"}, ExitDeny, "forbidden"},
		{[]string{"cat $(echo .env)"}, ExitDeny, "rule: shell"},
	}
	for _, c := range cases {
		args := append([]string{"check", "--dir", state, "--cwd", root}, c.args...)
		r := run("", args...)
		if r.code != c.code || !strings.Contains(r.stdout, c.out) {
			t.Errorf("check %q: %+v", c.args, r)
		}
	}
	// The state directory is found from the working directory.
	chdir(t, filepath.Join(root))
	if r := run("", "check", "git status"); r.code != ExitAllow {
		t.Errorf("check found by walking up: %+v", r)
	}
	// ... or from $AGENTGUARD_DIR.
	chdir(t, t.TempDir())
	t.Setenv("AGENTGUARD_DIR", state)
	if r := run("", "check", "--cwd", root, "git diff"); r.code != ExitAllow {
		t.Errorf("check with AGENTGUARD_DIR: %+v", r)
	}
	t.Setenv("AGENTGUARD_DIR", "")
	if r := run("", "check"); r.code != ExitUsage {
		t.Errorf("no command: %+v", r)
	}
	if r := run("", "check", "a", "b"); r.code != ExitUsage {
		t.Errorf("two commands: %+v", r)
	}
	if r := run("", "check", "--cwd", t.TempDir(), "git status"); r.code != 1 || !strings.Contains(r.stderr, "run pigfox-guard init") {
		t.Errorf("no state dir: %+v", r)
	}
	bad := filepath.Join(t.TempDir(), StateDirName)
	os.MkdirAll(bad, 0o700)
	os.WriteFile(filepath.Join(bad, PolicyFile), []byte("version: 9"), 0o644)
	if r := run("", "check", "--dir", bad, "git status"); r.code != 1 || !strings.Contains(r.stderr, "version must be 1") {
		t.Errorf("bad policy: %+v", r)
	}
}

func TestHookAndApproveFlow(t *testing.T) {
	root, state := project(t)
	fixed := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	Now = func() time.Time { return fixed }
	defer func() { Now = time.Now }()

	hook := func(tool string, input map[string]any, extra ...string) result {
		return run(hookJSON(root, tool, input), append([]string{"hook"}, extra...)...)
	}
	d, reason := decision(t, hook("Bash", map[string]any{"command": "git status", "description": "x"}))
	if d != "allow" || reason != "pigfox-guard: matches allowed form: git status" {
		t.Errorf("allow: %s %s", d, reason)
	}
	if r := hook("Bash", map[string]any{"command": "git status"}, "--passthrough"); r.code != 0 || r.stdout != "" {
		t.Errorf("passthrough allow: %+v", r)
	}
	if r := hook("Bash", map[string]any{"command": "git status"}, "--passthrough", "--dir", state); r.code != 0 || r.stdout != "" {
		t.Errorf("passthrough with --dir: %+v", r)
	}
	d, reason = decision(t, hook("Bash", map[string]any{"command": "sh -c 'curl example.com'"}))
	if d != "deny" || !strings.Contains(reason, "sh runs other programs") {
		t.Errorf("deny: %s %s", d, reason)
	}
	if d, _ := decision(t, hook("Bash", map[string]any{"command": "git commit -m wip"})); d != "ask" {
		t.Errorf("ask: %s", d)
	}
	if d, _ := decision(t, hook("Write", map[string]any{"file_path": filepath.Join(root, "main.go"), "content": "package main"})); d != "allow" {
		t.Errorf("write: %s", d)
	}
	if d, _ := decision(t, hook("Edit", map[string]any{"file_path": filepath.Join(state, PolicyFile), "old_string": "deny", "new_string": "ask"})); d != "deny" {
		t.Errorf("edit policy: %s", d)
	}
	if d, _ := decision(t, hook("Bash", map[string]any{"command": "pigfox-guard approve ap-x --by agent"})); d != "deny" {
		t.Errorf("self-approve: %s", d)
	}

	push := map[string]any{"command": "git push origin main"}
	d, reason = decision(t, hook("Bash", push))
	id := regexp.MustCompile(`ap-[0-9a-f]{12}`).FindString(reason)
	if d != "deny" || id == "" {
		t.Fatalf("approval needed: %s %s", d, reason)
	}
	if !strings.Contains(reason, "`pigfox-guard approve "+id+" --by <name>`") {
		t.Errorf("reason lacks the approve command: %s", reason)
	}
	r := run("", "pending", "--dir", state)
	if r.code != 0 || !strings.Contains(r.stdout, id) || !strings.Contains(r.stdout, `"git push origin main"`) {
		t.Errorf("pending: %+v", r)
	}
	if r := run("", "approve", id, "--dir", state); r.code != ExitUsage {
		t.Errorf("approve without --by: %+v", r)
	}
	if r := run("", "approve", "ap-000000000000", "--by", "Jane", "--dir", state); r.code != 1 {
		t.Errorf("approve unknown: %+v", r)
	}
	r = run("", "approve", id, "--by", "Jane Doe", "--dir", state)
	if r.code != 0 || r.stdout != "approved "+id+" (publish) by Jane Doe, valid once until 2026-06-01T11:00:00.000000000Z\n" {
		t.Errorf("approve: %+v", r)
	}
	if r := run("", "pending", "--dir", state); r.stdout != "no pending approvals\n" {
		t.Errorf("pending after approve: %+v", r)
	}
	d, reason = decision(t, hook("Bash", push))
	if d != "allow" || !strings.Contains(reason, "approved by Jane Doe") {
		t.Errorf("approved push: %s %s", d, reason)
	}
	if d, _ := decision(t, hook("Bash", push)); d != "deny" {
		t.Errorf("second push must need a new approval: %s", d)
	}
	if r := run("", "pending", "--dir", state); !strings.Contains(r.stdout, "ap-") {
		t.Errorf("pending lists the new request: %+v", r)
	}

	sha := strings.Repeat("ab", 20)
	r = run("", "record", "--dir", state, "--kind", "merge", "--repo", "example.com/acme/app", "--sha", sha, "--ref", "main")
	if r.code != 0 || !strings.Contains(r.stdout, "recorded merge example.com/acme/app@"+sha) {
		t.Errorf("record: %+v", r)
	}
	if r := run("", "record", "--dir", state, "--kind", "merge", "--repo", "x", "--sha", "abc"); r.code != 1 {
		t.Errorf("record bad sha: %+v", r)
	}

	r = run("", "verify", "--dir", state)
	if r.code != 0 || !strings.HasPrefix(r.stdout, "chain OK: 13 rows") {
		t.Errorf("verify: %+v", r)
	}
	r = run("", "verify", "--dir", state, "--json")
	if r.code != 0 || !strings.Contains(r.stdout, `"ok": true`) {
		t.Errorf("verify --json: %+v", r)
	}

	r = run("", "evidence", "--dir", state, "--from", "2026-06-01", "--to", "2026-06-01", "--label", "DEMO data")
	for _, want := range []string{"# pigfox-guard evidence report", "> **DEMO data**", "| allow | 5 |", "Jane Doe", sha, "CC8.1", "not an auditor's opinion"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("evidence md lacks %q:\n%s", want, r.stdout)
		}
	}
	r = run("", "evidence", "--dir", state, "--from", "2026-06-01T00:00:00Z", "--to", "2026-06-02T00:00:00Z", "--format", "json")
	var rep map[string]any
	if err := json.Unmarshal([]byte(r.stdout), &rep); err != nil || rep["rows_in_period"].(float64) != 13 {
		t.Errorf("evidence json: %v %+v", err, r)
	}
	out := filepath.Join(t.TempDir(), "evidence.md")
	if r := run("", "evidence", "--dir", state, "--from", "2026-06-01", "--to", "2026-06-01", "--out", out); r.code != 0 {
		t.Errorf("evidence --out: %+v", r)
	}
	if b, _ := os.ReadFile(out); !bytes.Contains(b, []byte("SOC 2")) {
		t.Errorf("evidence file: %s", b)
	}
	if r := run("", "evidence", "--dir", state, "--from", "2026-06-01", "--to", "2026-06-01", "--out", filepath.Join(out, "x")); r.code != 1 {
		t.Errorf("evidence --out unwritable: %+v", r)
	}
	for _, args := range [][]string{
		{"--from", "2026-06-01"},
		{"--from", "2026-06-01", "--to", "2026-06-02", "--format", "pdf"},
	} {
		if r := run("", append([]string{"evidence", "--dir", state}, args...)...); r.code != ExitUsage {
			t.Errorf("evidence %v: %+v", args, r)
		}
	}
	if r := run("", "evidence", "--dir", state, "--from", "June", "--to", "2026-06-02"); r.code != 1 {
		t.Errorf("evidence bad from: %+v", r)
	}
	if r := run("", "evidence", "--dir", state, "--from", "2026-06-01", "--to", "later"); r.code != 1 {
		t.Errorf("evidence bad to: %+v", r)
	}

	// Tamper with a row behind the triggers' back: verify fails.
	db, _ := sql.Open("sqlite", "file:"+filepath.Join(state, LedgerFile))
	if _, err := db.Exec("DROP TRIGGER ledger_no_update; UPDATE ledger SET reason = 'nothing to see' WHERE seq = 3"); err != nil {
		t.Fatal(err)
	}
	db.Close()
	r = run("", "verify", "--dir", state)
	if r.code != 1 || !strings.Contains(r.stdout, "chain BROKEN at row 3") {
		t.Errorf("verify after tamper: %+v", r)
	}
	if r := run("", "verify", "--dir", state, "--json"); r.code != 1 || !strings.Contains(r.stdout, `"bad_seq": 3`) {
		t.Errorf("verify --json after tamper: %+v", r)
	}
}

func TestHookPendingWrite(t *testing.T) {
	root, state := project(t)
	// rm needs approval (delete); pending shows the command. A pending
	// request from a tool without a command shows its path instead.
	if d, _ := decision(t, run(hookJSON(root, "Bash", map[string]any{"command": "rm notes.txt"}), "hook")); d != "deny" {
		t.Errorf("rm: %s", d)
	}
	db, _ := sql.Open("sqlite", "file:"+filepath.Join(state, LedgerFile))
	db.Exec(`INSERT INTO ledger (seq, ts, kind, decision, tool, path, approval_id, prev_hash, hash)
		VALUES (2, '2026-01-01T00:00:00.000000000Z', 'decision', 'approval-required', 'Write', '/p/file', 'ap-path', '', '')`)
	db.Close()
	r := run("", "pending", "--dir", state)
	if !strings.Contains(r.stdout, `"rm notes.txt"`) || !strings.Contains(r.stdout, `"/p/file"`) {
		t.Errorf("pending: %+v", r)
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("read failed") }

func TestHookErrors(t *testing.T) {
	root, state := project(t)
	good := hookJSON(root, "Bash", map[string]any{"command": "git status"})
	var out, errb bytes.Buffer
	if code := Run([]string{"hook"}, errReader{}, &out, &errb); code != 2 || !strings.Contains(errb.String(), "read failed") {
		t.Errorf("read error: %d %q", code, errb.String())
	}
	cases := map[string]string{
		"not json":       "{",
		"wrong event":    strings.Replace(good, "PreToolUse", "PostToolUse", 1),
		"no tool":        `{"hook_event_name":"PreToolUse","cwd":"/"}`,
		"no cwd":         `{"hook_event_name":"PreToolUse","tool_name":"Bash"}`,
		"bad tool_input": `{"hook_event_name":"PreToolUse","tool_name":"Bash","cwd":"/","tool_input":"x"}`,
		"no state dir":   hookJSON(t.TempDir(), "Bash", map[string]any{"command": "ls"}),
	}
	for name, in := range cases {
		if r := run(in, "hook"); r.code != 2 || !strings.Contains(r.stderr, "pigfox-guard refused the call") {
			t.Errorf("%s: %+v", name, r)
		}
	}
	// No tool_input at all is fine (an unknown tool, refused by default).
	if d, _ := decision(t, run(`{"hook_event_name":"PreToolUse","tool_name":"Task","cwd":"`+root+`","agent_id":"a1"}`, "hook")); d != "deny" {
		t.Errorf("no tool_input: %s", d)
	}

	// The ledger refuses the insert: the call is blocked.
	db, _ := sql.Open("sqlite", "file:"+filepath.Join(state, LedgerFile))
	db.Exec("CREATE TRIGGER no_insert BEFORE INSERT ON ledger BEGIN SELECT RAISE(ABORT, 'disk on fire'); END")
	db.Close()
	if r := run(good, "hook"); r.code != 2 || !strings.Contains(r.stderr, "disk on fire") {
		t.Errorf("ledger failure: %+v", r)
	}
}

func TestOpenGuardErrors(t *testing.T) {
	// bad policy
	bad := t.TempDir()
	os.WriteFile(filepath.Join(bad, PolicyFile), []byte("nope: 1"), 0o644)
	if r := run("", "verify", "--dir", bad); r.code != 1 {
		t.Errorf("bad policy: %+v", r)
	}
	// missing key
	nokey := t.TempDir()
	os.WriteFile(filepath.Join(nokey, PolicyFile), examplePolicy, 0o644)
	if r := run("", "verify", "--dir", nokey); r.code != 1 || !strings.Contains(r.stderr, KeyFile) {
		t.Errorf("missing key: %+v", r)
	}
	// ledger path is a directory
	os.WriteFile(filepath.Join(nokey, KeyFile), []byte(strings.Repeat("ab", 32)), 0o600)
	os.MkdirAll(filepath.Join(nokey, LedgerFile), 0o700)
	if r := run("", "verify", "--dir", nokey); r.code != 1 {
		t.Errorf("ledger is a directory: %+v", r)
	}
	// no state dir found from the working directory
	chdir(t, t.TempDir())
	if r := run("", "pending"); r.code != 1 {
		t.Errorf("no state dir: %+v", r)
	}
}

func TestCorruptLedger(t *testing.T) {
	_, state := project(t)
	path := filepath.Join(state, LedgerFile)
	os.Remove(path)
	db, _ := sql.Open("sqlite", "file:"+path)
	db.Exec(`CREATE TABLE ledger (seq TEXT, ts, kind, decision, actor, tool, command, path, cwd, rule, reason,
		approval_id, request_hash, repo, sha, detail, prev_hash, hash);
		INSERT INTO ledger (seq, kind, decision, approval_id, hash) VALUES ('abc', 'decision', 'approval-required', 'ap-1', 'h')`)
	db.Close()
	for _, args := range [][]string{
		{"pending"},
		{"verify"},
		{"evidence", "--from", "2026-01-01", "--to", "2026-01-02"},
		{"approve", "ap-1", "--by", "Jane"},
		{"anchor", "unused-checkpoint.json"},
	} {
		if r := run("", append(args, "--dir", state)...); r.code != 1 {
			t.Errorf("%v on a corrupt ledger: %+v", args, r)
		}
	}
}

func TestParseTime(t *testing.T) {
	tt, _ := parseTime("2026-02-03", true)
	if !tt.Equal(time.Date(2026, 2, 4, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("end date = %v", tt)
	}
	tt, _ = parseTime("2026-02-03T04:05:06+02:00", false)
	if !tt.Equal(time.Date(2026, 2, 3, 2, 5, 6, 0, time.UTC)) || tt.Location() != time.UTC {
		t.Errorf("rfc3339 = %v", tt)
	}
}

var _ io.Reader = errReader{}

var approvalIDRe = regexp.MustCompile(`ap-[0-9a-f]{12}`)

func TestVerifyBadSignatureAndHookBadPolicy(t *testing.T) {
	root, state := project(t)
	d, reason := decision(t, run(hookJSON(root, "Bash", map[string]any{"command": "git push origin main"}), "hook"))
	id := approvalIDRe.FindString(reason)
	if d != "deny" || run("", "approve", id, "--by", "Jane", "--dir", state).code != 0 {
		t.Fatal("approval setup failed")
	}
	// A different key: the chain is intact but the approval no longer verifies.
	os.WriteFile(filepath.Join(state, KeyFile), []byte(strings.Repeat("cd", 32)), 0o600)
	r := run("", "verify", "--dir", state)
	if r.code != 1 || !strings.Contains(r.stdout, "chain OK") || !strings.Contains(r.stdout, "invalid approval signatures in rows [2]") {
		t.Errorf("verify with another key: %+v", r)
	}

	os.WriteFile(filepath.Join(state, PolicyFile), []byte("version: 1\ndefault: maybe"), 0o644)
	if r := run(hookJSON(root, "Bash", map[string]any{"command": "git status"}), "hook"); r.code != 2 || !strings.Contains(r.stderr, "default must be") {
		t.Errorf("hook with a bad policy: %+v", r)
	}
}
