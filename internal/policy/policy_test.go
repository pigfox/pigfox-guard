package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testPolicy = `
version: 1
commands:
  allow:
    - "git status"
    - "git diff"
    - "git show <sha40>"
    - "git log -n <int>"
    - "git checkout <word>"
    - "git cat-file -p <sha>"
    - "go test <enum:./...|./internal/...>"
    - "cat <path-under:.>"
    - "ls <path-under:docs>"
    - "git commit -m <text>"
    - "CGO_ENABLED=0 go build ./..."
    - "pigfox-guard check <text>"
    - "echo <text>"
    - "sh scripts/ci.sh"
  ask:
    - "go mod tidy"
  approval:
    - form: "git push origin main"
      action: publish
      reason: "pushing to main publishes"
    - form: "rm <path-under:.>"
      action: delete
paths:
  writable: [".", "~/cache", "/tmp/pigfox-guard-test-nonexistent"]
  forbidden: [".env", "*.pem", "secrets/", "~/.ssh"]
tools:
  allow: [Read, Grep]
  ask: [WebFetch]
approvals:
  expiry: 2h
`

type fixture struct {
	root, home string
	p          *Policy
}

// newFixture makes a project root with .pigfox-guard/policy.yaml, a home
// directory and an outside directory, all in a temp dir.
func newFixture(t *testing.T, policyText string) fixture {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(base, "project")
	home := filepath.Join(base, "home")
	for _, d := range []string{root + "/.pigfox-guard", root + "/docs", root + "/secrets", home + "/.ssh", home + "/cache", base + "/outside"} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	pf := filepath.Join(root, ".pigfox-guard", "policy.yaml")
	if err := os.WriteFile(pf, []byte(policyText), 0o644); err != nil {
		t.Fatal(err)
	}
	p, err := Load(pf, home)
	if err != nil {
		t.Fatal(err)
	}
	return fixture{root: root, home: home, p: p}
}

func TestLoadErrors(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "missing.yaml"), ""); err == nil {
		t.Error("missing file: want error")
	}
	bad := map[string]string{
		"not yaml":            "version: [",
		"unknown field":       "version: 1\ncomands: {}",
		"version":             "version: 2",
		"default":             "version: 1\ndefault: allow",
		"expiry":              "version: 1\napprovals: {expiry: soon}",
		"expiry zero":         "version: 1\napprovals: {expiry: 0s}",
		"expiry long":         "version: 1\napprovals: {expiry: 9999h}",
		"action":              "version: 1\ncommands: {approval: [{form: x, action: launch}]}",
		"approval form":       "version: 1\ncommands: {approval: [{form: '', action: send}]}",
		"allow empty form":    "version: 1\ncommands: {allow: ['  ']}",
		"unknown placeholder": "version: 1\ncommands: {allow: ['x <nope>']}",
		"bad placeholder":     "version: 1\ncommands: {allow: ['x <a b>']}",
		"half placeholder":    "version: 1\ncommands: {allow: ['x <sha40']}",
		"enum no values":      "version: 1\ncommands: {allow: ['x <enum>']}",
		"path-under no dir":   "version: 1\ncommands: {allow: ['x <path-under>']}",
		"arg on typed":        "version: 1\ncommands: {allow: ['x <sha40:x>']}",
		"ask form":            "version: 1\ncommands: {ask: ['x <bad>']}",
		"writable empty":      "version: 1\npaths: {writable: ['']}",
		"forbidden empty":     "version: 1\npaths: {forbidden: ['']}",
		"forbidden pattern":   "version: 1\npaths: {forbidden: ['[']}",
	}
	for name, text := range bad {
		if _, err := Parse([]byte(text), "/r", "/r/.pigfox-guard", "/h"); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func TestLoadRelativeWithoutCwd(t *testing.T) {
	wd, _ := os.Getwd()
	defer os.Chdir(wd) //nolint:errcheck
	dir := t.TempDir()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := Load("policy.yaml", ""); err == nil {
		t.Error("want error when the working directory is gone")
	}
}

func TestDefaults(t *testing.T) {
	p, err := Parse([]byte("version: 1"), "/r", "/r/.pigfox-guard", "/h")
	if err != nil {
		t.Fatal(err)
	}
	if p.Expiry != time.Hour {
		t.Errorf("default expiry = %v", p.Expiry)
	}
	if d := p.Decide(Request{Tool: "Bash", Command: "ls"}); d.Outcome != Deny || !strings.Contains(d.Reason, "default: deny") {
		t.Errorf("default decision = %+v", d)
	}
	p, err = Parse([]byte("version: 1\ndefault: ask"), "/r", "/r/.pigfox-guard", "/h")
	if err != nil {
		t.Fatal(err)
	}
	if d := p.Decide(Request{Tool: "Bash", Command: "ls"}); d.Outcome != Ask || d.Rule != "default" {
		t.Errorf("default ask decision = %+v", d)
	}
	if d := p.Decide(Request{Tool: "Bash", Command: "ls ; ls"}); d.Outcome != Ask {
		t.Errorf("compound default ask = %+v", d)
	}
	p, err = Parse([]byte("version: 1\ndefault: deny"), "/r", "/r/.pigfox-guard", "/h")
	if err != nil || p.def != Deny {
		t.Errorf("explicit deny: %v %v", err, p)
	}
}

// The command and file tool tables live in policytest (shared_test.go runs
// them); these are the checks that need the compiled policy's internals.
func TestCommandExtras(t *testing.T) {
	f := newFixture(t, testPolicy)
	if err := os.WriteFile(filepath.Join(f.root, "notes.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if d := f.p.Decide(Request{Tool: "Bash", Command: "rm notes.txt", Cwd: f.root}); d.Action != "delete" {
		t.Errorf("approval action = %q", d.Action)
	}
	// empty cwd means the project root
	if d := f.p.Decide(Request{Tool: "Bash", Command: "cat notes.txt"}); d.Outcome != Allow {
		t.Errorf("empty cwd: %+v", d)
	}
	// a forbidden pattern can match a parent directory of the cwd
	if d := f.p.Decide(Request{Tool: "Bash", Command: "git status", Cwd: filepath.Join(f.root, "secrets")}); d.Outcome != Deny {
		t.Errorf("cwd inside forbidden: %+v", d)
	}
}

func TestStateDirSymlinked(t *testing.T) {
	// When the state directory is reached through a symlink, its real
	// location is protected too.
	base, _ := filepath.EvalSymlinks(t.TempDir())
	real := filepath.Join(base, "real-state")
	if err := os.MkdirAll(real, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "proj", ".pigfox-guard")
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	p, err := Parse([]byte("version: 1\npaths: {writable: ['/']}"), filepath.Dir(link), link, "")
	if err != nil {
		t.Fatal(err)
	}
	if d := p.CheckWrite(filepath.Join(real, "key"), "/"); d.Outcome != Deny {
		t.Errorf("real state dir write: %+v", d)
	}
	if d := p.CheckWrite(filepath.Join(base, "elsewhere"), "/"); d.Outcome != Allow {
		t.Errorf("write under / : %+v", d)
	}
}

func TestDanglingPolicyEntries(t *testing.T) {
	base, _ := filepath.EvalSymlinks(t.TempDir())
	if err := os.Symlink(filepath.Join(base, "gone"), filepath.Join(base, "w")); err != nil {
		t.Fatal(err)
	}
	p, err := Parse([]byte("version: 1\npaths: {writable: [w, ok], forbidden: [./w]}\ncommands: {allow: ['cat <path-under:w>']}"), base, base+"/.pigfox-guard", "")
	if err != nil {
		t.Fatal(err)
	}
	if d := p.CheckWrite(filepath.Join(base, "w", "x"), base); d.Outcome != Deny {
		t.Errorf("write through dangling writable entry: %+v", d)
	}
	if d := p.CheckWrite(filepath.Join(base, "ok", "x"), base); d.Outcome != Allow {
		t.Errorf("write next to a dangling forbidden entry: %+v", d)
	}
	if d := p.CheckCommand("cat w/x", base); d.Outcome != Deny {
		t.Errorf("path-under a dangling dir: %+v", d)
	}
}

func TestUnder(t *testing.T) {
	tests := []struct {
		p, d string
		want bool
	}{
		{"/a/b", "/a", true},
		{"/a", "/a", true},
		{"/ab", "/a", false},
		{"/x", "/", true},
	}
	for _, tt := range tests {
		if got := Under(tt.p, tt.d); got != tt.want {
			t.Errorf("Under(%q, %q) = %v", tt.p, tt.d, got)
		}
	}
}

func TestHomeExpansionInPolicy(t *testing.T) {
	p, err := Parse([]byte("version: 1\npaths: {writable: ['~'], forbidden: ['~/.aws']}"), "/r", "/r/.pigfox-guard", "/nonexistent-home")
	if err != nil {
		t.Fatal(err)
	}
	if p.writable[0] != "/nonexistent-home" || p.forbidden[0] != "/nonexistent-home/.aws" {
		t.Errorf("home expansion: %v %v", p.writable, p.forbidden)
	}
	if d := p.CheckWrite("/nonexistent-home/.aws/credentials", "/"); d.Outcome != Deny {
		t.Errorf("forbidden under home: %+v", d)
	}
}
