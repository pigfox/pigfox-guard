package policytest

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/pigfox/pigfox-guard/internal/policy"
)

func TestTablesHold(t *testing.T) {
	f := New(t)
	p, err := policy.Load(filepath.Join(f.Root, ".pigfox-guard", "policy.yaml"), f.Home)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, c := range append(Commands(f), Files(f)...) {
		req := policy.Request{Tool: c.Tool, Path: c.Input, Cwd: f.Root}
		if c.Tool == "Bash" {
			req = policy.Request{Tool: c.Tool, Command: c.Input, Cwd: f.Root}
		}
		if d := p.Decide(req); d.Outcome != c.Outcome {
			t.Errorf("%s %q: got %s, want %s", c.Tool, c.Input, d.Outcome, c.Outcome)
		}
		n++
	}
	if n < 100 {
		t.Errorf("only %d cases", n)
	}
}

// fatalTB records Fatal instead of stopping, to reach New's error paths.
type fatalTB struct {
	testing.TB
	dir    string
	failed bool
}

func (f *fatalTB) TempDir() string   { return f.dir }
func (f *fatalTB) Fatal(args ...any) { f.failed = true; panic(f) }
func (f *fatalTB) Helper()           {}

func TestNewFailures(t *testing.T) {
	for name, dir := range map[string]string{"missing temp dir": "/nonexistent-policytest", "read-only temp dir": readOnly(t)} {
		tb := &fatalTB{TB: t, dir: dir}
		func() {
			defer func() { _ = recover() }()
			New(tb)
		}()
		if !tb.failed {
			t.Errorf("%s: New did not fail", name)
		}
	}
}

func readOnly(t *testing.T) string {
	d := t.TempDir()
	if err := os.Chmod(d, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(d, 0o755) })
	return d
}
