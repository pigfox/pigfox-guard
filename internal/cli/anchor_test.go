package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAnchor(t *testing.T) {
	root, state := project(t)
	hook := func(cmd string) { run(hookJSON(root, "Bash", map[string]any{"command": cmd}), "hook") }
	file := filepath.Join(t.TempDir(), "checkpoint.json")

	if r := run("", "anchor", file, "--dir", state); r.code != 1 || !strings.Contains(r.stderr, "empty") {
		t.Errorf("empty ledger: %+v", r)
	}
	hook("git status")
	hook("cat .env")
	r := run("", "anchor", file, "--dir", state)
	if r.code != 0 || !strings.Contains(r.stdout, "wrote "+file+": 2 rows") {
		t.Fatalf("anchor: %+v", r)
	}
	if r := run("", "anchor", file, "--dir", state); r.code != 1 {
		t.Errorf("anchor over an existing file: %+v", r)
	}
	hook("git diff")
	if r := run("", "anchor", "--verify", file, "--dir", state); r.code != 0 || !strings.Contains(r.stdout, "anchor OK: row 2") ||
		!strings.Contains(r.stdout, "now has 3 rows") {
		t.Errorf("verify: %+v", r)
	}

	// Rewrite the whole ledger with a fresh, valid chain.
	for _, ext := range []string{"", "-wal", "-shm"} {
		os.Remove(filepath.Join(state, LedgerFile) + ext)
	}
	hook("git status")
	hook("cat README.md")
	hook("git diff")
	if r := run("", "verify", "--dir", state); r.code != 0 {
		t.Fatalf("the rewritten chain verifies on its own: %+v", r)
	}
	if r := run("", "anchor", "--verify", file, "--dir", state); r.code != 1 || !strings.Contains(r.stdout, "anchor FAILED") ||
		!strings.Contains(r.stdout, "rewritten") {
		t.Errorf("verify a rewritten ledger: %+v", r)
	}

	// Usage, a missing checkpoint, a missing state dir, a corrupt ledger.
	for _, args := range [][]string{{"anchor"}, {"anchor", "a", "b"}} {
		if r := run("", append(args, "--dir", state)...); r.code != ExitUsage {
			t.Errorf("%v: %+v", args, r)
		}
	}
	if r := run("", "anchor", "--verify", filepath.Join(t.TempDir(), "none.json"), "--dir", state); r.code != 1 || !strings.Contains(r.stdout, "anchor FAILED") {
		t.Errorf("missing checkpoint: %+v", r)
	}
	if r := run("", "anchor", file, "--dir", t.TempDir()); r.code != 1 {
		t.Errorf("no policy: %+v", r)
	}
}

func TestAnchorWrongKey(t *testing.T) {
	root, state := project(t)
	run(hookJSON(root, "Bash", map[string]any{"command": "git status"}), "hook")
	file := filepath.Join(t.TempDir(), "c.json")
	if r := run("", "anchor", file, "--dir", state); r.code != 0 {
		t.Fatal(r)
	}
	os.WriteFile(filepath.Join(state, KeyFile), []byte(strings.Repeat("cd", 32)), 0o600)
	if r := run("", "anchor", "--verify", file, "--dir", state); r.code != 1 || !strings.Contains(r.stdout, "different key") {
		t.Errorf("wrong key: %+v", r)
	}
	// A tampered checkpoint file.
	data, _ := os.ReadFile(file)
	os.WriteFile(file, []byte(strings.Replace(string(data), `"rows":1`, `"rows":2`, 1)), 0o644)
	if r := run("", "anchor", "--verify", file, "--dir", state); r.code != 1 {
		t.Errorf("tampered: %+v", r)
	}
}
