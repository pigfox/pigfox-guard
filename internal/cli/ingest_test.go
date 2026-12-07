package cli

import (
	"bytes"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIngest(t *testing.T) {
	_, state := project(t)
	gh := filepath.Join("..", "ingest", "testdata", "github-events.json")
	ci, _ := os.ReadFile(filepath.Join("..", "ingest", "testdata", "ci-results.json"))
	if r := run("", "ingest", "github", gh, "--dir", state); r.code != 0 || r.stdout != "ingested github: 8 added, 0 already recorded, 2 skipped (event or action not tracked)\n" {
		t.Errorf("first ingest: %+v", r)
	}
	if r := run("", "ingest", "github", gh, "--dir", state); r.code != 0 || !strings.Contains(r.stdout, "0 added, 8 already recorded") {
		t.Errorf("second ingest: %+v", r)
	}
	if r := run(string(ci), "ingest", "ci", "-", "--dir", state); r.code != 0 || !strings.Contains(r.stdout, "ingested ci: 5 added") {
		t.Errorf("ci from stdin: %+v", r)
	}
	if r := run("", "verify", "--dir", state); r.code != 0 || !strings.Contains(r.stdout, "chain OK: 13 rows") {
		t.Errorf("verify: %+v", r)
	}
	r := run("", "evidence", "--from", "2000-01-01", "--to", "2100-01-01", "--dir", state)
	if !strings.Contains(r.stdout, "CI gate failed on the merged commit: go test") {
		t.Errorf("evidence lacks the CC8.1 exception:\n%s", r.stdout)
	}

	for _, args := range [][]string{{"ingest"}, {"ingest", "gitlab", "x.json"}, {"ingest", "ci"}} {
		if r := run("", append(args, "--dir", state)...); r.code != ExitUsage {
			t.Errorf("%v: %+v", args, r)
		}
	}
	if r := run("", "ingest", "ci", filepath.Join(t.TempDir(), "missing.json"), "--dir", state); r.code != 1 {
		t.Errorf("missing file: %+v", r)
	}
	if r := run(`{"repo":"r","sha":"nope"}`, "ingest", "ci", "-", "--dir", state); r.code != 1 || !strings.Contains(r.stderr, "ci input refused, nothing recorded") {
		t.Errorf("bad input: %+v", r)
	}
	var out, errb bytes.Buffer
	if code := Run([]string{"ingest", "ci", "-", "--dir", state}, errReader{}, &out, &errb); code != 1 {
		t.Errorf("read error: %d %s", code, errb.String())
	}
	if r := run("", "ingest", "github", gh, "--dir", t.TempDir()); r.code != 1 {
		t.Errorf("no policy: %+v", r)
	}
	db, _ := sql.Open("sqlite", "file:"+filepath.Join(state, LedgerFile))
	db.Exec("CREATE TRIGGER no_insert BEFORE INSERT ON ledger BEGIN SELECT RAISE(ABORT, 'disk on fire'); END")
	db.Close()
	gate := `{"repo":"r","sha":"` + strings.Repeat("a", 40) + `","run_id":"9","gates":[{"name":"t","result":"pass","finished_at":"2026-01-01T00:00:00Z"}]}`
	if r := run(gate, "ingest", "ci", "-", "--dir", state); r.code != 1 || !strings.Contains(r.stderr, "disk on fire") {
		t.Errorf("store error: %+v", r)
	}
}
