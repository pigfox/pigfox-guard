package ledger

import (
	"database/sql"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func open(t *testing.T) (*Ledger, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ledger.db")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l, path
}

func appendN(t *testing.T, l *Ledger, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		if _, err := l.Append(Entry{Kind: KindDecision, Decision: "allow", Tool: "Bash", Command: "git status"}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAppendAndVerify(t *testing.T) {
	l, _ := open(t)
	fixed := time.Date(2026, 1, 2, 3, 4, 5, 6, time.UTC)
	l.SetClock(func() time.Time { return fixed })
	e1, err := l.Append(Entry{Kind: KindDecision, Decision: "deny", Reason: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if e1.Seq != 1 || e1.PrevHash != Genesis || e1.TS != "2026-01-02T03:04:05.000000006Z" || e1.Hash != HashOf(e1) {
		t.Errorf("first row: %+v", e1)
	}
	e2, err := l.Append(Entry{Kind: KindMerge, Repo: "./project", Sha: strings.Repeat("b", 40), TS: "2026-02-01T00:00:00.000000000Z"})
	if err != nil {
		t.Fatal(err)
	}
	if e2.Seq != 2 || e2.PrevHash != e1.Hash || e2.TS != "2026-02-01T00:00:00.000000000Z" {
		t.Errorf("second row: %+v", e2)
	}
	rows, err := l.Query("kind = ?", KindMerge)
	if err != nil || len(rows) != 1 || rows[0] != e2 {
		t.Errorf("Query = %+v, %v", rows, err)
	}
	res, err := l.Verify()
	if err != nil || !res.OK || res.Rows != 2 || res.Head != e2.Hash {
		t.Errorf("Verify = %+v, %v", res, err)
	}
	empty, _ := open(t)
	if res, _ := empty.Verify(); !res.OK || res.Rows != 0 || res.Head != Genesis {
		t.Errorf("empty Verify = %+v", res)
	}
}

func TestTriggersRefuseChanges(t *testing.T) {
	l, _ := open(t)
	appendN(t, l, 2)
	if _, err := l.DB.Exec("UPDATE ledger SET reason = 'x' WHERE seq = 1"); err == nil || !strings.Contains(err.Error(), "append-only") {
		t.Errorf("UPDATE: %v", err)
	}
	if _, err := l.DB.Exec("DELETE FROM ledger WHERE seq = 2"); err == nil || !strings.Contains(err.Error(), "append-only") {
		t.Errorf("DELETE: %v", err)
	}
	if _, err := l.DB.Exec("DELETE FROM ledger"); err == nil {
		t.Error("DELETE all (truncate) should be refused")
	}
}

// tamper drops the triggers, as an attacker with write access to the file
// could, and runs stmt.
func tamper(t *testing.T, path, stmt string) *Ledger {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"DROP TRIGGER ledger_no_update", "DROP TRIGGER ledger_no_delete", stmt} {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	db.Close()
	l, err := Open(path) // recreates the triggers
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func TestTamperDetected(t *testing.T) {
	tests := []struct {
		name, stmt string
		bad        int64
		problem    string
	}{
		{"changed content", "UPDATE ledger SET decision = 'allow', reason = 'nothing to see' WHERE seq = 3", 3, "content does not match"},
		{"changed and rehashed", "REHASH", 3, "prev_hash does not match"},
		{"deleted middle row", "DELETE FROM ledger WHERE seq = 2", 3, "expected sequence 2"},
		{"inserted row", "INSERT INTO ledger (seq, ts, kind, prev_hash, hash) VALUES (0, 'x', 'decision', '', '')", 0, "expected sequence 1"},
		{"changed prev_hash", "UPDATE ledger SET prev_hash = 'x' WHERE seq = 1", 1, "prev_hash does not match"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l, path := open(t)
			appendN(t, l, 4)
			stmt := tt.stmt
			if stmt == "REHASH" {
				// Change row 2 and give it a correct new hash: row 3's
				// prev_hash no longer matches.
				rows, _ := l.Query("seq = 2")
				e := rows[0]
				e.Reason = "rewritten"
				stmt = "UPDATE ledger SET reason = 'rewritten', hash = '" + HashOf(e) + "' WHERE seq = 2"
			}
			l2 := tamper(t, path, stmt)
			res, err := l2.Verify()
			if err != nil {
				t.Fatal(err)
			}
			if res.OK || res.BadSeq != tt.bad || !strings.Contains(res.Problem, tt.problem) {
				t.Errorf("Verify = %+v, want bad row %d with %q", res, tt.bad, tt.problem)
			}
		})
	}
}

func TestConcurrentAppends(t *testing.T) {
	_, path := open(t)
	var wg sync.WaitGroup
	errs := make(chan error, 40)
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			l, err := Open(path) // one handle per writer, like separate hook processes
			if err != nil {
				errs <- err
				return
			}
			defer l.Close()
			for i := 0; i < 10; i++ {
				if _, err := l.Append(Entry{Kind: KindDecision, Decision: "allow"}); err != nil {
					errs <- err
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	l, _ := Open(path)
	defer l.Close()
	if res, _ := l.Verify(); !res.OK || res.Rows != 40 {
		t.Errorf("after concurrent appends: %+v", res)
	}
}

func TestErrors(t *testing.T) {
	if _, err := Open(filepath.Join(t.TempDir(), "missing", "dir", "ledger.db")); err == nil {
		t.Error("Open in a missing directory: want error")
	}

	l, _ := open(t)
	l.Close()
	if _, err := l.Append(Entry{}); err == nil {
		t.Error("Append on closed db: want error")
	}
	if _, err := l.Query(""); err == nil {
		t.Error("Query on closed db: want error")
	}
	if _, err := l.Verify(); err == nil {
		t.Error("Verify on closed db: want error")
	}

	l2, _ := open(t)
	if _, err := l2.DB.Exec("CREATE TRIGGER no_insert BEFORE INSERT ON ledger BEGIN SELECT RAISE(ABORT, 'no'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := l2.Append(Entry{}); err == nil {
		t.Error("Append with failing insert: want error")
	}

	// A ledger table with the wrong column types cannot be scanned.
	path := filepath.Join(t.TempDir(), "bad.db")
	db, _ := sql.Open("sqlite", "file:"+path)
	if _, err := db.Exec(`CREATE TABLE ledger (seq TEXT, ts, kind, decision, actor, tool, command, path, cwd, rule, reason,
		approval_id, request_hash, repo, sha, detail, prev_hash, hash);
		INSERT INTO ledger (seq, hash) VALUES ('abc', 'h')`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	l3, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l3.Close()
	if _, err := l3.Query(""); err == nil {
		t.Error("Query of a corrupt table: want error")
	}
	if _, err := l3.Append(Entry{}); err == nil {
		t.Error("Append to a corrupt table: want error")
	}
}

func TestOpenReadOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "l.db")
	if _, err := OpenReadOnly(path); err == nil {
		t.Error("missing ledger: want error")
	}
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	l.Append(Entry{Kind: KindDecision})
	l.Close()
	ro, err := OpenReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	if res, err := ro.Verify(); err != nil || !res.OK || res.Rows != 1 {
		t.Errorf("verify read-only: %+v, %v", res, err)
	}
	if _, err := ro.Append(Entry{Kind: KindDecision}); err == nil {
		t.Error("read-only append: want error")
	}
}
