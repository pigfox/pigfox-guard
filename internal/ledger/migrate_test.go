package ledger

import (
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// schemaV1 is the ledger schema of pigfox-guard 0.1.0, before event_id.
const schemaV1 = `
CREATE TABLE ledger (
  seq INTEGER PRIMARY KEY, ts TEXT NOT NULL, kind TEXT NOT NULL,
  decision TEXT NOT NULL DEFAULT '', actor TEXT NOT NULL DEFAULT '', tool TEXT NOT NULL DEFAULT '',
  command TEXT NOT NULL DEFAULT '', path TEXT NOT NULL DEFAULT '', cwd TEXT NOT NULL DEFAULT '',
  rule TEXT NOT NULL DEFAULT '', reason TEXT NOT NULL DEFAULT '', approval_id TEXT NOT NULL DEFAULT '',
  request_hash TEXT NOT NULL DEFAULT '', repo TEXT NOT NULL DEFAULT '', sha TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '', prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE TRIGGER ledger_no_update BEFORE UPDATE ON ledger
BEGIN SELECT RAISE(ABORT, 'pigfox-guard ledger is append-only: UPDATE refused'); END;
CREATE TRIGGER ledger_no_delete BEFORE DELETE ON ledger
BEGIN SELECT RAISE(ABORT, 'pigfox-guard ledger is append-only: DELETE refused'); END;
`

// oldLedger writes a version 1 ledger with three chained rows, the way
// 0.1.0 wrote them.
func oldLedger(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "v1.db")
	db, _ := sql.Open("sqlite", "file:"+path)
	defer db.Close()
	if _, err := db.Exec(schemaV1); err != nil {
		t.Fatal(err)
	}
	prev := Genesis
	for i, e := range []Entry{
		{Kind: KindDecision, Decision: "allow", Actor: "session:a", Tool: "Bash", Command: "git status"},
		{Kind: KindMerge, Decision: "recorded", Actor: "ci", Repo: "example.com/r", Sha: "4f2a9c1e8b7d6a5f4e3d2c1b0a9f8e7d6c5b4a39", Detail: `{"ref":"main"}`},
		{Kind: KindDecision, Decision: "deny", Tool: "Bash", Command: "cat .env", Rule: "paths.forbidden"},
	} {
		e.Seq, e.TS, e.PrevHash = int64(i+1), "2026-11-01T00:00:0"+string(rune('0'+i))+".000000000Z", prev
		e.Hash = HashOf(e)
		if _, err := db.Exec(`INSERT INTO ledger (seq, ts, kind, decision, actor, tool, command, path, cwd, rule, reason,
			approval_id, request_hash, repo, sha, detail, prev_hash, hash) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			e.Seq, e.TS, e.Kind, e.Decision, e.Actor, e.Tool, e.Command, e.Path, e.Cwd, e.Rule, e.Reason,
			e.ApprovalID, e.RequestHash, e.Repo, e.Sha, e.Detail, e.PrevHash, e.Hash); err != nil {
			t.Fatal(err)
		}
		prev = e.Hash
	}
	return path
}

func userVersion(t *testing.T, l *Ledger) int {
	t.Helper()
	var v int
	if err := l.DB.QueryRow("PRAGMA user_version").Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestOldLedgerOpensAndUpgrades(t *testing.T) {
	path := oldLedger(t)

	// Read-only: no upgrade, but the chain reads and verifies.
	ro, err := OpenReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	if res, err := ro.Verify(); err != nil || !res.OK || res.Rows != 3 {
		t.Errorf("read-only v1: %+v, %v", res, err)
	}
	if userVersion(t, ro) != 0 {
		t.Error("read-only open changed the schema")
	}
	ro.Close()

	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	before, _ := l.Verify()
	if !before.OK || before.Rows != 3 || userVersion(t, l) != SchemaVersion {
		t.Fatalf("after upgrade: %+v, version %d", before, userVersion(t, l))
	}
	if _, err := l.Append(Entry{Kind: "ci_gate", EventID: "ci:x"}); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append(Entry{Kind: "ci_gate", EventID: "ci:x"}); !errors.Is(err, ErrDuplicate) {
		t.Errorf("duplicate event: %v", err)
	}
	if _, err := l.DB.Exec("UPDATE ledger SET reason = 'x' WHERE seq = 1"); err == nil {
		t.Error("triggers lost in the upgrade")
	}
	after, _ := l.Verify()
	if !after.OK || after.Rows != 4 {
		t.Errorf("verify after append: %+v", after)
	}
	rows, _ := l.Query("event_id != ''")
	if len(rows) != 1 || rows[0].EventID != "ci:x" {
		t.Errorf("event rows: %+v", rows)
	}
	l.Close()

	// Opening again is a no-op.
	l2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if res, _ := l2.Verify(); !res.OK || res.Rows != 4 {
		t.Errorf("reopen: %+v", res)
	}
	l2.Close()
}

// The hash of a row without an event id is computed exactly as 0.1.0 did
// (the same JSON, without an event_id key); with an id, the id is hashed.
func TestEventIDInHash(t *testing.T) {
	e := Entry{Seq: 1, TS: "t", Kind: KindDecision, Command: "git status", PrevHash: Genesis}
	old, _ := json.Marshal(map[string]any{
		"seq": e.Seq, "ts": e.TS, "kind": e.Kind, "decision": "", "actor": "", "tool": "", "command": e.Command,
		"path": "", "cwd": "", "rule": "", "reason": "", "approval_id": "", "request_hash": "", "repo": "",
		"sha": "", "detail": "", "prev_hash": e.PrevHash,
	})
	var a, b map[string]any
	newJSON, _ := json.Marshal(e)
	json.Unmarshal(old, &a)
	json.Unmarshal(newJSON, &b)
	if len(a) != len(b) || HashOf(e) == "" {
		t.Errorf("an empty event_id changed the hashed fields: %s", newJSON)
	}
	withID := e
	withID.EventID = "github:x"
	if HashOf(withID) == HashOf(e) {
		t.Error("event_id is not part of the hash")
	}
}

func TestMigrationFailures(t *testing.T) {
	// A view named ledger: the schema statement is a no-op and the column
	// cannot be added.
	path := filepath.Join(t.TempDir(), "view.db")
	db, _ := sql.Open("sqlite", "file:"+path)
	db.Exec("CREATE VIEW ledger AS SELECT 1 AS seq")
	db.Close()
	if _, err := Open(path); err == nil {
		t.Error("view: want error")
	}

	// Duplicate event ids written behind the ledger's back: the unique index
	// cannot be built.
	path = filepath.Join(t.TempDir(), "dup.db")
	db, _ = sql.Open("sqlite", "file:"+path)
	db.Exec(schemaV1 + "ALTER TABLE ledger ADD COLUMN event_id TEXT NOT NULL DEFAULT '';" +
		"INSERT INTO ledger (seq, ts, kind, prev_hash, hash, event_id) VALUES (1,'t','k','p','h','e'), (2,'t','k','p','h','e');")
	db.Close()
	if _, err := Open(path); err == nil {
		t.Error("duplicate event ids: want error")
	}

	// A read-only open of a file that is not a ledger.
	junk := filepath.Join(t.TempDir(), "junk.db")
	os.WriteFile(junk, []byte("not a database, not a database, not a database, not a database, not a database"), 0o644)
	if _, err := OpenReadOnly(junk); err == nil {
		t.Error("junk: want error")
	}
}
