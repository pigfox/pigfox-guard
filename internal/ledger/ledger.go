// Package ledger is pigfox-guard's append-only, hash-chained audit log in
// SQLite.
//
// Triggers refuse UPDATE and DELETE. Each row stores prev_hash, the hash of
// the row before it, and hash = SHA-256(prev_hash + "\n" + canonical JSON of
// the row's own fields). Changing, inserting or removing a row in the middle
// breaks the chain, which Verify reports.
package ledger

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite driver
)

// TimeFormat is the fixed-width UTC timestamp format of the ts column, so
// timestamps sort correctly as text.
const TimeFormat = "2006-01-02T15:04:05.000000000Z07:00"

// Genesis is the prev_hash of the first row.
var Genesis = strings.Repeat("0", 64)

// Row kinds.
const (
	KindDecision = "decision"
	KindApproval = "approval"
	KindMerge    = "merge"
	KindDeploy   = "deploy"
	// KindQuery is a check an agent asked for through the MCP server; it is
	// written only when the policy sets mcp.record_queries.
	KindQuery = "query"
)

// Entry is one ledger row.
type Entry struct {
	Seq         int64  `json:"seq"`
	TS          string `json:"ts"`
	Kind        string `json:"kind"`
	Decision    string `json:"decision"`
	Actor       string `json:"actor"`
	Tool        string `json:"tool"`
	Command     string `json:"command"`
	Path        string `json:"path"`
	Cwd         string `json:"cwd"`
	Rule        string `json:"rule"`
	Reason      string `json:"reason"`
	ApprovalID  string `json:"approval_id"`
	RequestHash string `json:"request_hash"`
	Repo        string `json:"repo"`
	Sha         string `json:"sha"`
	Detail      string `json:"detail"`
	PrevHash    string `json:"prev_hash"`
	Hash        string `json:"-"`
}

const columns = "seq, ts, kind, decision, actor, tool, command, path, cwd, rule, reason, approval_id, request_hash, repo, sha, detail, prev_hash, hash"

const schema = `
CREATE TABLE IF NOT EXISTS ledger (
  seq          INTEGER PRIMARY KEY,
  ts           TEXT NOT NULL,
  kind         TEXT NOT NULL,
  decision     TEXT NOT NULL DEFAULT '',
  actor        TEXT NOT NULL DEFAULT '',
  tool         TEXT NOT NULL DEFAULT '',
  command      TEXT NOT NULL DEFAULT '',
  path         TEXT NOT NULL DEFAULT '',
  cwd          TEXT NOT NULL DEFAULT '',
  rule         TEXT NOT NULL DEFAULT '',
  reason       TEXT NOT NULL DEFAULT '',
  approval_id  TEXT NOT NULL DEFAULT '',
  request_hash TEXT NOT NULL DEFAULT '',
  repo         TEXT NOT NULL DEFAULT '',
  sha          TEXT NOT NULL DEFAULT '',
  detail       TEXT NOT NULL DEFAULT '',
  prev_hash    TEXT NOT NULL,
  hash         TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ledger_ts ON ledger(ts);
CREATE INDEX IF NOT EXISTS ledger_request ON ledger(request_hash);
CREATE INDEX IF NOT EXISTS ledger_approval ON ledger(approval_id);
CREATE TRIGGER IF NOT EXISTS ledger_no_update BEFORE UPDATE ON ledger
BEGIN SELECT RAISE(ABORT, 'pigfox-guard ledger is append-only: UPDATE refused'); END;
CREATE TRIGGER IF NOT EXISTS ledger_no_delete BEFORE DELETE ON ledger
BEGIN SELECT RAISE(ABORT, 'pigfox-guard ledger is append-only: DELETE refused'); END;
`

// Ledger is an open ledger database.
type Ledger struct {
	DB  *sql.DB
	now func() time.Time
}

// Open opens (and creates if needed) the ledger at path.
func Open(path string) (*Ledger, error) {
	dsn := "file:" + path + "?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_txlock=immediate"
	db, _ := sql.Open("sqlite", dsn) // fails only for an unregistered driver
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("ledger: %w", err)
	}
	return &Ledger{DB: db, now: time.Now}, nil
}

// OpenReadOnly opens an existing ledger without the right to change it:
// SQLite refuses every write on this connection, and no schema is created.
func OpenReadOnly(path string) (*Ledger, error) {
	dsn := "file:" + path + "?mode=ro&_pragma=busy_timeout(10000)"
	db, _ := sql.Open("sqlite", dsn) // fails only for an unregistered driver
	if err := db.QueryRow("SELECT count(*) FROM ledger").Scan(new(int)); err != nil {
		db.Close()
		return nil, fmt.Errorf("ledger: %w", err)
	}
	return &Ledger{DB: db, now: time.Now}, nil
}

// SetClock replaces the clock used for new rows (for tests and fixtures).
func (l *Ledger) SetClock(now func() time.Time) { l.now = now }

// Close closes the database.
func (l *Ledger) Close() error { return l.DB.Close() }

// HashOf computes the chain hash of e from its fields and PrevHash.
func HashOf(e Entry) string {
	b, _ := json.Marshal(e) // Entry has only strings and an int: cannot fail
	sum := sha256.Sum256(append([]byte(e.PrevHash+"\n"), b...))
	return hex.EncodeToString(sum[:])
}

// Append adds e as the next row and returns it with Seq, TS, PrevHash and
// Hash filled in. The read of the chain head and the insert run in one
// immediate transaction, so concurrent writers serialize.
func (l *Ledger) Append(e Entry) (Entry, error) {
	tx, err := l.DB.Begin()
	if err != nil {
		return e, fmt.Errorf("ledger: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	var seq int64
	prev := Genesis
	err = tx.QueryRow("SELECT seq, hash FROM ledger ORDER BY seq DESC LIMIT 1").Scan(&seq, &prev)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return e, fmt.Errorf("ledger: %w", err)
	}
	e.Seq = seq + 1
	e.PrevHash = prev
	if e.TS == "" {
		e.TS = l.now().UTC().Format(TimeFormat)
	}
	e.Hash = HashOf(e)
	_, err = tx.Exec("INSERT INTO ledger ("+columns+") VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
		e.Seq, e.TS, e.Kind, e.Decision, e.Actor, e.Tool, e.Command, e.Path, e.Cwd, e.Rule, e.Reason,
		e.ApprovalID, e.RequestHash, e.Repo, e.Sha, e.Detail, e.PrevHash, e.Hash)
	if err != nil {
		return e, fmt.Errorf("ledger: %w", err)
	}
	return e, tx.Commit()
}

// Query returns the rows matching where (an SQL condition over the ledger
// columns, with ? placeholders), in sequence order.
func (l *Ledger) Query(where string, args ...any) ([]Entry, error) {
	q := "SELECT " + columns + " FROM ledger"
	if where != "" {
		q += " WHERE " + where
	}
	rows, err := l.DB.Query(q+" ORDER BY seq", args...)
	if err != nil {
		return nil, fmt.Errorf("ledger: %w", err)
	}
	defer rows.Close()
	var out []Entry
	for rows.Next() {
		var e Entry
		err := rows.Scan(&e.Seq, &e.TS, &e.Kind, &e.Decision, &e.Actor, &e.Tool, &e.Command, &e.Path,
			&e.Cwd, &e.Rule, &e.Reason, &e.ApprovalID, &e.RequestHash, &e.Repo, &e.Sha, &e.Detail,
			&e.PrevHash, &e.Hash)
		if err != nil {
			return nil, fmt.Errorf("ledger: %w", err)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// VerifyResult is the outcome of checking the hash chain.
type VerifyResult struct {
	OK      bool   `json:"ok"`
	Rows    int    `json:"rows"`
	Head    string `json:"head,omitempty"`
	BadSeq  int64  `json:"bad_seq,omitempty"`
	Problem string `json:"problem,omitempty"`
}

// Verify walks the whole chain and reports the first broken row.
func (l *Ledger) Verify() (VerifyResult, error) {
	rows, err := l.Query("")
	if err != nil {
		return VerifyResult{}, err
	}
	return VerifyEntries(rows), nil
}

// VerifyEntries checks a full chain of rows, starting from the first row.
func VerifyEntries(rows []Entry) VerifyResult {
	res := VerifyResult{OK: true, Rows: len(rows)}
	prev := Genesis
	for i, e := range rows {
		bad := func(problem string) VerifyResult {
			return VerifyResult{OK: false, Rows: len(rows), BadSeq: e.Seq, Problem: problem}
		}
		if e.Seq != int64(i+1) {
			return bad(fmt.Sprintf("row %d: expected sequence %d (a row was removed or inserted)", e.Seq, i+1))
		}
		if e.PrevHash != prev {
			return bad(fmt.Sprintf("row %d: prev_hash does not match the hash of row %d", e.Seq, e.Seq-1))
		}
		if HashOf(e) != e.Hash {
			return bad(fmt.Sprintf("row %d: content does not match its hash (the row was changed)", e.Seq))
		}
		prev = e.Hash
	}
	res.Head = prev
	return res
}
