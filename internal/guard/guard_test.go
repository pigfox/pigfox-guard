package guard

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pigfox/pigfox-guard/internal/approval"
	"github.com/pigfox/pigfox-guard/internal/ledger"
	"github.com/pigfox/pigfox-guard/internal/policy"
)

const pol = `
version: 1
commands:
  allow: ["git status"]
  ask: ["go mod tidy"]
  approval:
    - {form: "git push origin main", action: publish}
paths:
  writable: ["."]
approvals:
  expiry: 1h
`

var key = []byte(strings.Repeat("s", 32))

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newGuard(t *testing.T) (*Guard, *clock, string) {
	t.Helper()
	dir := t.TempDir()
	p, err := policy.Parse([]byte(pol), dir, filepath.Join(dir, ".pigfox-guard"), "")
	if err != nil {
		t.Fatal(err)
	}
	l, err := ledger.Open(filepath.Join(dir, "ledger.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	c := &clock{time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)}
	l.SetClock(c.now)
	return &Guard{Policy: p, Ledger: l, Key: key, Now: c.now}, c, dir
}

func bash(dir, cmd string) Call {
	return Call{Tool: "Bash", Input: map[string]any{"command": cmd, "description": "d"}, Cwd: dir, Actor: "session:test"}
}

func TestEvaluateRecordsEveryDecision(t *testing.T) {
	g, _, dir := newGuard(t)
	cases := []struct {
		call    Call
		outcome string
	}{
		{bash(dir, "git status"), policy.Allow},
		{bash(dir, "curl example.com"), policy.Deny},
		{bash(dir, "go mod tidy"), policy.Ask},
		{Call{Tool: "Write", Input: map[string]any{"file_path": filepath.Join(dir, "a.txt"), "content": "x"}, Cwd: dir}, policy.Allow},
		{Call{Tool: "NotebookEdit", Input: map[string]any{"notebook_path": "/elsewhere/n.ipynb"}, Cwd: dir}, policy.Deny},
	}
	for _, c := range cases {
		res, err := g.Evaluate(c.call)
		if err != nil || res.Outcome != c.outcome {
			t.Errorf("%v: %+v, %v", c.call.Input, res, err)
		}
	}
	rows, _ := g.Ledger.Query("")
	if len(rows) != len(cases) {
		t.Fatalf("rows = %d", len(rows))
	}
	if rows[0].Actor != "session:test" || rows[0].Command != "git status" || rows[0].RequestHash == "" || rows[3].Path == "" || rows[4].Path != "/elsewhere/n.ipynb" {
		t.Errorf("rows: %+v", rows)
	}
}

func TestRequestHash(t *testing.T) {
	a := RequestHash("Bash", "/p", map[string]any{"command": "x", "description": "one", "timeout": 1.0})
	b := RequestHash("Bash", "/p", map[string]any{"command": "x", "description": "two", "run_in_background": true})
	if a != b {
		t.Error("volatile fields changed the request hash")
	}
	if a == RequestHash("Bash", "/q", map[string]any{"command": "x"}) || a == RequestHash("Bash", "/p", map[string]any{"command": "y"}) {
		t.Error("different calls share a request hash")
	}
}

func TestApprovalFlow(t *testing.T) {
	g, c, dir := newGuard(t)
	push := bash(dir, "git push origin main")

	r1, err := g.Evaluate(push)
	if err != nil || r1.Outcome != policy.Deny || r1.ApprovalID == "" || !strings.Contains(r1.Reason, "pigfox-guard approve "+r1.ApprovalID) {
		t.Fatalf("first attempt: %+v, %v", r1, err)
	}
	r2, _ := g.Evaluate(push)
	if r2.ApprovalID != r1.ApprovalID {
		t.Errorf("retry before approval got a new id: %s vs %s", r2.ApprovalID, r1.ApprovalID)
	}
	if p, _ := g.Pending(); len(p) != 1 || p[0].ApprovalID != r1.ApprovalID {
		t.Errorf("pending = %+v", p)
	}

	if _, err := g.Approve(r1.ApprovalID, "bad\nname"); err == nil {
		t.Error("approver with a newline: want error")
	}
	if _, err := g.Approve("ap-unknown", "Jane"); err == nil {
		t.Error("unknown id: want error")
	}
	rec, err := g.Approve(r1.ApprovalID, "Jane Doe")
	if err != nil || rec.By != "Jane Doe" || rec.Action != "publish" || !approval.Valid(key, rec) {
		t.Fatalf("Approve = %+v, %v", rec, err)
	}
	if rec.ExpiresAt != "2026-03-01T13:00:00.000000000Z" {
		t.Errorf("expiry = %s", rec.ExpiresAt)
	}
	if _, err := g.Approve(r1.ApprovalID, "Jane Doe"); err == nil || !strings.Contains(err.Error(), "already approved") {
		t.Errorf("double approve: %v", err)
	}
	if p, _ := g.Pending(); len(p) != 0 {
		t.Errorf("pending after approval = %+v", p)
	}

	// A different call does not use the approval.
	other := bash(dir, "git push origin main")
	other.Cwd = filepath.Join(dir, "sub")
	if r, _ := g.Evaluate(other); r.Outcome != policy.Deny {
		t.Errorf("other cwd used the approval: %+v", r)
	}

	r3, err := g.Evaluate(push)
	if err != nil || r3.Outcome != policy.Allow || r3.ApprovalID != r1.ApprovalID || !strings.Contains(r3.Reason, "approved by Jane Doe") {
		t.Fatalf("approved attempt: %+v, %v", r3, err)
	}
	if _, err := g.Approve(r1.ApprovalID, "Jane Doe"); err == nil || !strings.Contains(err.Error(), "already used") {
		t.Errorf("approve a used id: %v", err)
	}
	r4, _ := g.Evaluate(push)
	if r4.Outcome != policy.Deny || r4.ApprovalID == r1.ApprovalID {
		t.Errorf("approval reused: %+v", r4)
	}

	// An approval that expires before use does not pass; approving again works.
	if _, err := g.Approve(r4.ApprovalID, "Jane Doe"); err != nil {
		t.Fatal(err)
	}
	c.t = c.t.Add(2 * time.Hour)
	r5, _ := g.Evaluate(push)
	if r5.Outcome != policy.Deny || r5.ApprovalID != r4.ApprovalID {
		t.Errorf("expired approval: %+v", r5)
	}
	if _, err := g.Approve(r4.ApprovalID, "Jane Doe"); err != nil {
		t.Errorf("re-approve after expiry: %v", err)
	}
	if r, _ := g.Evaluate(push); r.Outcome != policy.Allow {
		t.Errorf("after re-approval: %+v", r)
	}

	chk, err := g.Verify()
	if err != nil || !chk.OK() {
		t.Errorf("Verify = %+v, %v", chk, err)
	}
}

func TestForgedApprovalIgnoredAndFlagged(t *testing.T) {
	g, _, dir := newGuard(t)
	push := bash(dir, "git push origin main")
	r1, _ := g.Evaluate(push)
	h := RequestHash("Bash", dir, push.Input)
	forged := approval.Sign([]byte("wrong key, wrong key, wrong key!"), approval.Record{
		ID: r1.ApprovalID, RequestHash: h, Action: "publish", By: "agent",
		ApprovedAt: "2026-03-01T12:00:00.000000000Z", ExpiresAt: "2026-03-01T13:00:00.000000000Z",
	})
	g.Ledger.Append(ledger.Entry{Kind: ledger.KindApproval, ApprovalID: r1.ApprovalID, RequestHash: h, Detail: forged.JSON()})
	g.Ledger.Append(ledger.Entry{Kind: ledger.KindApproval, ApprovalID: r1.ApprovalID, RequestHash: h, Detail: "not json"})
	if r, _ := g.Evaluate(push); r.Outcome != policy.Deny {
		t.Errorf("forged approval passed: %+v", r)
	}
	chk, _ := g.Verify()
	if chk.OK() || len(chk.BadApproval) != 2 || !chk.Chain.OK {
		t.Errorf("Verify = %+v", chk)
	}
}

func TestCustomID(t *testing.T) {
	g, _, dir := newGuard(t)
	g.NewID = func() (string, error) { return "ap-fixed", nil }
	if r, _ := g.Evaluate(bash(dir, "git push origin main")); r.ApprovalID != "ap-fixed" {
		t.Errorf("custom id: %+v", r)
	}
}

func TestRecord(t *testing.T) {
	g, _, _ := newGuard(t)
	sha := strings.Repeat("c", 40)
	bad := []Event{
		{Kind: "release", Repo: "r", Sha: sha},
		{Kind: "merge", Sha: sha},
		{Kind: "merge", Repo: "r", Sha: "abc123"},
		{Kind: "merge", Repo: "r", Sha: strings.ToUpper(sha)},
	}
	for _, ev := range bad {
		if _, err := g.Record(ev); err == nil {
			t.Errorf("%+v: want error", ev)
		}
	}
	e, err := g.Record(Event{Kind: "deploy", Repo: "./project", Sha: strings.Repeat("d", 64), Env: "production", Ref: "main", Note: "n"})
	if err != nil || e.Actor != "ci" || e.Kind != "deploy" || !strings.Contains(e.Detail, `"env":"production"`) {
		t.Errorf("Record = %+v, %v", e, err)
	}
	e, _ = g.Record(Event{Kind: "merge", Repo: "r", Sha: sha, Actor: "github"})
	if e.Actor != "github" {
		t.Errorf("actor = %q", e.Actor)
	}
}

// failing wraps a store and fails the n-th call (counting from 1).
type failing struct {
	Store
	n, calls int
}

var errBoom = errors.New("boom")

func (f *failing) tick() error {
	f.calls++
	if f.calls == f.n {
		return errBoom
	}
	return nil
}

func (f *failing) Append(e ledger.Entry) (ledger.Entry, error) {
	if err := f.tick(); err != nil {
		return e, err
	}
	return f.Store.Append(e)
}

func (f *failing) Query(w string, a ...any) ([]ledger.Entry, error) {
	if err := f.tick(); err != nil {
		return nil, err
	}
	return f.Store.Query(w, a...)
}

func TestStoreErrors(t *testing.T) {
	// Each step runs once after the steps before it, counting its store
	// calls; then it runs again failing each call in turn, and every
	// failure must come back as an error.
	type step struct {
		name string
		run  func(g *Guard, dir, id string) error
	}
	push := func(g *Guard, dir, _ string) error {
		_, err := g.Evaluate(bash(dir, "git push origin main"))
		return err
	}
	approve := func(g *Guard, _, id string) error {
		_, err := g.Approve(id, "Jane")
		return err
	}
	steps := []step{
		{"evaluate allow", func(g *Guard, dir, _ string) error {
			_, err := g.Evaluate(bash(dir, "git status"))
			return err
		}},
		{"check needing approval", func(g *Guard, dir, _ string) error {
			_, err := g.Check(bash(dir, "git push origin main"))
			return err
		}},
		{"evaluate needing approval", push},
		{"check pending", func(g *Guard, dir, _ string) error {
			_, err := g.Check(bash(dir, "git push origin main"))
			return err
		}},
		{"evaluate retry", push},
		{"approve", approve},
		{"check approved", func(g *Guard, dir, _ string) error {
			_, err := g.Check(bash(dir, "git push origin main"))
			return err
		}},
		{"evaluate approved", push},
		{"approve used", func(g *Guard, dir, id string) error {
			err := approve(g, dir, id)
			if err != nil && strings.Contains(err.Error(), "already used") {
				return nil
			}
			return err
		}},
		{"pending", func(g *Guard, _, _ string) error {
			_, err := g.Pending()
			return err
		}},
		{"verify", func(g *Guard, _, _ string) error {
			_, err := g.Verify()
			return err
		}},
	}
	setup := func(upto int) (*Guard, string) {
		g, _, dir := newGuard(t)
		for _, s := range steps[:upto] {
			if err := s.run(g, dir, lastApprovalID(g.Ledger)); err != nil {
				t.Fatalf("setup %s: %v", s.name, err)
			}
		}
		return g, dir
	}
	for i, s := range steps {
		g, dir := setup(i)
		id := lastApprovalID(g.Ledger)
		counter := &failing{Store: g.Ledger, n: -1}
		g.Ledger = counter
		if err := s.run(g, dir, id); err != nil {
			t.Fatalf("%s: %v", s.name, err)
		}
		for n := 1; n <= counter.calls; n++ {
			g, dir := setup(i)
			id := lastApprovalID(g.Ledger)
			g.Ledger = &failing{Store: g.Ledger, n: n}
			if err := s.run(g, dir, id); !errors.Is(err, errBoom) {
				t.Errorf("%s: failing call %d of %d: got %v", s.name, n, counter.calls, err)
			}
		}
	}
}

func lastApprovalID(s Store) string {
	rows, _ := s.Query("decision = ?", policy.Approval)
	if len(rows) == 0 {
		return ""
	}
	return rows[len(rows)-1].ApprovalID
}

func TestCheckWritesNothing(t *testing.T) {
	g, _, dir := newGuard(t)
	push := bash(dir, "git push origin main")
	count := func() int { rows, _ := g.Ledger.Query(""); return len(rows) }
	for _, c := range []struct {
		call    Call
		outcome string
	}{
		{bash(dir, "git status"), policy.Allow},
		{bash(dir, "curl example.com"), policy.Deny},
		{bash(dir, "go mod tidy"), policy.Ask},
		{push, policy.Approval},
	} {
		res, err := g.Check(c.call)
		if err != nil || res.Outcome != c.outcome || res.ApprovalID != "" {
			t.Errorf("%v: %+v, %v", c.call.Input, res, err)
		}
	}
	if n := count(); n != 0 {
		t.Fatalf("Check wrote %d rows", n)
	}
	r1, _ := g.Evaluate(push)
	if res, _ := g.Check(push); res.Outcome != policy.Approval || res.ApprovalID != r1.ApprovalID {
		t.Errorf("pending: %+v", res)
	}
	g.Approve(r1.ApprovalID, "Jane Doe")
	n := count()
	for i := 0; i < 2; i++ {
		if res, _ := g.Check(push); res.Outcome != policy.Allow || res.ApprovalID != r1.ApprovalID || !strings.Contains(res.Reason, "would be used once") {
			t.Errorf("approved: %+v", res)
		}
	}
	if count() != n {
		t.Error("Check wrote rows")
	}
	if r, _ := g.Evaluate(push); r.Outcome != policy.Allow {
		t.Errorf("approval was used by Check: %+v", r)
	}
	// Used: Check no longer reports the old id.
	if res, _ := g.Check(push); res.Outcome != policy.Approval || res.ApprovalID != "" {
		t.Errorf("after use: %+v", res)
	}
}

func TestRecordQuery(t *testing.T) {
	g, _, dir := newGuard(t)
	c := bash(dir, "git push origin main")
	c.Actor = "mcp"
	res, _ := g.Check(c)
	if err := g.RecordQuery(c, res, "check_command"); err != nil {
		t.Fatal(err)
	}
	rows, _ := g.Ledger.Query("")
	if len(rows) != 1 || rows[0].Kind != ledger.KindQuery || rows[0].Decision != policy.Approval || rows[0].Actor != "mcp" ||
		rows[0].Detail != `{"via":"check_command"}` {
		t.Fatalf("rows: %+v", rows)
	}
	// A query row is not a pending request.
	if p, _ := g.Pending(); len(p) != 0 {
		t.Errorf("pending: %+v", p)
	}
	if r, _ := g.Check(c); r.ApprovalID != "" {
		t.Errorf("query row taken as a request: %+v", r)
	}
	g.Ledger = &failing{Store: g.Ledger, n: 1}
	if err := g.RecordQuery(c, res, "x"); !errors.Is(err, errBoom) {
		t.Errorf("append failure: %v", err)
	}
}
