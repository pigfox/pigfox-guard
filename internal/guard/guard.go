// Package guard ties the policy, the approval gates and the ledger
// together: it decides a tool call, applies approvals and records the
// outcome.
package guard

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/pigfox/pigfox-guard/internal/approval"
	"github.com/pigfox/pigfox-guard/internal/ledger"
	"github.com/pigfox/pigfox-guard/internal/policy"
)

// Store is the ledger as the guard uses it; *ledger.Ledger implements it.
type Store interface {
	Append(ledger.Entry) (ledger.Entry, error)
	Query(where string, args ...any) ([]ledger.Entry, error)
	Close() error
}

// Guard checks tool calls and keeps the ledger.
type Guard struct {
	Policy *policy.Policy
	Ledger Store
	Key    []byte
	Now    func() time.Time
	// NewID makes approval ids; nil means approval.NewID.
	NewID func() (string, error)
}

// Call is one tool call from an agent.
type Call struct {
	Tool  string
	Input map[string]any
	Cwd   string
	Actor string
}

// Result is what the agent runtime is told.
type Result struct {
	Outcome    string `json:"outcome"` // allow, deny or ask
	Reason     string `json:"reason"`
	Rule       string `json:"rule,omitempty"`
	ApprovalID string `json:"approval_id,omitempty"`
}

// volatile tool_input fields that do not change what a call does.
var volatile = map[string]bool{"description": true, "timeout": true, "run_in_background": true}

// RequestHash identifies "the same call": same tool, directory and input.
func RequestHash(tool, cwd string, input map[string]any) string {
	m := map[string]any{}
	for k, v := range input {
		if !volatile[k] {
			m[k] = v
		}
	}
	b, _ := json.Marshal(m) // decoded JSON values: cannot fail
	sum := sha256.Sum256([]byte(tool + "\n" + cwd + "\n" + string(b)))
	return hex.EncodeToString(sum[:])
}

func str(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if s, ok := m[k].(string); ok && s != "" {
			return s
		}
	}
	return ""
}

func (g *Guard) decide(c Call) (policy.Request, policy.Decision, string) {
	req := policy.Request{
		Tool:    c.Tool,
		Command: str(c.Input, "command"),
		Path:    str(c.Input, "file_path", "notebook_path", "path"),
		Cwd:     c.Cwd,
	}
	return req, g.Policy.Decide(req), RequestHash(c.Tool, c.Cwd, c.Input)
}

// Check decides c exactly as Evaluate would, but writes nothing: it never
// records a row, never uses up an approval and never makes an approval id.
// An approval form returns policy.Approval with the id of a pending request
// for the same call, if there is one, or policy.Allow when a usable signed
// approval exists (Evaluate would then let the call through once).
func (g *Guard) Check(c Call) (Result, error) {
	_, d, h := g.decide(c)
	res := Result{Outcome: d.Outcome, Reason: d.Reason, Rule: d.Rule}
	if d.Outcome != policy.Approval {
		return res, nil
	}
	rec, ok, err := g.usableApproval(h)
	if err != nil {
		return Result{}, err
	}
	if ok {
		reason := fmt.Sprintf("approved by %s at %s (%s); the approval would be used once", rec.By, rec.ApprovedAt, rec.Action)
		return Result{Outcome: policy.Allow, Reason: reason, Rule: d.Rule, ApprovalID: rec.ID}, nil
	}
	id, err := g.openRequest(h)
	if err != nil {
		return Result{}, err
	}
	res.ApprovalID = id
	return res, nil
}

// Evaluate decides c, applies any approval and records the result.
func (g *Guard) Evaluate(c Call) (Result, error) {
	req, d, h := g.decide(c)
	e := ledger.Entry{
		Kind: ledger.KindDecision, Decision: d.Outcome, Actor: c.Actor, Tool: c.Tool,
		Command: req.Command, Path: req.Path, Cwd: c.Cwd, Rule: d.Rule, Reason: d.Reason, RequestHash: h,
	}
	res := Result{Outcome: d.Outcome, Reason: d.Reason, Rule: d.Rule}
	if d.Outcome == policy.Approval {
		rec, ok, err := g.usableApproval(h)
		if err != nil {
			return Result{}, err
		}
		if ok {
			e.Decision, e.ApprovalID = policy.Allow, rec.ID
			e.Reason = fmt.Sprintf("approved by %s at %s (%s); approval used once", rec.By, rec.ApprovedAt, rec.Action)
			res = Result{Outcome: policy.Allow, Reason: e.Reason, Rule: d.Rule, ApprovalID: rec.ID}
		} else {
			id, err := g.pendingID(h)
			if err != nil {
				return Result{}, err
			}
			e.ApprovalID = id
			e.Detail = fmt.Sprintf(`{"action":%q}`, d.Action)
			res = Result{
				Outcome:    policy.Deny,
				Reason:     fmt.Sprintf("%s. Approval id %s: a human must run `pigfox-guard approve %s --by <name>`, then retry the identical call.", d.Reason, id, id),
				Rule:       d.Rule,
				ApprovalID: id,
			}
		}
	}
	if _, err := g.Ledger.Append(e); err != nil {
		return Result{}, err
	}
	return res, nil
}

func (g *Guard) consumed(id string) (bool, error) {
	rows, err := g.Ledger.Query("kind = ? AND decision = ? AND approval_id = ?", ledger.KindDecision, policy.Allow, id)
	return len(rows) > 0, err
}

// usableApproval finds a signed, unexpired, unused approval for h.
func (g *Guard) usableApproval(h string) (approval.Record, bool, error) {
	rows, err := g.Ledger.Query("kind = ? AND request_hash = ?", ledger.KindApproval, h)
	if err != nil {
		return approval.Record{}, false, err
	}
	for i := len(rows) - 1; i >= 0; i-- {
		rec, err := approval.FromJSON(rows[i].Detail)
		if err != nil || rec.RequestHash != h || rec.ID != rows[i].ApprovalID || !approval.Usable(g.Key, rec, g.Now()) {
			continue
		}
		used, err := g.consumed(rec.ID)
		if err != nil {
			return approval.Record{}, false, err
		}
		if !used {
			return rec, true, nil
		}
	}
	return approval.Record{}, false, nil
}

// openRequest returns the id of the latest request for h whose approval has
// not been used yet, or "".
func (g *Guard) openRequest(h string) (string, error) {
	rows, err := g.Ledger.Query("kind = ? AND decision = ? AND request_hash = ?", ledger.KindDecision, policy.Approval, h)
	if err != nil || len(rows) == 0 {
		return "", err
	}
	id := rows[len(rows)-1].ApprovalID
	used, err := g.consumed(id)
	if err != nil || used {
		return "", err
	}
	return id, nil
}

// pendingID reuses the id of an earlier, unused request for h, so retries
// before approval do not pile up new ids.
func (g *Guard) pendingID(h string) (string, error) {
	id, err := g.openRequest(h)
	if err != nil || id != "" {
		return id, err
	}
	if g.NewID != nil {
		return g.NewID()
	}
	return approval.NewID()
}

var approverRe = regexp.MustCompile(`^[\p{L}\p{N} ._@+-]{1,100}$`)

// Approve signs an approval for the pending request id.
func (g *Guard) Approve(id, by string) (approval.Record, error) {
	if !approverRe.MatchString(by) {
		return approval.Record{}, errors.New("--by must be 1 to 100 letters, digits, spaces or . _ @ + -")
	}
	pend, err := g.Ledger.Query("kind = ? AND decision = ? AND approval_id = ?", ledger.KindDecision, policy.Approval, id)
	if err != nil {
		return approval.Record{}, err
	}
	if len(pend) == 0 {
		return approval.Record{}, fmt.Errorf("no pending request with approval id %q", id)
	}
	last := pend[len(pend)-1]
	used, err := g.consumed(id)
	if err != nil {
		return approval.Record{}, err
	}
	if used {
		return approval.Record{}, fmt.Errorf("approval id %s was already used", id)
	}
	if rec, ok, err := g.usableApproval(last.RequestHash); err != nil {
		return approval.Record{}, err
	} else if ok {
		return approval.Record{}, fmt.Errorf("approval id %s is already approved by %s until %s", id, rec.By, rec.ExpiresAt)
	}
	var detail struct {
		Action string `json:"action"`
	}
	_ = json.Unmarshal([]byte(last.Detail), &detail) // written by Evaluate
	now := g.Now().UTC()
	rec := approval.Sign(g.Key, approval.Record{
		ID: id, RequestHash: last.RequestHash, Action: detail.Action, By: by,
		ApprovedAt: now.Format(ledger.TimeFormat), ExpiresAt: now.Add(g.Policy.Expiry).Format(ledger.TimeFormat),
	})
	_, err = g.Ledger.Append(ledger.Entry{
		Kind: ledger.KindApproval, Decision: "approved", Actor: by, Tool: last.Tool, Command: last.Command,
		Path: last.Path, Cwd: last.Cwd, ApprovalID: id, RequestHash: last.RequestHash,
		Reason: fmt.Sprintf("%s approved by %s until %s", detail.Action, by, rec.ExpiresAt), Detail: rec.JSON(),
	})
	return rec, err
}

// Pending lists requests waiting for an approval, oldest first.
func (g *Guard) Pending() ([]ledger.Entry, error) {
	rows, err := g.Ledger.Query(`kind = ? AND decision = ? AND approval_id NOT IN (
		SELECT approval_id FROM ledger WHERE kind = ? OR (kind = ? AND decision = ?))`,
		ledger.KindDecision, policy.Approval, ledger.KindApproval, ledger.KindDecision, policy.Allow)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []ledger.Entry
	for i := len(rows) - 1; i >= 0; i-- {
		if !seen[rows[i].ApprovalID] {
			seen[rows[i].ApprovalID] = true
			out = append([]ledger.Entry{rows[i]}, out...)
		}
	}
	return out, nil
}

var shaRe = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)

// Event is a merge or deploy reported by CI.
type Event struct {
	Kind, Repo, Sha, Ref, Env, Actor, Note string
}

// Record appends a merge or deploy event.
func (g *Guard) Record(ev Event) (ledger.Entry, error) {
	if ev.Kind != ledger.KindMerge && ev.Kind != ledger.KindDeploy {
		return ledger.Entry{}, fmt.Errorf("--kind must be merge or deploy, got %q", ev.Kind)
	}
	if ev.Repo == "" {
		return ledger.Entry{}, errors.New("--repo is required")
	}
	if !shaRe.MatchString(ev.Sha) {
		return ledger.Entry{}, errors.New("--sha must be a full 40- or 64-character lowercase hex commit id")
	}
	if ev.Actor == "" {
		ev.Actor = "ci"
	}
	detail, _ := json.Marshal(map[string]string{"ref": ev.Ref, "env": ev.Env, "note": ev.Note})
	return g.Ledger.Append(ledger.Entry{
		Kind: ev.Kind, Decision: "recorded", Actor: ev.Actor, Repo: ev.Repo, Sha: ev.Sha,
		Reason: ev.Note, Detail: string(detail),
	})
}

// Check is the result of verifying the ledger.
type Check struct {
	Chain       ledger.VerifyResult `json:"chain"`
	BadApproval []int64             `json:"bad_approval_signatures,omitempty"`
}

// OK reports whether the chain and every approval signature are intact.
func (c Check) OK() bool { return c.Chain.OK && len(c.BadApproval) == 0 }

// Verify checks the hash chain and every approval signature.
func (g *Guard) Verify() (Check, error) {
	rows, err := g.Ledger.Query("")
	if err != nil {
		return Check{}, err
	}
	return VerifyRows(rows, g.Key), nil
}

// VerifyRows checks the chain of rows and the signatures of approval rows.
func VerifyRows(rows []ledger.Entry, key []byte) Check {
	c := Check{Chain: ledger.VerifyEntries(rows)}
	for _, e := range rows {
		if e.Kind != ledger.KindApproval {
			continue
		}
		rec, err := approval.FromJSON(e.Detail)
		if err != nil || !approval.Valid(key, rec) || rec.ID != e.ApprovalID || rec.RequestHash != e.RequestHash {
			c.BadApproval = append(c.BadApproval, e.Seq)
		}
	}
	return c
}

// RecordQuery appends a query row: a check an agent asked for (through the
// MCP server, named in via) and the answer it got. It is the only write a
// query makes, and only when the policy turns query recording on.
func (g *Guard) RecordQuery(c Call, res Result, via string) error {
	detail, _ := json.Marshal(map[string]string{"via": via}) // a string map: cannot fail
	_, err := g.Ledger.Append(ledger.Entry{
		Kind: ledger.KindQuery, Decision: res.Outcome, Actor: c.Actor, Tool: c.Tool,
		Command: str(c.Input, "command"), Path: str(c.Input, "file_path", "notebook_path", "path"), Cwd: c.Cwd,
		Rule: res.Rule, Reason: res.Reason, ApprovalID: res.ApprovalID,
		RequestHash: RequestHash(c.Tool, c.Cwd, c.Input), Detail: string(detail),
	})
	return err
}
