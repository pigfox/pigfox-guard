// Package evidence builds an audit evidence report from the ledger.
package evidence

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/pigfox/pigfox-guard/internal/approval"
	"github.com/pigfox/pigfox-guard/internal/guard"
	"github.com/pigfox/pigfox-guard/internal/ingest"
	"github.com/pigfox/pigfox-guard/internal/ledger"
	"github.com/pigfox/pigfox-guard/internal/policy"
)

// Disclaimer goes with every criteria mapping.
const Disclaimer = "This mapping is guidance for organizing evidence. It is not an auditor's opinion, " +
	"and it does not by itself show that any control is designed or operating effectively."

// Refusal is one denied call.
type Refusal struct {
	Seq        int64  `json:"seq"`
	Time       string `json:"time"`
	Actor      string `json:"actor"`
	Tool       string `json:"tool"`
	Target     string `json:"target"`
	Rule       string `json:"rule"`
	Reason     string `json:"reason"`
	ApprovalID string `json:"approval_id,omitempty"`
}

// Approval is one signed human approval.
type Approval struct {
	Seq            int64  `json:"seq"`
	ID             string `json:"id"`
	By             string `json:"by"`
	ApprovedAt     string `json:"approved_at"`
	ExpiresAt      string `json:"expires_at"`
	Action         string `json:"action"`
	Target         string `json:"target"`
	SignatureValid bool   `json:"signature_valid"`
	Used           bool   `json:"used"`
}

// Change is one merge or deploy.
type Change struct {
	Seq    int64  `json:"seq"`
	Time   string `json:"time"`
	Kind   string `json:"kind"`
	Repo   string `json:"repo"`
	Sha    string `json:"sha"`
	Ref    string `json:"ref,omitempty"`
	Env    string `json:"env,omitempty"`
	Status string `json:"status,omitempty"`
	Actor  string `json:"actor"`
}

// GateResult is the last result of one CI gate on a merged commit before
// the merge.
type GateResult struct {
	Name   string `json:"name"`
	Result string `json:"result"`
	Time   string `json:"time"`
}

// MergeReview is one pull request merge checked for change control: an
// approving review and passing CI gates on the merged head commit, both
// before the merge.
type MergeReview struct {
	Seq        int64        `json:"seq"`
	MergedAt   string       `json:"merged_at"`
	Repo       string       `json:"repo"`
	PR         int64        `json:"pr"`
	Sha        string       `json:"sha"`
	HeadSha    string       `json:"head_sha"`
	Base       string       `json:"base"`
	MergedBy   string       `json:"merged_by"`
	ApprovedBy []string     `json:"approved_by"`
	Approved   bool         `json:"approved"`
	Gates      []GateResult `json:"gates"`
	GateStatus string       `json:"gate_status"` // passed, failed or none
	Exceptions []string     `json:"exceptions"`
}

// ChangeControl is the CC8.1 detail built from ingested GitHub and CI rows.
type ChangeControl struct {
	Merges         []MergeReview `json:"pr_merges"`
	Approved       int           `json:"merges_with_approving_review"`
	GatesPassed    int           `json:"merges_with_gates_passed"`
	WithExceptions int           `json:"merges_with_exceptions"`
	Deploys        int           `json:"deploys"`
	DeploysFailed  int           `json:"deploys_failed"`
}

// Criterion maps evidence to one SOC 2 Trust Services Criterion.
type Criterion struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Evidence string `json:"evidence"`
}

// Report is the full evidence report.
type Report struct {
	Label      string         `json:"label,omitempty"`
	Generated  string         `json:"generated"`
	From       string         `json:"from"`
	To         string         `json:"to"`
	Rows       int            `json:"rows_in_period"`
	Decisions  map[string]int `json:"decisions"`
	Refusals   []Refusal      `json:"refusals"`
	Approvals  []Approval     `json:"approvals"`
	Changes    []Change       `json:"changes"`
	Control    ChangeControl  `json:"change_management"`
	Chain      guard.Check    `json:"verification"`
	Criteria   []Criterion    `json:"soc2_mapping"`
	Disclaimer string         `json:"disclaimer"`
}

func target(e ledger.Entry) string {
	if e.Command != "" {
		return e.Command
	}
	return e.Path
}

// Build makes a report for rows with from <= ts < to. all is the whole
// ledger, used for chain verification and to see whether approvals were
// used after the period.
func Build(all []ledger.Entry, key []byte, from, to, generated string) Report {
	r := Report{
		Generated: generated, From: from, To: to,
		Decisions:  map[string]int{policy.Allow: 0, policy.Deny: 0, policy.Ask: 0, policy.Approval: 0},
		Refusals:   []Refusal{},
		Approvals:  []Approval{},
		Changes:    []Change{},
		Control:    ChangeControl{Merges: []MergeReview{}},
		Chain:      guard.VerifyRows(all, key),
		Disclaimer: Disclaimer,
	}
	used := map[string]bool{}
	for _, e := range all {
		if e.Kind == ledger.KindDecision && e.Decision == policy.Allow && e.ApprovalID != "" {
			used[e.ApprovalID] = true
		}
	}
	secrets, approvedUses := 0, 0
	for _, e := range all {
		if e.TS < from || e.TS >= to {
			continue
		}
		r.Rows++
		switch e.Kind {
		case ledger.KindDecision:
			r.Decisions[e.Decision]++
			if e.ApprovalID != "" && e.Decision == policy.Allow {
				approvedUses++
			}
			if e.Decision == policy.Deny || e.Decision == policy.Approval {
				r.Refusals = append(r.Refusals, Refusal{
					Seq: e.Seq, Time: e.TS, Actor: e.Actor, Tool: e.Tool, Target: target(e),
					Rule: e.Rule, Reason: e.Reason, ApprovalID: e.ApprovalID,
				})
				if e.Rule == "paths.forbidden" {
					secrets++
				}
			}
		case ledger.KindApproval:
			rec, err := approval.FromJSON(e.Detail)
			r.Approvals = append(r.Approvals, Approval{
				Seq: e.Seq, ID: e.ApprovalID, By: e.Actor, ApprovedAt: rec.ApprovedAt, ExpiresAt: rec.ExpiresAt,
				Action: rec.Action, Target: target(e), Used: used[e.ApprovalID],
				SignatureValid: err == nil && approval.Valid(key, rec) && rec.ID == e.ApprovalID && rec.RequestHash == e.RequestHash,
			})
		case ledger.KindMerge, ledger.KindDeploy, ledger.KindPRMerged:
			d := ingest.ParseDetail(e.Detail) // record and ingest both write ref and env
			c := Change{Seq: e.Seq, Time: e.TS, Kind: e.Kind, Repo: e.Repo, Sha: e.Sha, Ref: d.Ref, Env: d.Env, Status: d.Status, Actor: e.Actor}
			if d.EventTime != "" {
				c.Time = d.EventTime
			}
			r.Changes = append(r.Changes, c)
			if e.Kind == ledger.KindPRMerged {
				r.Control.Merges = append(r.Control.Merges, mergeReview(all, e, d))
			}
		}
	}
	total := r.Decisions[policy.Allow] + r.Decisions[policy.Deny] + r.Decisions[policy.Ask] + r.Decisions[policy.Approval]
	refused := r.Decisions[policy.Deny] + r.Decisions[policy.Approval]
	merges := 0
	for _, c := range r.Changes {
		switch {
		case c.Kind != ledger.KindDeploy:
			merges++
		case c.Status == "failure" || c.Status == "error":
			r.Control.Deploys++
			r.Control.DeploysFailed++
		default:
			r.Control.Deploys++
		}
	}
	for _, m := range r.Control.Merges {
		if m.Approved {
			r.Control.Approved++
		}
		if m.GateStatus == "passed" {
			r.Control.GatesPassed++
		}
		if len(m.Exceptions) > 0 {
			r.Control.WithExceptions++
		}
	}
	chain := "intact"
	if !r.Chain.OK() {
		chain = "BROKEN"
	}
	r.Criteria = []Criterion{
		{"CC6.1", "Logical access security software, infrastructure and architectures",
			fmt.Sprintf("Every agent tool call was checked against a versioned default-deny policy. Calls: %d; allowed: %d; refused: %d; sent to a person to confirm: %d.", total, r.Decisions[policy.Allow], refused, r.Decisions[policy.Ask])},
		{"CC6.3", "Access is authorized, modified or removed based on roles and least privilege",
			fmt.Sprintf("Actions classed as send, spend, publish or delete needed a named human approval. Requests held: %d; signed approvals: %d; approved calls run, each approval used once: %d.", r.Decisions[policy.Approval], len(r.Approvals), approvedUses)},
		{"CC6.7", "Transmission, movement and removal of information is restricted",
			fmt.Sprintf("Reads and writes of forbidden paths (secrets, keys, pigfox-guard's own files) were refused. Refusals: %d.", secrets)},
		{"CC7.2", "System components are monitored for anomalies",
			fmt.Sprintf("Decisions are kept in an append-only, hash-chained ledger and refusals are listed in this report. Rows in period: %d; chain verification: %s.", r.Rows, chain)},
		{"CC8.1", "Changes are authorized, designed, tested, approved and implemented",
			fmt.Sprintf("Merges and deploys were recorded with full commit shas. Merges: %d; deploys: %d (failed: %d). "+
				"Pull request merges: %d; with an approving review before the merge: %d; with CI gates passed on the merged commit before the merge: %d; "+
				"with exceptions: %d (listed under Change management).",
				merges, r.Control.Deploys, r.Control.DeploysFailed, len(r.Control.Merges), r.Control.Approved, r.Control.GatesPassed, r.Control.WithExceptions)},
	}
	return r
}

// mergeReview checks one pr_merged row against the review and CI gate rows
// of the whole ledger, by payload time: reviews of the same pull request and
// gates on the merged head commit count only if they happened at or before
// the merge. The latest review of each reviewer and the latest result of
// each gate count.
func mergeReview(all []ledger.Entry, e ledger.Entry, d ingest.Detail) MergeReview {
	m := MergeReview{
		Seq: e.Seq, MergedAt: d.EventTime, Repo: e.Repo, PR: d.PR, Sha: e.Sha, HeadSha: d.HeadSha, Base: d.Base,
		MergedBy: e.Actor, ApprovedBy: []string{}, Gates: []GateResult{}, Exceptions: []string{},
	}
	reviews := map[string]string{} // reviewer -> latest state
	reviewAt := map[string]string{}
	gates := map[string]GateResult{}
	for _, x := range all {
		xd := ingest.ParseDetail(x.Detail)
		if x.Repo != e.Repo || xd.EventTime > d.EventTime {
			continue
		}
		switch {
		case x.Kind == ledger.KindPRReview && xd.PR == d.PR && xd.EventTime >= reviewAt[x.Actor]:
			reviews[x.Actor], reviewAt[x.Actor] = x.Decision, xd.EventTime
		case x.Kind == ledger.KindCIGate && x.Sha == d.HeadSha && xd.EventTime >= gates[xd.Gate].Time:
			gates[xd.Gate] = GateResult{Name: xd.Gate, Result: x.Decision, Time: xd.EventTime}
		}
	}
	var blockers []string
	for who, state := range reviews {
		switch state {
		case "approved":
			m.ApprovedBy = append(m.ApprovedBy, who)
		case "changes_requested":
			blockers = append(blockers, who)
		}
	}
	sort.Strings(m.ApprovedBy)
	sort.Strings(blockers)
	var failed []string
	passed := false
	for _, g := range gates {
		m.Gates = append(m.Gates, g)
		switch g.Result {
		case "fail":
			failed = append(failed, g.Name)
		case "pass":
			passed = true
		}
	}
	sort.Slice(m.Gates, func(i, j int) bool { return m.Gates[i].Name < m.Gates[j].Name })
	sort.Strings(failed)
	switch {
	case len(blockers) > 0:
		m.Exceptions = append(m.Exceptions, "changes requested by "+strings.Join(blockers, ", ")+" were still open at the merge")
	case len(m.ApprovedBy) == 0:
		m.Exceptions = append(m.Exceptions, "no approving review before the merge")
	default:
		m.Approved = true
	}
	switch {
	case len(failed) > 0:
		m.GateStatus = "failed"
		m.Exceptions = append(m.Exceptions, "CI gate failed on the merged commit: "+strings.Join(failed, ", "))
	case passed:
		m.GateStatus = "passed"
	default:
		m.GateStatus = "none"
		m.Exceptions = append(m.Exceptions, "no passing CI gate recorded on the merged commit before the merge")
	}
	return m
}

// WriteJSON writes the report as indented JSON.
func WriteJSON(w io.Writer, r Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

func cell(s string) string {
	s = strings.ReplaceAll(s, "|", `\|`)
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}

func code(s string) string {
	if s == "" {
		return ""
	}
	return "`" + strings.ReplaceAll(cell(s), "`", "'") + "`"
}

// WriteMarkdown writes the report as Markdown.
func WriteMarkdown(w io.Writer, r Report) error {
	var b strings.Builder
	p := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	p("# pigfox-guard evidence report\n\n")
	if r.Label != "" {
		p("> **%s**\n\n", cell(r.Label))
	}
	p("- Period: %s to %s (end exclusive)\n- Generated: %s\n- Ledger rows in period: %d\n\n", r.From, r.To, r.Generated, r.Rows)

	p("## Ledger verification\n\n")
	if r.Chain.OK() {
		p("Hash chain intact: %d rows checked, head `%s`. All approval signatures valid.\n\n", r.Chain.Chain.Rows, r.Chain.Chain.Head)
	} else {
		if !r.Chain.Chain.OK {
			p("**Hash chain BROKEN** at row %d: %s\n\n", r.Chain.Chain.BadSeq, r.Chain.Chain.Problem)
		}
		if len(r.Chain.BadApproval) > 0 {
			p("**Invalid approval signatures** in rows %v.\n\n", r.Chain.BadApproval)
		}
	}

	p("## Decisions\n\n| Decision | Count |\n|---|---|\n")
	keys := make([]string, 0, len(r.Decisions))
	for k := range r.Decisions {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		p("| %s | %d |\n", k, r.Decisions[k])
	}

	p("\n## Refusals\n\n")
	if len(r.Refusals) == 0 {
		p("None in this period.\n")
	} else {
		p("| Row | Time | Actor | Tool | Target | Rule | Reason |\n|---|---|---|---|---|---|---|\n")
		for _, x := range r.Refusals {
			p("| %d | %s | %s | %s | %s | %s | %s |\n", x.Seq, x.Time, cell(x.Actor), x.Tool, code(x.Target), x.Rule, cell(x.Reason))
		}
	}

	p("\n## Approvals\n\n")
	if len(r.Approvals) == 0 {
		p("None in this period.\n")
	} else {
		p("| Row | Approval id | By | Approved at | Expires | Action | Target | Signature | Used |\n|---|---|---|---|---|---|---|---|---|\n")
		for _, a := range r.Approvals {
			sig := "valid"
			if !a.SignatureValid {
				sig = "**INVALID**"
			}
			p("| %d | %s | %s | %s | %s | %s | %s | %s | %t |\n", a.Seq, a.ID, cell(a.By), a.ApprovedAt, a.ExpiresAt, a.Action, code(a.Target), sig, a.Used)
		}
	}

	p("\n## Merges and deploys\n\n")
	if len(r.Changes) == 0 {
		p("None in this period.\n")
	} else {
		p("| Row | Time | Kind | Repo | Sha | Ref | Env | Status | Actor |\n|---|---|---|---|---|---|---|---|---|\n")
		for _, c := range r.Changes {
			p("| %d | %s | %s | %s | `%s` | %s | %s | %s | %s |\n", c.Seq, c.Time, c.Kind, cell(c.Repo), c.Sha, cell(c.Ref), cell(c.Env), cell(c.Status), cell(c.Actor))
		}
	}

	p("\n## Change management (CC8.1)\n\n")
	p("Pull request merges ingested from GitHub, each checked for an approving review and for passing CI gates on the merged head commit, both before the merge (by payload time).\n\n")
	if len(r.Control.Merges) == 0 {
		p("None in this period.\n")
	} else {
		p("| Row | Merged at | Repo | PR | Merge sha | Head sha | Merged by | Approved by | CI gates |\n|---|---|---|---|---|---|---|---|---|\n")
		for _, m := range r.Control.Merges {
			var gates []string
			for _, g := range m.Gates {
				gates = append(gates, g.Name+": "+g.Result)
			}
			p("| %d | %s | %s | #%d | `%s` | `%s` | %s | %s | %s |\n", m.Seq, m.MergedAt, cell(m.Repo), m.PR, m.Sha, m.HeadSha,
				cell(m.MergedBy), cell(strings.Join(m.ApprovedBy, ", ")), cell(strings.Join(gates, ", ")))
		}
	}
	p("\n### Exceptions\n\n")
	if r.Control.WithExceptions == 0 {
		p("None in this period.\n")
	} else {
		p("| Row | Repo | PR | Merge sha | Exception |\n|---|---|---|---|---|\n")
		for _, m := range r.Control.Merges {
			for _, x := range m.Exceptions {
				p("| %d | %s | #%d | `%s` | %s |\n", m.Seq, cell(m.Repo), m.PR, m.Sha, cell(x))
			}
		}
	}

	p("\n## SOC 2 Trust Services Criteria mapping\n\n> %s\n\n| Criterion | Summary (paraphrased, see the AICPA text) | Evidence in this period |\n|---|---|---|\n", Disclaimer)
	for _, c := range r.Criteria {
		p("| %s | %s | %s |\n", c.ID, c.Title, c.Evidence)
	}
	_, err := io.WriteString(w, b.String())
	return err
}
