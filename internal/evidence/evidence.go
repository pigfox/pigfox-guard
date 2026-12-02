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
	Seq   int64  `json:"seq"`
	Time  string `json:"time"`
	Kind  string `json:"kind"`
	Repo  string `json:"repo"`
	Sha   string `json:"sha"`
	Ref   string `json:"ref,omitempty"`
	Env   string `json:"env,omitempty"`
	Actor string `json:"actor"`
}

// Criterion maps evidence to one SOC 2 Trust Services Criterion.
type Criterion struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Evidence string `json:"evidence"`
}

// Report is the full evidence report.
type Report struct {
	Generated  string         `json:"generated"`
	From       string         `json:"from"`
	To         string         `json:"to"`
	Rows       int            `json:"rows_in_period"`
	Decisions  map[string]int `json:"decisions"`
	Refusals   []Refusal      `json:"refusals"`
	Approvals  []Approval     `json:"approvals"`
	Changes    []Change       `json:"changes"`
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
		case ledger.KindMerge, ledger.KindDeploy:
			var d map[string]string
			_ = json.Unmarshal([]byte(e.Detail), &d) // written by Record
			r.Changes = append(r.Changes, Change{
				Seq: e.Seq, Time: e.TS, Kind: e.Kind, Repo: e.Repo, Sha: e.Sha, Ref: d["ref"], Env: d["env"], Actor: e.Actor,
			})
		}
	}
	total := r.Decisions[policy.Allow] + r.Decisions[policy.Deny] + r.Decisions[policy.Ask] + r.Decisions[policy.Approval]
	refused := r.Decisions[policy.Deny] + r.Decisions[policy.Approval]
	merges, deploys := 0, 0
	for _, c := range r.Changes {
		if c.Kind == ledger.KindMerge {
			merges++
		} else {
			deploys++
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
			fmt.Sprintf("Merges and deploys were recorded with full commit shas. Merges: %d; deploys: %d.", merges, deploys)},
	}
	return r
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
		p("| Row | Time | Kind | Repo | Sha | Ref | Env | Actor |\n|---|---|---|---|---|---|---|---|\n")
		for _, c := range r.Changes {
			p("| %d | %s | %s | %s | `%s` | %s | %s | %s |\n", c.Seq, c.Time, c.Kind, cell(c.Repo), c.Sha, cell(c.Ref), cell(c.Env), cell(c.Actor))
		}
	}

	p("\n## SOC 2 Trust Services Criteria mapping\n\n> %s\n\n| Criterion | Summary (paraphrased, see the AICPA text) | Evidence in this period |\n|---|---|---|\n", Disclaimer)
	for _, c := range r.Criteria {
		p("| %s | %s | %s |\n", c.ID, c.Title, c.Evidence)
	}
	_, err := io.WriteString(w, b.String())
	return err
}
