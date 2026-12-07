package ingest

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/pigfox/pigfox-guard/internal/ledger"
)

// Envelope is one exported GitHub webhook delivery: the X-GitHub-Event and
// X-GitHub-Delivery headers and the JSON body. Field names in the payload
// follow GitHub's webhook reference,
// https://docs.github.com/en/webhooks/webhook-events-and-payloads.
type Envelope struct {
	Event    string          `json:"event"`
	Delivery string          `json:"delivery"`
	Payload  json.RawMessage `json:"payload"`
}

type ghUser struct {
	Login string `json:"login"`
}

type ghRepo struct {
	FullName string `json:"full_name"`
}

type ghBranch struct {
	Ref string `json:"ref"`
	Sha string `json:"sha"`
}

type ghPull struct {
	Number         int64    `json:"number"`
	CreatedAt      string   `json:"created_at"`
	Merged         bool     `json:"merged"`
	MergedAt       string   `json:"merged_at"`
	MergeCommitSha string   `json:"merge_commit_sha"`
	User           ghUser   `json:"user"`
	MergedBy       ghUser   `json:"merged_by"`
	Head           ghBranch `json:"head"`
	Base           ghBranch `json:"base"`
}

type ghPayload struct {
	Action      string `json:"action"`
	Repository  ghRepo `json:"repository"`
	Sender      ghUser `json:"sender"`
	PullRequest ghPull `json:"pull_request"`
	Review      struct {
		ID          int64  `json:"id"`
		State       string `json:"state"`
		SubmittedAt string `json:"submitted_at"`
		CommitID    string `json:"commit_id"`
		User        ghUser `json:"user"`
	} `json:"review"`
	Deployment struct {
		ID          int64  `json:"id"`
		Sha         string `json:"sha"`
		Ref         string `json:"ref"`
		Environment string `json:"environment"`
	} `json:"deployment"`
	DeploymentStatus struct {
		ID          int64  `json:"id"`
		State       string `json:"state"`
		Environment string `json:"environment"`
		CreatedAt   string `json:"created_at"`
		Creator     ghUser `json:"creator"`
	} `json:"deployment_status"`
}

var reviewStates = map[string]bool{"approved": true, "changes_requested": true, "commented": true, "dismissed": true}

var deployStates = map[string]bool{
	"success": true, "failure": true, "error": true, "inactive": true, "in_progress": true, "queued": true, "pending": true,
}

// GitHub parses exported webhook deliveries (one Envelope or an array of
// them) into ledger rows. It handles pull_request opened and closed-merged,
// pull_request_review submitted, and deployment_status; other events and
// actions are counted in skipped. Any invalid event refuses the whole input.
func GitHub(data []byte) (rows []ledger.Entry, skipped int, err error) {
	list, err := items(data)
	if err != nil {
		return nil, 0, err
	}
	for i, raw := range list {
		var env Envelope
		if err := json.Unmarshal(raw, &env); err != nil {
			return nil, 0, fmt.Errorf("event %d: %w", i+1, err)
		}
		e, ok, err := githubRow(env)
		if err != nil {
			return nil, 0, fmt.Errorf("event %d (%s): %w", i+1, Clean(env.Event, 40), err)
		}
		if !ok {
			skipped++
			continue
		}
		rows = append(rows, e)
	}
	return rows, skipped, nil
}

func githubRow(env Envelope) (ledger.Entry, bool, error) {
	var p ghPayload
	if err := json.Unmarshal(env.Payload, &p); err != nil {
		return ledger.Entry{}, false, fmt.Errorf("payload: %w", err)
	}
	d := Detail{Source: "github", Delivery: Clean(env.Delivery, maxID)}
	switch {
	case env.Event == "pull_request" && p.Action == "opened":
		return pullRow(p, d, ledger.KindPROpened)
	case env.Event == "pull_request" && p.Action == "closed" && p.PullRequest.Merged:
		return pullRow(p, d, ledger.KindPRMerged)
	case env.Event == "pull_request_review" && p.Action == "submitted":
		return reviewRow(p, d)
	case env.Event == "deployment_status":
		return deployRow(p, d)
	}
	return ledger.Entry{}, false, nil
}

func pullRow(p ghPayload, d Detail, kind string) (ledger.Entry, bool, error) {
	repo, err := checkRepo(p.Repository.FullName)
	if err != nil {
		return ledger.Entry{}, false, err
	}
	pr := p.PullRequest
	if d.PR, err = checkPR(pr.Number); err != nil {
		return ledger.Entry{}, false, err
	}
	if d.HeadSha, err = checkSha("pull_request.head.sha", pr.Head.Sha); err != nil {
		return ledger.Entry{}, false, err
	}
	d.Branch, d.Base = Clean(pr.Head.Ref, maxName), Clean(pr.Base.Ref, maxName)
	e := ledger.Entry{Kind: kind, Repo: repo, Sha: d.HeadSha}
	if kind == ledger.KindPROpened {
		e.Decision, e.Actor = "opened", actor(pr.User.Login, p.Sender.Login)
		if d.EventTime, err = checkTime("pull_request.created_at", pr.CreatedAt); err != nil {
			return ledger.Entry{}, false, err
		}
		e.Reason = fmt.Sprintf("pull request #%d opened from %s into %s", d.PR, d.Branch, d.Base)
	} else {
		e.Decision, e.Actor = "merged", actor(pr.MergedBy.Login, p.Sender.Login)
		if e.Sha, err = checkSha("pull_request.merge_commit_sha", pr.MergeCommitSha); err != nil {
			return ledger.Entry{}, false, err
		}
		if d.EventTime, err = checkTime("pull_request.merged_at", pr.MergedAt); err != nil {
			return ledger.Entry{}, false, err
		}
		d.Ref = d.Base
		e.Reason = fmt.Sprintf("pull request #%d merged into %s", d.PR, d.Base)
	}
	e.Detail = d.json()
	e.EventID = fmt.Sprintf("github:%s:%s#%d", kind, repo, d.PR)
	return e, true, nil
}

func reviewRow(p ghPayload, d Detail) (ledger.Entry, bool, error) {
	repo, err := checkRepo(p.Repository.FullName)
	if err != nil {
		return ledger.Entry{}, false, err
	}
	r := p.Review
	if d.PR, err = checkPR(p.PullRequest.Number); err != nil {
		return ledger.Entry{}, false, err
	}
	state := strings.ToLower(r.State)
	if !reviewStates[state] {
		return ledger.Entry{}, false, fmt.Errorf("review.state must be approved, changes_requested, commented or dismissed, got %q", Clean(r.State, 40))
	}
	if r.ID <= 0 {
		return ledger.Entry{}, false, fmt.Errorf("review.id must be a positive number, got %d", r.ID)
	}
	sha, err := checkSha("review.commit_id", r.CommitID)
	if err != nil {
		return ledger.Entry{}, false, err
	}
	if d.EventTime, err = checkTime("review.submitted_at", r.SubmittedAt); err != nil {
		return ledger.Entry{}, false, err
	}
	d.Branch, d.Base = Clean(p.PullRequest.Head.Ref, maxName), Clean(p.PullRequest.Base.Ref, maxName)
	who := actor(r.User.Login, p.Sender.Login)
	return ledger.Entry{
		Kind: ledger.KindPRReview, Decision: state, Actor: who, Repo: repo, Sha: sha,
		Reason:  fmt.Sprintf("pull request #%d review %s by %s", d.PR, state, who),
		Detail:  d.json(),
		EventID: fmt.Sprintf("github:%s:%s:%d", ledger.KindPRReview, repo, r.ID),
	}, true, nil
}

func deployRow(p ghPayload, d Detail) (ledger.Entry, bool, error) {
	repo, err := checkRepo(p.Repository.FullName)
	if err != nil {
		return ledger.Entry{}, false, err
	}
	st := p.DeploymentStatus
	if !deployStates[st.State] {
		return ledger.Entry{}, false, fmt.Errorf("deployment_status.state is not a GitHub deployment state: %q", Clean(st.State, 40))
	}
	if st.ID <= 0 {
		return ledger.Entry{}, false, fmt.Errorf("deployment_status.id must be a positive number, got %d", st.ID)
	}
	sha, err := checkSha("deployment.sha", p.Deployment.Sha)
	if err != nil {
		return ledger.Entry{}, false, err
	}
	if d.EventTime, err = checkTime("deployment_status.created_at", st.CreatedAt); err != nil {
		return ledger.Entry{}, false, err
	}
	d.Status, d.Ref = st.State, Clean(p.Deployment.Ref, maxName)
	d.Env = Clean(st.Environment, maxName)
	if d.Env == "" {
		d.Env = Clean(p.Deployment.Environment, maxName)
	}
	return ledger.Entry{
		Kind: ledger.KindDeploy, Decision: st.State, Actor: actor(st.Creator.Login, p.Sender.Login), Repo: repo, Sha: sha,
		Reason:  fmt.Sprintf("deploy to %s: %s", d.Env, st.State),
		Detail:  d.json(),
		EventID: fmt.Sprintf("github:deployment_status:%s:%d", repo, st.ID),
	}, true, nil
}
