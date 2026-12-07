package ingest

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/pigfox/pigfox-guard/internal/ledger"
)

// Run is one CI run's gate results, the input format of `ingest ci`.
type Run struct {
	Repo   string `json:"repo"`
	Sha    string `json:"sha"`
	Branch string `json:"branch"`
	PR     int64  `json:"pr"`
	RunID  string `json:"run_id"`
	Actor  string `json:"actor"`
	Gates  []Gate `json:"gates"`
}

// Gate is one named check in a run.
type Gate struct {
	Name       string `json:"name"`
	Result     string `json:"result"`
	FinishedAt string `json:"finished_at"`
}

// results maps the accepted spellings to the stored result. A cancelled
// gate is stored as skipped: it did not pass.
var results = map[string]string{
	"pass": "pass", "passed": "pass", "success": "pass",
	"fail": "fail", "failed": "fail", "failure": "fail",
	"skipped": "skipped", "skip": "skipped", "cancelled": "skipped", "canceled": "skipped",
}

// CI parses gate results (one Run or an array of them) into one ci_gate
// row per gate. Any invalid run or gate refuses the whole input.
func CI(data []byte) ([]ledger.Entry, error) {
	list, err := items(data)
	if err != nil {
		return nil, err
	}
	var rows []ledger.Entry
	for i, raw := range list {
		var run Run
		if err := json.Unmarshal(raw, &run); err != nil {
			return nil, fmt.Errorf("run %d: %w", i+1, err)
		}
		r, err := ciRows(run)
		if err != nil {
			return nil, fmt.Errorf("run %d: %w", i+1, err)
		}
		rows = append(rows, r...)
	}
	return rows, nil
}

func ciRows(run Run) ([]ledger.Entry, error) {
	repo, err := checkRepo(run.Repo)
	if err != nil {
		return nil, err
	}
	sha, err := checkSha("sha", run.Sha)
	if err != nil {
		return nil, err
	}
	runID := Clean(run.RunID, maxID)
	if runID == "" {
		return nil, errors.New("run_id is missing (it makes the gates' dedupe keys)")
	}
	if run.PR != 0 {
		if _, err := checkPR(run.PR); err != nil {
			return nil, err
		}
	}
	if len(run.Gates) == 0 {
		return nil, errors.New("gates is empty")
	}
	who := actor(run.Actor, "ci")
	var rows []ledger.Entry
	for j, g := range run.Gates {
		name := Clean(g.Name, maxName)
		if name == "" {
			return nil, fmt.Errorf("gate %d: name is missing", j+1)
		}
		result, ok := results[g.Result]
		if !ok {
			return nil, fmt.Errorf("gate %q: result must be pass, fail or skipped, got %q", name, Clean(g.Result, 40))
		}
		at, err := checkTime(fmt.Sprintf("gate %q finished_at", name), g.FinishedAt)
		if err != nil {
			return nil, err
		}
		d := Detail{Source: "ci", EventTime: at, PR: run.PR, Branch: Clean(run.Branch, maxName), Gate: name, Result: result, RunID: runID}
		rows = append(rows, ledger.Entry{
			Kind: ledger.KindCIGate, Decision: result, Actor: who, Repo: repo, Sha: sha,
			Reason:  fmt.Sprintf("CI gate %s: %s", name, result),
			Detail:  d.json(),
			EventID: fmt.Sprintf("ci:%s:%s:%s", repo, runID, name),
		})
	}
	return rows, nil
}
