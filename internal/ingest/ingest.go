// Package ingest turns exported GitHub webhook payloads and CI gate results
// into ledger rows: pull requests opened and merged, reviews, deploys and CI
// gates. It reads a file and makes no network calls.
//
// Payload values are data. Every string is stripped of control characters,
// made valid UTF-8 and capped in length before it is stored, and nothing in
// a payload is ever run or interpreted. Shas must be full lowercase hex and
// times RFC 3339, or the whole input is refused before anything is written.
//
// Every event carries a dedupe key in the ledger's event_id column, so
// ingesting the same export twice adds nothing the second time.
package ingest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/pigfox/pigfox-guard/internal/ledger"
)

// MaxInput is the largest input ingest reads (64 MiB).
const MaxInput = 64 << 20

// Length caps, in characters.
const (
	maxName  = 200 // repo, branch, gate, environment, ref
	maxActor = 100
	maxID    = 100 // delivery and run ids
)

// Detail is the JSON stored in the detail column of an ingested row.
type Detail struct {
	Source    string `json:"source"`
	EventTime string `json:"event_time"`
	PR        int64  `json:"pr,omitempty"`
	Branch    string `json:"branch,omitempty"`
	Base      string `json:"base,omitempty"`
	HeadSha   string `json:"head_sha,omitempty"`
	Ref       string `json:"ref,omitempty"`
	Env       string `json:"env,omitempty"`
	Status    string `json:"status,omitempty"`
	Gate      string `json:"gate,omitempty"`
	Result    string `json:"result,omitempty"`
	RunID     string `json:"run_id,omitempty"`
	Delivery  string `json:"delivery,omitempty"`
}

// ParseDetail reads the detail of an ingested row; other rows give a zero
// Detail.
func ParseDetail(s string) Detail {
	var d Detail
	_ = json.Unmarshal([]byte(s), &d) // non-ingest rows hold other JSON or none
	return d
}

func (d Detail) json() string {
	b, _ := json.Marshal(d) // strings and an int: cannot fail
	return string(b)
}

// Clean makes a payload string safe to store: invalid UTF-8 is replaced,
// control characters (newlines, escapes, NUL) and runs of white space become
// one space, and the result is trimmed and cut to max characters.
func Clean(s string, max int) string {
	if len(s) > 8*max { // bound the work on huge fields
		s = s[:8*max]
	}
	s = strings.ToValidUTF8(s, "\uFFFD")
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if utf8.RuneCountInString(s) > max {
		s = string([]rune(s)[:max])
	}
	return s
}

var shaRe = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)

func checkSha(what, s string) (string, error) {
	if !shaRe.MatchString(s) {
		return "", fmt.Errorf("%s must be a full 40- or 64-character lowercase hex sha, got %q", what, Clean(s, 80))
	}
	return s, nil
}

func checkTime(what, s string) (string, error) {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return "", fmt.Errorf("%s must be an RFC 3339 time, got %q", what, Clean(s, 80))
	}
	return t.UTC().Format(ledger.TimeFormat), nil
}

func checkPR(n int64) (int64, error) {
	if n <= 0 || n > 1e9 {
		return 0, fmt.Errorf("pull request number must be between 1 and 1000000000, got %d", n)
	}
	return n, nil
}

func checkRepo(s string) (string, error) {
	r := Clean(s, maxName)
	if r == "" {
		return "", errors.New("repository name is missing")
	}
	return r, nil
}

func actor(names ...string) string {
	for _, n := range names {
		if c := Clean(n, maxActor); c != "" {
			return c
		}
	}
	return "unknown"
}

// Read reads at most MaxInput bytes of r.
func Read(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxInput+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxInput {
		return nil, fmt.Errorf("input is larger than %d bytes", MaxInput)
	}
	return data, nil
}

// items splits the input into JSON values: one object, or an array of them.
func items(data []byte) ([]json.RawMessage, error) {
	data = bytes.TrimSpace(data)
	if len(data) > 0 && data[0] == '[' {
		var list []json.RawMessage
		if err := json.Unmarshal(data, &list); err != nil {
			return nil, fmt.Errorf("input is not valid JSON: %w", err)
		}
		return list, nil
	}
	if !json.Valid(data) {
		return nil, errors.New("input is not valid JSON: expected an object or an array of objects")
	}
	return []json.RawMessage{data}, nil
}

// Appender is the part of the ledger ingest writes to.
type Appender interface {
	Append(ledger.Entry) (ledger.Entry, error)
}

// Result counts what an ingest did.
type Result struct {
	Added      int
	Duplicates int
	Skipped    int
}

// Store appends rows in order. A row whose event id is already in the
// ledger is counted as a duplicate and left out.
func Store(a Appender, rows []ledger.Entry) (Result, error) {
	var res Result
	for _, e := range rows {
		_, err := a.Append(e)
		switch {
		case errors.Is(err, ledger.ErrDuplicate):
			res.Duplicates++
		case err != nil:
			return res, err
		default:
			res.Added++
		}
	}
	return res, nil
}
