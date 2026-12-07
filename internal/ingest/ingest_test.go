package ingest

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"

	"github.com/pigfox/pigfox-guard/internal/ledger"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func openLedger(t *testing.T) *ledger.Ledger {
	t.Helper()
	l, err := ledger.Open(filepath.Join(t.TempDir(), "ledger.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func TestGitHubFixture(t *testing.T) {
	rows, skipped, err := GitHub(fixture(t, "github-events.json"))
	if err != nil {
		t.Fatal(err)
	}
	if skipped != 2 {
		t.Errorf("skipped = %d, want 2 (a label and a push)", skipped)
	}
	kinds := []string{}
	for _, r := range rows {
		kinds = append(kinds, r.Kind+":"+r.Decision)
	}
	want := "pr_opened:opened pr_review:commented pr_review:approved pr_merged:merged deploy:success pr_opened:opened pr_merged:merged deploy:failure"
	if got := strings.Join(kinds, " "); got != want {
		t.Fatalf("rows:\n got %s\nwant %s", got, want)
	}
	merged := rows[3]
	d := ParseDetail(merged.Detail)
	if merged.Actor != "reviewer-bob" || merged.Repo != "acme/widget" || merged.Sha != "4d3c1fa455b3937a29483c8b19df366bfaf91728" ||
		d.PR != 12 || d.HeadSha != "f6332115f437cf1bbb28b5bdadfd85d69a66bd6f" || d.Base != "main" || d.Ref != "main" ||
		d.Branch != "feature/login-rate-limit" || d.EventTime != "2026-11-30T12:00:00.000000000Z" || d.Source != "github" ||
		d.Delivery != "9f0a1b2c-0001-4000-8000-000000000005" || merged.EventID != "github:pr_merged:acme/widget#12" {
		t.Errorf("merge row: %+v %+v", merged, d)
	}
	if r := rows[2]; r.Actor != "reviewer-bob" || r.EventID != "github:pr_review:acme/widget:500002" || ParseDetail(r.Detail).PR != 12 {
		t.Errorf("review row: %+v", r)
	}
	if r := rows[4]; ParseDetail(r.Detail).Env != "production" || r.Actor != "deploy-bot" || ParseDetail(r.Detail).Status != "success" {
		t.Errorf("deploy row: %+v", r)
	}
	if r := rows[0]; r.Actor != "dev-alice" || r.Reason != "pull request #12 opened from feature/login-rate-limit into main" {
		t.Errorf("opened row: %+v", r)
	}
}

func TestCIFixture(t *testing.T) {
	rows, err := CI(fixture(t, "ci-results.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 5 {
		t.Fatalf("rows = %d", len(rows))
	}
	r := rows[3]
	d := ParseDetail(r.Detail)
	if r.Kind != ledger.KindCIGate || r.Decision != "fail" || r.Actor != "github-actions" || d.Gate != "go test" || d.Result != "fail" ||
		d.PR != 13 || d.RunID != "8812345602" || r.EventID != "ci:acme/widget:8812345602:go test" || d.EventTime != "2026-11-30T13:10:00.000000000Z" {
		t.Errorf("gate row: %+v %+v", r, d)
	}
	if rows[2].Decision != "skipped" || rows[4].Decision != "pass" {
		t.Errorf("result mapping: %s %s", rows[2].Decision, rows[4].Decision)
	}
}

func TestIdempotentStore(t *testing.T) {
	l := openLedger(t)
	gh, _, _ := GitHub(fixture(t, "github-events.json"))
	ci, _ := CI(fixture(t, "ci-results.json"))
	res, err := Store(l, append(gh, ci...))
	if err != nil || res.Added != 13 || res.Duplicates != 0 {
		t.Fatalf("first ingest: %+v, %v", res, err)
	}
	res, err = Store(l, append(ci, gh...))
	if err != nil || res.Added != 0 || res.Duplicates != 13 {
		t.Errorf("second ingest: %+v, %v", res, err)
	}
	rows, _ := l.Query("")
	if len(rows) != 13 {
		t.Errorf("rows = %d", len(rows))
	}
	if v, _ := l.Verify(); !v.OK {
		t.Errorf("verify: %+v", v)
	}
}

type badAppender struct{}

func (badAppender) Append(e ledger.Entry) (ledger.Entry, error) { return e, errors.New("disk full") }

func TestStoreError(t *testing.T) {
	if _, err := Store(badAppender{}, []ledger.Entry{{Kind: "ci_gate"}}); err == nil {
		t.Error("want error")
	}
}

// A hostile payload is stored as inert, capped text: control characters
// gone, huge fields cut, SQL-looking text kept as plain characters.
func TestHostilePayloadStoredInert(t *testing.T) {
	huge := strings.Repeat("A", 1<<20)
	sql := "x'); DROP TABLE ledger; --"
	ev := map[string]any{
		"event": "pull_request", "delivery": "d\x00\x1b[31m" + huge,
		"payload": map[string]any{
			"action":     "opened",
			"repository": map[string]any{"full_name": "acme/" + sql + "\n\r " + huge},
			"sender":     map[string]any{"login": "\x07bell"},
			"pull_request": map[string]any{
				"number": 7, "created_at": "2026-11-30T10:00:00+02:00",
				"user": map[string]any{"login": "\x1b]0;evil\x07" + huge},
				"head": map[string]any{"ref": "$(rm -rf /)\n`id`", "sha": strings.Repeat("a", 40)},
				"base": map[string]any{"ref": "main\u0000"},
			},
		},
	}
	data, _ := json.Marshal([]any{ev})
	rows, _, err := GitHub(data)
	if err != nil {
		t.Fatal(err)
	}
	r := rows[0]
	d := ParseDetail(r.Detail)
	for name, s := range map[string]string{"repo": r.Repo, "actor": r.Actor, "branch": d.Branch, "base": d.Base, "delivery": d.Delivery, "reason": r.Reason, "event id": r.EventID} {
		for _, c := range s {
			if unicode.IsControl(c) || c == ' ' {
				t.Errorf("%s holds control character %U", name, c)
			}
		}
	}
	if len([]rune(r.Repo)) != maxName || len([]rune(r.Actor)) != maxActor || len([]rune(d.Delivery)) != maxID {
		t.Errorf("caps: repo %d actor %d delivery %d", len([]rune(r.Repo)), len([]rune(r.Actor)), len([]rune(d.Delivery)))
	}
	if !strings.HasPrefix(r.Repo, "acme/"+sql+" ") || d.Branch != "$(rm -rf /) `id`" || d.Base != "main" || d.EventTime != "2026-11-30T08:00:00.000000000Z" {
		t.Errorf("stored values: repo %q branch %q base %q time %q", r.Repo[:40], d.Branch, d.Base, d.EventTime)
	}
	l := openLedger(t)
	if res, err := Store(l, rows); err != nil || res.Added != 1 {
		t.Fatalf("store: %+v %v", res, err)
	}
	back, err := l.Query("repo LIKE ?", "acme/x'); DROP TABLE%")
	if err != nil || len(back) != 1 || back[0].Repo != r.Repo {
		t.Errorf("read back: %d rows, %v", len(back), err)
	}
	if v, _ := l.Verify(); !v.OK {
		t.Errorf("verify: %+v", v)
	}
}

func TestClean(t *testing.T) {
	for in, want := range map[string]string{
		"plain":        "plain",
		"  a \t\n b  ": "a b",
		"bad\xffutf8":  "bad�utf8",
		"\x00\x01":     "",
		"é" + " end":   "é end",
	} {
		if got := Clean(in, 50); got != want {
			t.Errorf("Clean(%q) = %q, want %q", in, got, want)
		}
	}
	if got := Clean("ééééé", 3); got != "ééé" {
		t.Errorf("rune cap: %q", got)
	}
}

func gh(t *testing.T, payload string, event string) error {
	t.Helper()
	_, _, err := GitHub([]byte(`{"event":"` + event + `","payload":` + payload + `}`))
	return err
}

func TestGitHubRefusals(t *testing.T) {
	sha := strings.Repeat("b", 40)
	repo := `"repository":{"full_name":"acme/w"}`
	pull := func(extra string) string {
		return `{"action":"opened",` + repo + `,"pull_request":{"number":1,"created_at":"2026-01-01T00:00:00Z","head":{"sha":"` + sha + `"}` + extra + `}}`
	}
	merged := func(extra string) string {
		return `{"action":"closed",` + repo + `,"pull_request":{"number":1,"merged":true,"head":{"sha":"` + sha + `"}` + extra + `}}`
	}
	review := func(r string, number string) string {
		return `{"action":"submitted",` + repo + `,"pull_request":{"number":` + number + `},"review":{` + r + `}}`
	}
	goodReview := `"id":1,"state":"APPROVED","commit_id":"` + sha + `","submitted_at":"2026-01-01T00:00:00Z"`
	deploy := func(st, dep string) string {
		return `{` + repo + `,"deployment_status":{` + st + `},"deployment":{` + dep + `}}`
	}
	goodStatus := `"id":1,"state":"success","created_at":"2026-01-01T00:00:00Z"`
	cases := []struct{ event, payload, msg string }{
		{"pull_request", `"not an object"`, "payload"},
		{"pull_request", `{"action":"opened","pull_request":{"number":1}}`, "repository name is missing"},
		{"pull_request", `{"action":"opened",` + repo + `,"pull_request":{"number":0}}`, "between 1 and"},
		{"pull_request", `{"action":"opened",` + repo + `,"pull_request":{"number":1,"head":{"sha":"ABC"}}}`, "head.sha"},
		{"pull_request", pull(`,"created_at":"yesterday"`), "created_at must be an RFC 3339 time"},
		{"pull_request", merged(`,"merge_commit_sha":"nope"`), "merge_commit_sha"},
		{"pull_request", merged(`,"merge_commit_sha":"` + sha + `","merged_at":""`), "merged_at"},
		{"pull_request_review", `{"action":"submitted","review":{}}`, "repository name is missing"},
		{"pull_request_review", review(goodReview, "-4"), "between 1 and"},
		{"pull_request_review", review(`"id":1,"state":"lgtm"`, "1"), "review.state must be"},
		{"pull_request_review", review(`"id":0,"state":"approved"`, "1"), "review.id"},
		{"pull_request_review", review(`"id":1,"state":"approved","commit_id":"x"`, "1"), "review.commit_id"},
		{"pull_request_review", review(`"id":1,"state":"approved","commit_id":"`+sha+`"`, "1"), "submitted_at"},
		{"deployment_status", `{"deployment_status":{}}`, "repository name is missing"},
		{"deployment_status", deploy(`"id":1,"state":"done"`, ``), "not a GitHub deployment state"},
		{"deployment_status", deploy(`"id":-1,"state":"success"`, ``), "deployment_status.id"},
		{"deployment_status", deploy(goodStatus, `"sha":"x"`), "deployment.sha"},
		{"deployment_status", deploy(`"id":1,"state":"success"`, `"sha":"`+sha+`"`), "created_at"},
	}
	for _, c := range cases {
		err := gh(t, c.payload, c.event)
		if err == nil || !strings.Contains(err.Error(), c.msg) {
			t.Errorf("%s %s: %v", c.event, c.payload, err)
		}
	}
	// These are fine.
	for _, c := range []struct{ event, payload string }{
		{"pull_request", pull("")},
		{"pull_request_review", review(goodReview, "1")},
		{"deployment_status", deploy(goodStatus, `"sha":"`+sha+`","environment":"staging"`)},
		{"pull_request", merged(`,"merge_commit_sha":"` + sha + `","merged_at":"2026-01-01T00:00:00Z"`)},
	} {
		if err := gh(t, c.payload, c.event); err != nil {
			t.Errorf("%s: %v", c.event, err)
		}
	}
	rows, _, _ := GitHub([]byte(`{"event":"deployment_status","payload":` + deploy(goodStatus, `"sha":"`+sha+`","environment":"staging"`) + `}`))
	if ParseDetail(rows[0].Detail).Env != "staging" || rows[0].Actor != "unknown" {
		t.Errorf("environment fallback: %+v", rows[0])
	}
	// Envelope and input errors.
	for _, in := range []string{`{"event":1}`, `[{"event":"x"},`, `{`, ``, `[1]`} {
		if _, _, err := GitHub([]byte(in)); err == nil {
			t.Errorf("%q: want error", in)
		}
	}
	// One bad event refuses the whole input.
	good := `{"event":"pull_request","payload":` + pull("") + `}`
	if rows, _, err := GitHub([]byte(`[` + good + `,{"event":"pull_request","payload":` + pull(`,"created_at":"x"`) + `}]`)); err == nil || rows != nil {
		t.Errorf("partial input accepted: %v", rows)
	}
}

func TestCIRefusals(t *testing.T) {
	sha := strings.Repeat("c", 64)
	run := func(fields string) string {
		return `{"repo":"acme/w","sha":"` + sha + `","run_id":"1",` + fields + `}`
	}
	gate := `"gates":[{"name":"test","result":"pass","finished_at":"2026-01-01T00:00:00Z"}]`
	cases := []struct{ in, msg string }{
		{`[1]`, "run 1"},
		{`{"sha":"x"}`, "repository name is missing"},
		{`{"repo":"r","sha":"x"}`, "sha must be"},
		{`{"repo":"r","sha":"` + sha + `","run_id":"\u0000"}`, "run_id is missing"},
		{run(`"pr":-1,` + gate), "between 1 and"},
		{run(`"gates":[]`), "gates is empty"},
		{run(`"gates":[{"name":" "}]`), "gate 1: name is missing"},
		{run(`"gates":[{"name":"t","result":"green"}]`), "result must be pass, fail or skipped"},
		{run(`"gates":[{"name":"t","result":"pass","finished_at":"soon"}]`), "finished_at must be"},
		{`{`, "not valid JSON"},
	}
	for _, c := range cases {
		if _, err := CI([]byte(c.in)); err == nil || !strings.Contains(err.Error(), c.msg) {
			t.Errorf("%s: %v", c.in, err)
		}
	}
	rows, err := CI([]byte(run(`"pr":3,` + gate)))
	if err != nil || len(rows) != 1 || rows[0].Actor != "ci" || ParseDetail(rows[0].Detail).PR != 3 {
		t.Errorf("good run: %+v, %v", rows, err)
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("read failed") }

func TestRead(t *testing.T) {
	if _, err := Read(errReader{}); err == nil {
		t.Error("read error: want error")
	}
	if _, err := Read(strings.NewReader(strings.Repeat(" ", MaxInput+1))); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("oversize: %v", err)
	}
	if b, err := Read(strings.NewReader("{}")); err != nil || string(b) != "{}" {
		t.Errorf("read: %q %v", b, err)
	}
	if d := ParseDetail("not json"); d != (Detail{}) {
		t.Errorf("ParseDetail of junk: %+v", d)
	}
}
