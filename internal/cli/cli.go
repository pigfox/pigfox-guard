// Package cli implements the pigfox-guard command line.
package cli

import (
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/pigfox/pigfox-guard/internal/anchor"
	"github.com/pigfox/pigfox-guard/internal/approval"
	"github.com/pigfox/pigfox-guard/internal/evidence"
	"github.com/pigfox/pigfox-guard/internal/guard"
	"github.com/pigfox/pigfox-guard/internal/ingest"
	"github.com/pigfox/pigfox-guard/internal/ledger"
	"github.com/pigfox/pigfox-guard/internal/mcp"
	"github.com/pigfox/pigfox-guard/internal/policy"
)

// Version is the pigfox-guard version.
const Version = "0.1.0"

//go:embed example-policy.yaml
var examplePolicy []byte

// Names inside the state directory.
const (
	StateDirName = ".pigfox-guard"
	PolicyFile   = "policy.yaml"
	KeyFile      = "key"
	LedgerFile   = "ledger.db"
)

// Exit codes of check.
const (
	ExitAllow    = 0
	ExitDeny     = 1
	ExitUsage    = 2
	ExitAsk      = 3
	ExitApproval = 4
)

// Now is the clock; tests replace it.
var Now = time.Now

const usage = `pigfox-guard: policy guard, approval gates and audit ledger for AI coding agents

Usage:
  pigfox-guard init [--dir DIR]
  pigfox-guard check [--dir DIR] [--cwd DIR] [--write] "<command or path>"
  pigfox-guard hook [--dir DIR] [--passthrough]       (Claude Code PreToolUse hook)
  pigfox-guard mcp [--dir DIR] [--cwd DIR]            (read-only MCP server on stdio)
  pigfox-guard approve <approval-id> --by <name> [--dir DIR]
  pigfox-guard pending [--dir DIR]
  pigfox-guard record --kind merge|deploy --repo <repo> --sha <sha> [--ref R] [--env E] [--actor A] [--note N] [--dir DIR]
  pigfox-guard ingest github|ci <file.json|-> [--dir DIR]
  pigfox-guard verify [--dir DIR] [--json]
  pigfox-guard anchor [--verify] <checkpoint-file> [--dir DIR]
  pigfox-guard evidence --from <date> --to <date> [--format md|json] [--out FILE] [--label TEXT] [--dir DIR]
  pigfox-guard version

The state directory (policy.yaml, key, ledger.db) is --dir, else
$AGENTGUARD_DIR, else the nearest .pigfox-guard/ above the working directory.
`

type env struct {
	stdin          io.Reader
	stdout, stderr io.Writer
}

// Run runs pigfox-guard with args (without the program name) and returns the
// exit code.
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	e := env{stdin, stdout, stderr}
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return ExitUsage
	}
	cmds := map[string]func(env, []string) int{
		"init": cmdInit, "check": cmdCheck, "hook": cmdHook, "approve": cmdApprove,
		"pending": cmdPending, "mcp": cmdMCP, "record": cmdRecord, "ingest": cmdIngest, "anchor": cmdAnchor, "verify": cmdVerify, "evidence": cmdEvidence,
	}
	switch args[0] {
	case "version", "--version":
		fmt.Fprintln(stdout, "pigfox-guard", Version)
		return 0
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	}
	f, ok := cmds[args[0]]
	if !ok {
		fmt.Fprintf(stderr, "pigfox-guard: unknown command %q\n\n%s", args[0], usage)
		return ExitUsage
	}
	return f(e, args[1:])
}

// parse parses flags that may come before or after positional arguments.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			return pos, nil
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

func newFlags(e env, name string) *flag.FlagSet {
	fs := flag.NewFlagSet("pigfox-guard "+name, flag.ContinueOnError)
	fs.SetOutput(e.stderr)
	return fs
}

func fail(e env, err error) int {
	fmt.Fprintln(e.stderr, "pigfox-guard:", err)
	return 1
}

// findStateDir picks the state directory: dir, $AGENTGUARD_DIR, or the
// nearest .pigfox-guard/policy.yaml above start.
func findStateDir(dir, start string) (string, error) {
	if dir == "" {
		dir = os.Getenv("AGENTGUARD_DIR")
	}
	if dir != "" {
		return filepath.Abs(dir)
	}
	for d := filepath.Clean(start); ; d = filepath.Dir(d) {
		cand := filepath.Join(d, StateDirName)
		if _, err := os.Stat(filepath.Join(cand, PolicyFile)); err == nil {
			return cand, nil
		}
		if d == filepath.Dir(d) {
			return "", fmt.Errorf("no %s/%s found in %s or above; run pigfox-guard init", StateDirName, PolicyFile, start)
		}
	}
}

func loadPolicy(state string) (*policy.Policy, error) {
	home, _ := os.UserHomeDir()
	return policy.Load(filepath.Join(state, PolicyFile), home)
}

// openGuard loads everything in the state directory.
func openGuard(state string) (*guard.Guard, error) {
	p, err := loadPolicy(state)
	if err != nil {
		return nil, err
	}
	key, err := approval.LoadKey(filepath.Join(state, KeyFile))
	if err != nil {
		return nil, err
	}
	l, err := ledger.Open(filepath.Join(state, LedgerFile))
	if err != nil {
		return nil, err
	}
	l.SetClock(Now)
	return &guard.Guard{Policy: p, Ledger: l, Key: key, Now: Now}, nil
}

func cwdOr(dir string) string {
	if dir != "" {
		abs, _ := filepath.Abs(dir)
		return abs
	}
	wd, _ := os.Getwd()
	return wd
}

func stateFlag(fs *flag.FlagSet) *string {
	return fs.String("dir", "", "pigfox-guard state directory")
}

func withGuard(e env, dir string, f func(*guard.Guard) int) int {
	state, err := findStateDir(dir, cwdOr(""))
	if err != nil {
		return fail(e, err)
	}
	g, err := openGuard(state)
	if err != nil {
		return fail(e, err)
	}
	defer g.Ledger.Close()
	return f(g)
}

// ---- init ----

func cmdInit(e env, args []string) int {
	fs := newFlags(e, "init")
	dir := stateFlag(fs)
	if _, err := parse(fs, args); err != nil {
		return ExitUsage
	}
	state := *dir
	if state == "" {
		state = filepath.Join(cwdOr(""), StateDirName)
	}
	if err := os.MkdirAll(state, 0o700); err != nil {
		return fail(e, err)
	}
	pol := filepath.Join(state, PolicyFile)
	if _, err := os.Stat(pol); err == nil {
		fmt.Fprintln(e.stdout, "kept existing", pol)
	} else if err := os.WriteFile(pol, examplePolicy, 0o644); err != nil {
		return fail(e, err)
	} else {
		fmt.Fprintln(e.stdout, "wrote", pol)
	}
	key := filepath.Join(state, KeyFile)
	if _, err := os.Stat(key); err == nil {
		fmt.Fprintln(e.stdout, "kept existing", key)
	} else if err := approval.CreateKey(key); err != nil {
		return fail(e, err)
	} else {
		fmt.Fprintln(e.stdout, "wrote", key, "(mode 0600)")
	}
	ignore := filepath.Join(state, ".gitignore")
	if _, err := os.Stat(ignore); err != nil {
		if err := os.WriteFile(ignore, []byte("# Only policy.yaml belongs in git.\nkey\nledger.db\nledger.db-*\n"), 0o644); err != nil {
			return fail(e, err)
		}
	}
	l, err := ledger.Open(filepath.Join(state, LedgerFile))
	if err != nil {
		return fail(e, err)
	}
	l.Close()
	fmt.Fprintln(e.stdout, "ledger ready", filepath.Join(state, LedgerFile))
	fmt.Fprintln(e.stdout, "\nNext: edit the policy, then add the hook to .claude/settings.json (see README).")
	return 0
}

// ---- check ----

func cmdCheck(e env, args []string) int {
	fs := newFlags(e, "check")
	dir := stateFlag(fs)
	cwd := fs.String("cwd", "", "working directory the command would run in")
	write := fs.Bool("write", false, "check a file write to the given path instead of a command")
	pos, err := parse(fs, args)
	if err != nil {
		return ExitUsage
	}
	if len(pos) != 1 {
		fmt.Fprintln(e.stderr, `pigfox-guard check: give one command (quoted) or, with --write, one path`)
		return ExitUsage
	}
	wd := cwdOr(*cwd)
	state, err := findStateDir(*dir, wd)
	if err != nil {
		return fail(e, err)
	}
	p, err := loadPolicy(state)
	if err != nil {
		return fail(e, err)
	}
	req := policy.Request{Tool: "Bash", Command: pos[0], Cwd: wd}
	if *write {
		req = policy.Request{Tool: "Write", Path: pos[0], Cwd: wd}
	}
	d := p.Decide(req)
	fmt.Fprintf(e.stdout, "%s: %s\n", d.Outcome, d.Reason)
	if d.Rule != "" {
		fmt.Fprintf(e.stdout, "rule: %s\n", d.Rule)
	}
	switch d.Outcome {
	case policy.Allow:
		return ExitAllow
	case policy.Ask:
		return ExitAsk
	case policy.Approval:
		return ExitApproval
	}
	return ExitDeny
}

// ---- hook ----

type hookInput struct {
	SessionID     string          `json:"session_id"`
	AgentID       string          `json:"agent_id"`
	Cwd           string          `json:"cwd"`
	HookEventName string          `json:"hook_event_name"`
	ToolName      string          `json:"tool_name"`
	ToolInput     json.RawMessage `json:"tool_input"`
}

type hookSpecific struct {
	HookEventName            string `json:"hookEventName"`
	PermissionDecision       string `json:"permissionDecision"`
	PermissionDecisionReason string `json:"permissionDecisionReason"`
}

type hookOutput struct {
	HookSpecificOutput hookSpecific `json:"hookSpecificOutput"`
}

// hookFail blocks the call: for a PreToolUse hook, exit code 2 blocks the
// tool call and stderr is shown as the reason.
func hookFail(e env, err error) int {
	fmt.Fprintln(e.stderr, "pigfox-guard refused the call:", err)
	return 2
}

func cmdHook(e env, args []string) int {
	fs := newFlags(e, "hook")
	dir := stateFlag(fs)
	passthrough := fs.Bool("passthrough", false, "on allow, print nothing so Claude Code's own permission rules still apply")
	if _, err := parse(fs, args); err != nil {
		return ExitUsage
	}
	data, err := io.ReadAll(io.LimitReader(e.stdin, 16<<20))
	if err != nil {
		return hookFail(e, err)
	}
	var in hookInput
	if err := json.Unmarshal(data, &in); err != nil {
		return hookFail(e, fmt.Errorf("bad hook input: %w", err))
	}
	if in.HookEventName != "PreToolUse" || in.ToolName == "" || in.Cwd == "" {
		return hookFail(e, errors.New("hook input must be a PreToolUse event with tool_name and cwd"))
	}
	input := map[string]any{}
	if len(in.ToolInput) > 0 {
		if err := json.Unmarshal(in.ToolInput, &input); err != nil {
			return hookFail(e, fmt.Errorf("bad tool_input: %w", err))
		}
	}
	state, err := findStateDir(*dir, in.Cwd)
	if err != nil {
		return hookFail(e, err)
	}
	g, err := openGuard(state)
	if err != nil {
		return hookFail(e, err)
	}
	defer g.Ledger.Close()
	actor := "session:" + in.SessionID
	if in.AgentID != "" {
		actor += "/agent:" + in.AgentID
	}
	res, err := g.Evaluate(guard.Call{Tool: in.ToolName, Input: input, Cwd: in.Cwd, Actor: actor})
	if err != nil {
		return hookFail(e, err)
	}
	if res.Outcome == policy.Allow && *passthrough {
		return 0
	}
	enc := json.NewEncoder(e.stdout)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(hookOutput{hookSpecific{"PreToolUse", res.Outcome, "pigfox-guard: " + res.Reason}})
	return 0
}

// ---- mcp ----

// openForMCP loads the state directory for one MCP tool call. The ledger
// is opened read-only unless the policy asks for query rows.
func openForMCP(state string) (*guard.Guard, error) {
	p, err := loadPolicy(state)
	if err != nil {
		return nil, err
	}
	key, err := approval.LoadKey(filepath.Join(state, KeyFile))
	if err != nil {
		return nil, err
	}
	open := ledger.OpenReadOnly
	if p.RecordQueries {
		open = ledger.Open
	}
	l, err := open(filepath.Join(state, LedgerFile))
	if err != nil {
		return nil, err
	}
	l.SetClock(Now)
	return &guard.Guard{Policy: p, Ledger: l, Key: key, Now: Now}, nil
}

func cmdMCP(e env, args []string) int {
	fs := newFlags(e, "mcp")
	dir := stateFlag(fs)
	cwd := fs.String("cwd", "", "default working directory for checks")
	if _, err := parse(fs, args); err != nil {
		return ExitUsage
	}
	wd := cwdOr(*cwd)
	state, err := findStateDir(*dir, wd)
	if err != nil {
		return fail(e, err)
	}
	srv := &mcp.Server{Open: func() (*guard.Guard, error) { return openForMCP(state) }, Cwd: wd, Version: Version}
	if err := srv.Serve(e.stdin, e.stdout); err != nil {
		return fail(e, err)
	}
	return 0
}

// ---- approve, pending ----

func cmdApprove(e env, args []string) int {
	fs := newFlags(e, "approve")
	dir := stateFlag(fs)
	by := fs.String("by", "", "name of the person approving")
	pos, err := parse(fs, args)
	if err != nil {
		return ExitUsage
	}
	if len(pos) != 1 || *by == "" {
		fmt.Fprintln(e.stderr, "pigfox-guard approve: usage: pigfox-guard approve <approval-id> --by <name>")
		return ExitUsage
	}
	return withGuard(e, *dir, func(g *guard.Guard) int {
		rec, err := g.Approve(pos[0], *by)
		if err != nil {
			return fail(e, err)
		}
		fmt.Fprintf(e.stdout, "approved %s (%s) by %s, valid once until %s\n", rec.ID, rec.Action, rec.By, rec.ExpiresAt)
		return 0
	})
}

func cmdPending(e env, args []string) int {
	fs := newFlags(e, "pending")
	dir := stateFlag(fs)
	if _, err := parse(fs, args); err != nil {
		return ExitUsage
	}
	return withGuard(e, *dir, func(g *guard.Guard) int {
		rows, err := g.Pending()
		if err != nil {
			return fail(e, err)
		}
		if len(rows) == 0 {
			fmt.Fprintln(e.stdout, "no pending approvals")
		}
		for _, r := range rows {
			what := r.Command
			if what == "" {
				what = r.Path
			}
			fmt.Fprintf(e.stdout, "%s  %s  %s  %s  %q\n", r.ApprovalID, r.TS, r.Actor, r.Tool, what)
		}
		return 0
	})
}

// ---- record ----

func cmdRecord(e env, args []string) int {
	fs := newFlags(e, "record")
	dir := stateFlag(fs)
	var ev guard.Event
	fs.StringVar(&ev.Kind, "kind", "", "merge or deploy")
	fs.StringVar(&ev.Repo, "repo", "", "repository")
	fs.StringVar(&ev.Sha, "sha", "", "full commit sha")
	fs.StringVar(&ev.Ref, "ref", "", "branch or tag")
	fs.StringVar(&ev.Env, "env", "", "deploy environment")
	fs.StringVar(&ev.Actor, "actor", "", "who or what did it (default ci)")
	fs.StringVar(&ev.Note, "note", "", "free text")
	if _, err := parse(fs, args); err != nil {
		return ExitUsage
	}
	return withGuard(e, *dir, func(g *guard.Guard) int {
		row, err := g.Record(ev)
		if err != nil {
			return fail(e, err)
		}
		fmt.Fprintf(e.stdout, "recorded %s %s@%s as row %d\n", row.Kind, row.Repo, row.Sha, row.Seq)
		return 0
	})
}

// ---- ingest ----

func cmdIngest(e env, args []string) int {
	fs := newFlags(e, "ingest")
	dir := stateFlag(fs)
	pos, err := parse(fs, args)
	if err != nil {
		return ExitUsage
	}
	if len(pos) != 2 || (pos[0] != "github" && pos[0] != "ci") {
		fmt.Fprintln(e.stderr, "pigfox-guard ingest: usage: pigfox-guard ingest github|ci <file.json|->")
		return ExitUsage
	}
	var data []byte
	if pos[1] == "-" {
		data, err = ingest.Read(e.stdin)
	} else {
		var f *os.File
		if f, err = os.Open(pos[1]); err == nil {
			data, err = ingest.Read(f)
			f.Close()
		}
	}
	if err != nil {
		return fail(e, err)
	}
	var rows []ledger.Entry
	skipped := 0
	if pos[0] == "github" {
		rows, skipped, err = ingest.GitHub(data)
	} else {
		rows, err = ingest.CI(data)
	}
	if err != nil {
		return fail(e, fmt.Errorf("%s input refused, nothing recorded: %w", pos[0], err))
	}
	return withGuard(e, *dir, func(g *guard.Guard) int {
		res, err := ingest.Store(g.Ledger, rows)
		if err != nil {
			return fail(e, err)
		}
		fmt.Fprintf(e.stdout, "ingested %s: %d added, %d already recorded, %d skipped (event or action not tracked)\n",
			pos[0], res.Added, res.Duplicates, skipped)
		return 0
	})
}

// ---- verify ----

func cmdVerify(e env, args []string) int {
	fs := newFlags(e, "verify")
	dir := stateFlag(fs)
	asJSON := fs.Bool("json", false, "print JSON")
	if _, err := parse(fs, args); err != nil {
		return ExitUsage
	}
	return withGuard(e, *dir, func(g *guard.Guard) int {
		c, err := g.Verify()
		if err != nil {
			return fail(e, err)
		}
		code := 0
		if !c.OK() {
			code = 1
		}
		if *asJSON {
			b, _ := json.MarshalIndent(c, "", "  ")
			fmt.Fprintln(e.stdout, string(b))
			return code
		}
		if c.Chain.OK {
			fmt.Fprintf(e.stdout, "chain OK: %d rows, head %s\n", c.Chain.Rows, c.Chain.Head)
		} else {
			fmt.Fprintf(e.stdout, "chain BROKEN at row %d: %s\n", c.Chain.BadSeq, c.Chain.Problem)
		}
		if len(c.BadApproval) > 0 {
			fmt.Fprintf(e.stdout, "invalid approval signatures in rows %v\n", c.BadApproval)
		}
		return code
	})
}

// ---- anchor ----

func cmdAnchor(e env, args []string) int {
	fs := newFlags(e, "anchor")
	dir := stateFlag(fs)
	check := fs.Bool("verify", false, "check a checkpoint against the current ledger instead of writing one")
	pos, err := parse(fs, args)
	if err != nil {
		return ExitUsage
	}
	if len(pos) != 1 {
		fmt.Fprintln(e.stderr, "pigfox-guard anchor: usage: pigfox-guard anchor [--verify] <checkpoint-file>")
		return ExitUsage
	}
	return withGuard(e, *dir, func(g *guard.Guard) int {
		rows, err := g.Ledger.Query("")
		if err != nil {
			return fail(e, err)
		}
		if *check {
			c, err := anchor.Read(pos[0])
			if err == nil {
				err = anchor.Verify(g.Key, c, rows)
			}
			if err != nil {
				fmt.Fprintln(e.stdout, "anchor FAILED:", err)
				return 1
			}
			fmt.Fprintf(e.stdout, "anchor OK: row %d still has head %s (anchored %s); the ledger now has %d rows\n", c.Rows, c.Head, c.Time, len(rows))
			return 0
		}
		c, err := anchor.Make(g.Key, rows, Now())
		if err == nil {
			err = anchor.Write(pos[0], c)
		}
		if err != nil {
			return fail(e, err)
		}
		fmt.Fprintf(e.stdout, "wrote %s: %d rows, head %s, signed %s\n", pos[0], c.Rows, c.Head, c.Time)
		fmt.Fprintln(e.stdout, "Keep a copy somewhere the ledger's host cannot change (see README, Anchoring).")
		return 0
	})
}

// ---- evidence ----

// parseTime reads an RFC 3339 time or a date (YYYY-MM-DD, midnight UTC).
// For an end date given as a plain date, the whole day is included.
func parseTime(s string, end bool) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC(), nil
	}
	t, err := time.Parse("2006-01-02", s)
	if err != nil {
		return time.Time{}, fmt.Errorf("bad time %q: use YYYY-MM-DD or RFC 3339", s)
	}
	if end {
		t = t.AddDate(0, 0, 1)
	}
	return t, nil
}

func cmdEvidence(e env, args []string) int {
	fs := newFlags(e, "evidence")
	dir := stateFlag(fs)
	from := fs.String("from", "", "start date (YYYY-MM-DD or RFC 3339)")
	to := fs.String("to", "", "end date, inclusive for a plain date")
	format := fs.String("format", "md", "md or json")
	out := fs.String("out", "", "write to this file instead of stdout")
	label := fs.String("label", "", "a line printed at the top of the report, such as DEMO or a system name")
	if _, err := parse(fs, args); err != nil {
		return ExitUsage
	}
	if *from == "" || *to == "" || (*format != "md" && *format != "json") {
		fmt.Fprintln(e.stderr, "pigfox-guard evidence: --from and --to are required; --format is md or json")
		return ExitUsage
	}
	start, err := parseTime(*from, false)
	if err != nil {
		return fail(e, err)
	}
	end, err := parseTime(*to, true)
	if err != nil {
		return fail(e, err)
	}
	return withGuard(e, *dir, func(g *guard.Guard) int {
		rows, err := g.Ledger.Query("")
		if err != nil {
			return fail(e, err)
		}
		r := evidence.Build(rows, g.Key, start.Format(ledger.TimeFormat), end.Format(ledger.TimeFormat), Now().UTC().Format(ledger.TimeFormat))
		r.Label = *label
		var b strings.Builder
		if *format == "json" {
			_ = evidence.WriteJSON(&b, r) // a strings.Builder does not fail
		} else {
			_ = evidence.WriteMarkdown(&b, r)
		}
		if *out == "" {
			fmt.Fprint(e.stdout, b.String())
			return 0
		}
		if err := os.WriteFile(*out, []byte(b.String()), 0o644); err != nil {
			return fail(e, err)
		}
		fmt.Fprintln(e.stdout, "wrote", *out)
		return 0
	})
}
