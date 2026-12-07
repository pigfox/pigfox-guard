// Package policy loads an pigfox-guard policy and decides whether a tool call
// is allowed, refused, needs a prompt, or needs a human approval.
package policy

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Outcomes of a decision.
const (
	Allow    = "allow"
	Deny     = "deny"
	Ask      = "ask"
	Approval = "approval-required"
)

// Actions that can require a human approval.
var Actions = []string{"send", "spend", "publish", "delete"}

// ApprovalRule is a command form that needs a human approval first.
type ApprovalRule struct {
	Form   string `yaml:"form"`
	Action string `yaml:"action"`
	Reason string `yaml:"reason"`
}

// File is the YAML policy document.
type File struct {
	Version  int    `yaml:"version"`
	Default  string `yaml:"default"`
	Commands struct {
		Allow    []string       `yaml:"allow"`
		Ask      []string       `yaml:"ask"`
		Approval []ApprovalRule `yaml:"approval"`
	} `yaml:"commands"`
	Paths struct {
		Writable  []string `yaml:"writable"`
		Forbidden []string `yaml:"forbidden"`
	} `yaml:"paths"`
	Tools struct {
		Allow []string `yaml:"allow"`
		Ask   []string `yaml:"ask"`
	} `yaml:"tools"`
	Approvals struct {
		Expiry string `yaml:"expiry"`
	} `yaml:"approvals"`
	MCP struct {
		RecordQueries bool `yaml:"record_queries"`
	} `yaml:"mcp"`
}

// Policy is a validated, compiled policy.
type Policy struct {
	// Root is the project directory that relative paths in the policy are
	// resolved against.
	Root string
	// StateDir is pigfox-guard's own directory (policy, key, ledger). Agents
	// may never read or write it.
	StateDir string
	// Home replaces a leading "~" in paths and commands.
	Home string
	// Expiry is how long an approval stays valid.
	Expiry time.Duration
	// RecordQueries makes the MCP server write a query row for each check
	// an agent asks for. Off by default: the server then writes nothing.
	RecordQueries bool

	def       string
	allow     []rule
	ask       []rule
	approval  []rule
	writable  []string
	forbidden []string
	toolAllow map[string]bool
	toolAsk   map[string]bool
}

type rule struct {
	id     string
	form   string
	parts  []part
	action string
	reason string
}

// Load reads and compiles the policy file at path. The project root is the
// parent of the directory holding the file.
func Load(path, home string) (*Policy, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		return nil, err
	}
	state := filepath.Dir(abs)
	return Parse(data, filepath.Dir(state), state, home)
}

// Parse compiles a policy document.
func Parse(data []byte, root, stateDir, home string) (*Policy, error) {
	var f File
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	return Compile(&f, root, stateDir, home)
}

// Compile validates f and builds a Policy.
func Compile(f *File, root, stateDir, home string) (*Policy, error) {
	if f.Version != 1 {
		return nil, fmt.Errorf("policy: version must be 1, got %d", f.Version)
	}
	p := &Policy{
		Root:      filepath.Clean(root),
		StateDir:  filepath.Clean(stateDir),
		Home:      home,
		Expiry:    time.Hour,
		def:       Deny,
		toolAllow: map[string]bool{},
		toolAsk:   map[string]bool{},

		RecordQueries: f.MCP.RecordQueries,
	}
	switch f.Default {
	case "", Deny:
	case Ask:
		p.def = Ask
	default:
		return nil, fmt.Errorf("policy: default must be deny or ask, got %q", f.Default)
	}
	if f.Approvals.Expiry != "" {
		d, err := time.ParseDuration(f.Approvals.Expiry)
		if err != nil || d <= 0 || d > 30*24*time.Hour {
			return nil, fmt.Errorf("policy: approvals.expiry must be a duration between 1s and 720h, got %q", f.Approvals.Expiry)
		}
		p.Expiry = d
	}
	var err error
	if p.allow, err = compileForms("commands.allow", f.Commands.Allow); err != nil {
		return nil, err
	}
	if p.ask, err = compileForms("commands.ask", f.Commands.Ask); err != nil {
		return nil, err
	}
	for i, a := range f.Commands.Approval {
		id := fmt.Sprintf("commands.approval[%d]", i)
		if !validAction(a.Action) {
			return nil, fmt.Errorf("policy: %s: action must be one of %s, got %q", id, strings.Join(Actions, ", "), a.Action)
		}
		parts, err := compileForm(a.Form)
		if err != nil {
			return nil, fmt.Errorf("policy: %s: %w", id, err)
		}
		p.approval = append(p.approval, rule{id: id, form: a.Form, parts: parts, action: a.Action, reason: a.Reason})
	}
	for _, w := range f.Paths.Writable {
		if w == "" {
			return nil, errors.New("policy: paths.writable has an empty entry")
		}
		p.writable = append(p.writable, p.abs(w))
	}
	for _, x := range f.Paths.Forbidden {
		if x == "" {
			return nil, errors.New("policy: paths.forbidden has an empty entry")
		}
		if strings.Contains(x, "/") || strings.HasPrefix(x, "~") {
			x = p.abs(x)
		} else if _, err := filepath.Match(x, ""); err != nil {
			return nil, fmt.Errorf("policy: paths.forbidden: bad pattern %q", x)
		}
		p.forbidden = append(p.forbidden, x)
	}
	for _, t := range f.Tools.Allow {
		p.toolAllow[t] = true
	}
	for _, t := range f.Tools.Ask {
		p.toolAsk[t] = true
	}
	return p, nil
}

func validAction(a string) bool {
	for _, x := range Actions {
		if a == x {
			return true
		}
	}
	return false
}

func compileForms(section string, forms []string) ([]rule, error) {
	var out []rule
	for i, f := range forms {
		id := fmt.Sprintf("%s[%d]", section, i)
		parts, err := compileForm(f)
		if err != nil {
			return nil, fmt.Errorf("policy: %s: %w", id, err)
		}
		out = append(out, rule{id: id, form: f, parts: parts})
	}
	return out, nil
}

// abs makes a policy path absolute: "~" is the home directory and relative
// paths are relative to the project root.
func (p *Policy) abs(path string) string {
	if path == "~" || strings.HasPrefix(path, "~/") {
		path = p.Home + path[1:]
	}
	if !filepath.IsAbs(path) {
		path = filepath.Join(p.Root, path)
	}
	return filepath.Clean(path)
}

// ---- command forms ----

type part struct {
	lit   string
	kind  string // "" for a literal
	arg   string
	re    *regexp.Regexp
	enums []string
}

var placeholderRe = regexp.MustCompile(`^<([a-z0-9-]+)(?::(.+))?>$`)

var kindRes = map[string]*regexp.Regexp{
	"sha40": regexp.MustCompile(`^[0-9a-f]{40}$`),
	"sha":   regexp.MustCompile(`^[0-9a-f]{7,64}$`),
	"int":   regexp.MustCompile(`^[0-9]{1,18}$`),
	"word":  regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._@+-]*$`),
	"text":  regexp.MustCompile(`(?s)^.*$`),
}

func compileForm(form string) ([]part, error) {
	fields := strings.Fields(form)
	if len(fields) == 0 {
		return nil, errors.New("empty command form")
	}
	var parts []part
	for _, f := range fields {
		m := placeholderRe.FindStringSubmatch(f)
		if m == nil {
			if strings.ContainsAny(f, "<>") {
				return nil, fmt.Errorf("bad placeholder %q", f)
			}
			parts = append(parts, part{lit: f})
			continue
		}
		pt := part{kind: m[1], arg: m[2]}
		switch {
		case kindRes[pt.kind] != nil:
			if pt.arg != "" {
				return nil, fmt.Errorf("placeholder <%s> takes no argument", pt.kind)
			}
			pt.re = kindRes[pt.kind]
		case pt.kind == "enum":
			if pt.arg == "" {
				return nil, errors.New("placeholder <enum:a|b> needs values")
			}
			pt.enums = strings.Split(pt.arg, "|")
		case pt.kind == "path-under":
			if pt.arg == "" {
				return nil, errors.New("placeholder <path-under:dir> needs a directory")
			}
		default:
			return nil, fmt.Errorf("unknown placeholder <%s>", pt.kind)
		}
		parts = append(parts, pt)
	}
	return parts, nil
}

// matchWords reports whether words fit the rule's form.
func (p *Policy) matchWords(r rule, words []string, cwd string) bool {
	if len(words) != len(r.parts) {
		return false
	}
	for i, pt := range r.parts {
		w := words[i]
		switch pt.kind {
		case "":
			if w != pt.lit {
				return false
			}
		case "enum":
			ok := false
			for _, e := range pt.enums {
				ok = ok || w == e
			}
			if !ok {
				return false
			}
		case "path-under":
			if w == "" || strings.HasPrefix(w, "-") {
				return false
			}
			// A path that cannot be resolved comes back empty and fails
			// the checks below.
			clean, real, _ := Resolve(w, cwd)
			dir := p.abs(pt.arg)
			if !Under(clean, dir) || !Under(real, realOf(dir)) {
				return false
			}
		default:
			if !pt.re.MatchString(w) {
				return false
			}
		}
	}
	return true
}

// ---- paths ----

// Under reports whether path is dir or inside it. Both must be clean and
// absolute.
func Under(path, dir string) bool {
	if dir == "/" {
		return true
	}
	return path == dir || strings.HasPrefix(path, dir+"/")
}

// Resolve makes p absolute against cwd and returns the lexically clean path
// and the path with every existing symlink resolved. A dangling symlink is
// an error, since its target cannot be checked.
func Resolve(p, cwd string) (clean, real string, err error) {
	if !filepath.IsAbs(p) {
		p = filepath.Join(cwd, p)
	}
	clean = filepath.Clean(p)
	real, rest, err := resolveReal(clean)
	if err != nil {
		return "", "", fmt.Errorf("%s: %w", clean, err)
	}
	return clean, filepath.Join(real, rest), nil
}

// resolveReal resolves the longest existing prefix of an absolute clean path.
// It returns the resolved prefix and the remainder that does not exist yet.
func resolveReal(clean string) (string, string, error) {
	dir, rest := clean, ""
	for {
		r, err := filepath.EvalSymlinks(dir)
		if err == nil {
			return r, rest, nil
		}
		if fi, lerr := os.Lstat(dir); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
			return "", "", errors.New("dangling or unreadable symlink")
		}
		rest = filepath.Join(filepath.Base(dir), rest)
		dir = filepath.Dir(dir)
	}
}

// realOf resolves symlinks in an absolute clean path, keeping the path as
// it is when it cannot be resolved.
func realOf(path string) string {
	r, rest, err := resolveReal(path)
	if err != nil {
		return path
	}
	return filepath.Join(r, rest)
}

// forbiddenHit returns the forbidden entry that path falls under, if any.
func (p *Policy) forbiddenHit(paths ...string) string {
	rs := realOf(p.StateDir)
	for _, path := range paths {
		if Under(path, p.StateDir) || Under(path, rs) {
			return "pigfox-guard's own directory"
		}
		for _, f := range p.forbidden {
			if filepath.IsAbs(f) {
				if Under(path, f) || Under(path, realOf(f)) {
					return f
				}
				continue
			}
			for q := path; q != "/"; q = filepath.Dir(q) {
				if ok, _ := filepath.Match(f, filepath.Base(q)); ok {
					return f
				}
			}
		}
	}
	return ""
}

// CheckWrite decides a file write or edit.
func (p *Policy) CheckWrite(path, cwd string) Decision {
	if path == "" {
		return Decision{Outcome: Deny, Rule: "input", Reason: "no file path given"}
	}
	clean, real, err := Resolve(path, cwd)
	if err != nil {
		return Decision{Outcome: Deny, Rule: "paths", Reason: "cannot check write target: " + err.Error()}
	}
	if hit := p.forbiddenHit(clean, real); hit != "" {
		return Decision{Outcome: Deny, Rule: "paths.forbidden", Reason: fmt.Sprintf("%s is forbidden (%s)", clean, hit)}
	}
	for _, w := range p.writable {
		if Under(clean, w) && (Under(real, realOf(w)) || Under(real, w)) {
			return Decision{Outcome: Allow, Rule: "paths.writable", Reason: fmt.Sprintf("%s is under writable %s", clean, w)}
		}
	}
	if real != clean {
		return Decision{Outcome: Deny, Rule: "paths.writable", Reason: fmt.Sprintf("%s (resolves to %s) is not under a writable path", clean, real)}
	}
	return Decision{Outcome: Deny, Rule: "paths.writable", Reason: fmt.Sprintf("%s is not under a writable path", clean)}
}

// CheckRead refuses reads of forbidden paths and allows the rest.
func (p *Policy) CheckRead(path, cwd string) Decision {
	if path == "" {
		return Decision{Outcome: Allow}
	}
	clean, real, err := Resolve(path, cwd)
	if err != nil {
		return Decision{Outcome: Deny, Rule: "paths", Reason: "cannot check path: " + err.Error()}
	}
	if hit := p.forbiddenHit(clean, real); hit != "" {
		return Decision{Outcome: Deny, Rule: "paths.forbidden", Reason: fmt.Sprintf("%s is forbidden (%s)", clean, hit)}
	}
	return Decision{Outcome: Allow}
}

// ---- decisions ----

// Decision is the result of checking one tool call.
type Decision struct {
	Outcome string `json:"outcome"`
	Rule    string `json:"rule,omitempty"`
	Reason  string `json:"reason"`
	Action  string `json:"action,omitempty"`
}

// Request is one tool call to check.
type Request struct {
	Tool    string
	Command string // Bash
	Path    string // file tools
	Cwd     string
}

var fileWriteTools = map[string]bool{"Write": true, "Edit": true, "MultiEdit": true, "NotebookEdit": true}

// Decide checks one tool call against the policy.
func (p *Policy) Decide(r Request) Decision {
	cwd := r.Cwd
	if cwd == "" {
		cwd = p.Root
	}
	switch {
	case r.Tool == "Bash":
		return p.CheckCommand(r.Command, cwd)
	case fileWriteTools[r.Tool]:
		return p.CheckWrite(r.Path, cwd)
	case p.toolAllow[r.Tool]:
		d := p.CheckRead(r.Path, cwd)
		if d.Outcome == Allow {
			d.Rule, d.Reason = "tools.allow", r.Tool+" is an allowed tool"
		}
		return d
	case p.toolAsk[r.Tool]:
		d := p.CheckRead(r.Path, cwd)
		if d.Outcome == Allow {
			d = Decision{Outcome: Ask, Rule: "tools.ask", Reason: r.Tool + " needs confirmation"}
		}
		return d
	}
	return p.fallback("tool " + r.Tool + " is not in the policy")
}

func (p *Policy) fallback(why string) Decision {
	if p.def == Ask {
		return Decision{Outcome: Ask, Rule: "default", Reason: why + " (default: ask)"}
	}
	return Decision{Outcome: Deny, Rule: "default", Reason: why + " (default: deny)"}
}
