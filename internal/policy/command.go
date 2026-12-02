package policy

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/pigfox/pigfox-guard/internal/shell"
)

// interpreters run other programs or code given as arguments. They get a
// specific refusal reason; they are allowed only by an exact form.
var interpreters = map[string]bool{
	"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true, "fish": true,
	"csh": true, "tcsh": true, "eval": true, "exec": true, "source": true, ".": true,
	"env": true, "xargs": true, "sudo": true, "su": true, "doas": true, "nohup": true,
	"timeout": true, "nice": true, "time": true, "command": true, "builtin": true,
	"python": true, "python3": true, "perl": true, "ruby": true, "node": true,
	"php": true, "awk": true, "gawk": true, "busybox": true, "watch": true,
}

var harmlessTargets = map[string]bool{"/dev/null": true, "/dev/stdout": true, "/dev/stderr": true}

// CheckCommand decides a shell command line. Every simple command in it
// must be allowed on its own; the strictest outcome wins.
func (p *Policy) CheckCommand(line, cwd string) Decision {
	s, err := shell.Parse(line, p.Home)
	if err != nil {
		return Decision{Outcome: Deny, Rule: "shell", Reason: "the command cannot be checked statically: " + err.Error()}
	}
	var approval, ask *Decision
	var rules []string
	var last Decision
	for i, c := range s.Commands {
		d := p.checkSimple(c, cwd)
		if len(s.Commands) > 1 {
			d.Reason = fmt.Sprintf("part %d of %d: %s", i+1, len(s.Commands), d.Reason)
		}
		switch d.Outcome {
		case Deny:
			return d
		case Approval:
			if approval == nil {
				approval = &d
			}
		case Ask:
			if ask == nil {
				ask = &d
			}
		}
		rules = append(rules, d.Rule)
		last = d
	}
	switch {
	case approval != nil:
		return *approval
	case ask != nil:
		return *ask
	case len(s.Commands) == 1:
		return last
	}
	return Decision{Outcome: Allow, Rule: strings.Join(rules, ","), Reason: fmt.Sprintf("all %d parts are allowed", len(s.Commands))}
}

func (p *Policy) checkSimple(c shell.Command, cwd string) Decision {
	words := c.Words
	shown := showWords(words)
	if filepath.Base(words[0]) == "pigfox-guard" {
		for _, w := range words[1:] {
			if w == "approve" {
				return Decision{Outcome: Deny, Rule: "builtin.approve", Reason: "an agent cannot approve its own requests; a human runs pigfox-guard approve"}
			}
		}
	}
	for _, w := range words {
		for _, cand := range pathCandidates(w) {
			clean, real, err := Resolve(cand, cwd)
			if err != nil {
				return Decision{Outcome: Deny, Rule: "paths", Reason: "cannot check argument: " + err.Error()}
			}
			if hit := p.forbiddenHit(clean, real); hit != "" {
				return Decision{Outcome: Deny, Rule: "paths.forbidden", Reason: fmt.Sprintf("argument %q names %s, which is forbidden (%s)", w, clean, hit)}
			}
		}
	}
	for _, r := range c.Redirects {
		if r.Dup || harmlessTargets[r.Target] {
			continue
		}
		var d Decision
		if r.Writes() {
			d = p.CheckWrite(r.Target, cwd)
		} else {
			d = p.CheckRead(r.Target, cwd)
		}
		if d.Outcome != Allow {
			d.Reason = "redirection " + r.FD + r.Op + " " + r.Target + ": " + d.Reason
			return d
		}
	}
	for _, r := range p.approval {
		if p.matchWords(r, words, cwd) {
			reason := r.reason
			if reason == "" {
				reason = "this action needs a human approval"
			}
			return Decision{Outcome: Approval, Rule: r.id, Action: r.action, Reason: fmt.Sprintf("%s (%s: %s)", reason, r.action, r.form)}
		}
	}
	for _, r := range p.allow {
		if p.matchWords(r, words, cwd) {
			return Decision{Outcome: Allow, Rule: r.id, Reason: "matches allowed form: " + r.form}
		}
	}
	for _, r := range p.ask {
		if p.matchWords(r, words, cwd) {
			return Decision{Outcome: Ask, Rule: r.id, Reason: "needs confirmation: " + r.form}
		}
	}
	why := fmt.Sprintf("[%s] is not an allowed command form", shown)
	if c.Assigns > 0 {
		why += "; environment-variable prefixes (NAME=value) change how a program runs and must be part of an allowed form"
	} else if interpreters[filepath.Base(words[0])] {
		why += "; " + words[0] + " runs other programs or code, so only exact forms listed in the policy are allowed"
	}
	return p.fallback(why)
}

// showWords joins words for a message, quoting any that hold spaces or
// quotes so the reader sees the real argument boundaries.
func showWords(words []string) string {
	out := make([]string, len(words))
	for i, w := range words {
		if w == "" || strings.ContainsAny(w, " \t\n'\"") {
			w = strconv.Quote(w)
		}
		out[i] = w
	}
	return strings.Join(out, " ")
}

// pathCandidates returns the strings in a word that could name a file: the
// word itself and, for --opt=value or NAME=value, the value.
func pathCandidates(w string) []string {
	if w == "" {
		return nil
	}
	out := []string{w}
	if _, v, ok := strings.Cut(w, "="); ok && v != "" {
		out = append(out, v)
	}
	return out
}
