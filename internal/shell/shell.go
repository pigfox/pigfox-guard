// Package shell splits a POSIX-style shell command line into simple
// commands, conservatively.
//
// It understands only the parts of shell syntax that can be checked
// statically: words, single and double quotes, backslash escapes, the
// separators ; & && || | |& and newline, and file redirections. Anything
// whose meaning is only known at run time (variable and command expansion,
// globs, brace expansion, subshells, here-documents, process substitution)
// is refused with a reason instead of being guessed at.
package shell

import (
	"regexp"
	"strings"
)

// Error is a refusal to parse, with a human-readable reason.
type Error struct{ Reason string }

func (e *Error) Error() string { return e.Reason }

func fail(reason string) error { return &Error{Reason: reason} }

// Redirect is one file redirection on a simple command.
type Redirect struct {
	Op     string // ">", ">>", ">|", "<", "<>", "&>", "&>>", ">&", "<&"
	FD     string // explicit file descriptor before the operator, if any
	Target string // file name, or a descriptor for duplications
	Dup    bool   // true for descriptor duplication such as 2>&1
}

// Writes reports whether the redirection can create or change a file.
func (r Redirect) Writes() bool {
	return !r.Dup && r.Op != "<"
}

// Command is one simple command: its words after quote removal, and its
// redirections.
type Command struct {
	Words     []string
	Redirects []Redirect
	// Assigns counts the leading NAME=value words (environment prefixes).
	Assigns int
}

// Script is a parsed command line.
type Script struct {
	Commands []Command
	// Ops holds the operator after each command ("" after the last one).
	Ops []string
}

type token struct {
	op  bool
	val string
	// quoted is true when any part of a word was quoted or escaped.
	quoted bool
}

var assignRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

// Parse splits line into simple commands. home replaces a leading "~".
func Parse(line, home string) (*Script, error) {
	toks, err := lex(line, home)
	if err != nil {
		return nil, err
	}
	return group(toks)
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func lex(s, home string) ([]token, error) {
	var toks []token
	var b strings.Builder
	inWord, quoted := false, false
	flush := func() {
		if inWord {
			toks = append(toks, token{val: b.String(), quoted: quoted})
		}
		b.Reset()
		inWord, quoted = false, false
	}
	rs := []rune(s)
	n := len(rs)
	peek := func(i int) rune {
		if i < n {
			return rs[i]
		}
		return 0
	}
	for i := 0; i < n; i++ {
		c := rs[i]
		switch {
		case c < 0x20 && c != '\t' && c != '\n', c == 0x7f:
			return nil, fail("control characters are not allowed in commands")
		case c == '\\':
			if i+1 >= n {
				return nil, fail("trailing backslash")
			}
			i++
			if rs[i] == '\n' {
				continue
			}
			b.WriteRune(rs[i])
			inWord, quoted = true, true
		case c == '\'':
			j := i + 1
			for j < n && rs[j] != '\'' {
				j++
			}
			if j >= n {
				return nil, fail("unterminated single quote")
			}
			b.WriteString(string(rs[i+1 : j]))
			inWord, quoted = true, true
			i = j
		case c == '"':
			inWord, quoted = true, true
			i++
			for ; ; i++ {
				if i >= n {
					return nil, fail("unterminated double quote")
				}
				d := rs[i]
				if d == '"' {
					break
				}
				if d == '\\' && strings.ContainsRune("$`\"\\\n", peek(i+1)) {
					i++
					if rs[i] != '\n' {
						b.WriteRune(rs[i])
					}
					continue
				}
				if d == '$' || d == '`' {
					return nil, fail("expansion inside double quotes ($ or `) is not allowed; its value is only known at run time")
				}
				b.WriteRune(d)
			}
		case c == '$':
			return nil, fail("variable, arithmetic or command expansion ($) is not allowed; its value is only known at run time")
		case c == '`':
			return nil, fail("command substitution (backticks) is not allowed")
		case c == ' ' || c == '\t':
			flush()
		case c == '#' && !inWord:
			for i+1 < n && rs[i+1] != '\n' {
				i++
			}
		case c == '\n' || c == ';':
			flush()
			if c == ';' && peek(i+1) == ';' {
				return nil, fail("';;' is not allowed")
			}
			if c == ';' && peek(i+1) == '&' {
				return nil, fail("';&' is not allowed")
			}
			toks = append(toks, token{op: true, val: string(c)})
		case c == '&':
			flush()
			switch peek(i + 1) {
			case '&':
				i++
				toks = append(toks, token{op: true, val: "&&"})
			case '>':
				i++
				op := "&>"
				if peek(i+1) == '>' {
					i++
					op = "&>>"
				}
				toks = append(toks, token{op: true, val: op})
			default:
				toks = append(toks, token{op: true, val: "&"})
			}
		case c == '|':
			flush()
			switch peek(i + 1) {
			case '|':
				i++
				toks = append(toks, token{op: true, val: "||"})
			case '&':
				i++
				toks = append(toks, token{op: true, val: "|&"})
			default:
				toks = append(toks, token{op: true, val: "|"})
			}
		case c == '<' || c == '>':
			fd := ""
			if inWord && !quoted && isDigits(b.String()) {
				fd = b.String()
				b.Reset()
				inWord = false
			} else {
				flush()
			}
			next := peek(i + 1)
			var op string
			switch {
			case next == '(':
				return nil, fail("process substitution is not allowed")
			case c == '<' && next == '<':
				return nil, fail("here-documents and here-strings (<<) are not allowed")
			case c == '>' && (next == '>' || next == '|' || next == '&'):
				op = string(c) + string(next)
				i++
			case c == '<' && (next == '&' || next == '>'):
				op = string(c) + string(next)
				i++
			default:
				op = string(c)
			}
			toks = append(toks, token{op: true, val: fd + "\x00" + op})
		case c == '(' || c == ')':
			return nil, fail("subshells and parentheses are not allowed")
		case c == '{' || c == '}':
			return nil, fail("braces (grouping or brace expansion) are not allowed unquoted")
		case c == '*' || c == '?' || c == '[':
			return nil, fail("unquoted glob characters (* ? [) are not allowed; the files they match are only known at run time")
		case c == '~' && !inWord:
			next := peek(i + 1)
			if next != 0 && next != '/' && next != ' ' && next != '\t' && next != '\n' && next != ';' && next != '&' && next != '|' {
				return nil, fail("~user expansion is not allowed")
			}
			b.WriteString(home)
			inWord = true
		default:
			b.WriteRune(c)
			inWord = true
		}
	}
	flush()
	return toks, nil
}

func group(toks []token) (*Script, error) {
	s := &Script{}
	cur := Command{}
	empty := func() bool { return len(cur.Words) == 0 && len(cur.Redirects) == 0 }
	end := func(op string) error {
		if empty() {
			if op == "\n" {
				return nil
			}
			return fail("empty command before '" + op + "'")
		}
		if len(cur.Words) == 0 {
			return fail("a redirection without a command is not allowed")
		}
		s.Commands = append(s.Commands, cur)
		s.Ops = append(s.Ops, op)
		cur = Command{}
		return nil
	}
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		if !t.op {
			if len(cur.Words) == cur.Assigns && assignRe.MatchString(t.val) {
				cur.Assigns++
			}
			cur.Words = append(cur.Words, t.val)
			continue
		}
		if fd, op, ok := strings.Cut(t.val, "\x00"); ok {
			if i+1 >= len(toks) || toks[i+1].op {
				return nil, fail("redirection '" + fd + op + "' has no target")
			}
			i++
			r := Redirect{Op: op, FD: fd, Target: toks[i].val}
			if op == ">&" || op == "<&" {
				if isDigits(r.Target) || r.Target == "-" {
					r.Dup = true
				} else if op == "<&" {
					return nil, fail("'<&' needs a file descriptor")
				}
			}
			cur.Redirects = append(cur.Redirects, r)
			continue
		}
		if t.val == "&>" || t.val == "&>>" {
			if i+1 >= len(toks) || toks[i+1].op {
				return nil, fail("redirection '" + t.val + "' has no target")
			}
			i++
			cur.Redirects = append(cur.Redirects, Redirect{Op: t.val, Target: toks[i].val})
			continue
		}
		if err := end(t.val); err != nil {
			return nil, err
		}
	}
	if empty() {
		if n := len(s.Ops); n > 0 {
			last := s.Ops[n-1]
			if last == "&&" || last == "||" || last == "|" || last == "|&" {
				return nil, fail("command line ends with '" + last + "'")
			}
			s.Ops[n-1] = ""
		}
		if len(s.Commands) == 0 {
			return nil, fail("empty command")
		}
		return s, nil
	}
	if err := end(""); err != nil {
		return nil, err
	}
	return s, nil
}
