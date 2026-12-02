package shell

import (
	"reflect"
	"strings"
	"testing"
)

func words(s *Script) [][]string {
	var out [][]string
	for _, c := range s.Commands {
		out = append(out, c.Words)
	}
	return out
}

func TestParseOK(t *testing.T) {
	tests := []struct {
		in    string
		words [][]string
		ops   []string
	}{
		{"git status", [][]string{{"git", "status"}}, []string{""}},
		{"  git   status  ", [][]string{{"git", "status"}}, []string{""}},
		{`g"i"t 'sta'tus`, [][]string{{"git", "status"}}, []string{""}},
		{`\git status`, [][]string{{"git", "status"}}, []string{""}},
		{`echo "a b" 'c d' e\ f`, [][]string{{"echo", "a b", "c d", "e f"}}, []string{""}},
		{`echo "q\"x\\y\$z\` + "`" + `" "a\b"`, [][]string{{"echo", "q\"x\\y$z`", `a\b`}}, []string{""}},
		{"echo \"a\\\nb\"", [][]string{{"echo", "ab"}}, []string{""}},
		{"echo a\\\nb", [][]string{{"echo", "ab"}}, []string{""}},
		{"echo ''", [][]string{{"echo", ""}}, []string{""}},
		{"a; b && c || d | e |& f & g", [][]string{{"a"}, {"b"}, {"c"}, {"d"}, {"e"}, {"f"}, {"g"}}, []string{";", "&&", "||", "|", "|&", "&", ""}},
		{"a\nb\n", [][]string{{"a"}, {"b"}}, []string{"\n", ""}},
		{"\n\na", [][]string{{"a"}}, []string{""}},
		{"a &&\nb", [][]string{{"a"}, {"b"}}, []string{"&&", ""}},
		{"a;", [][]string{{"a"}}, []string{""}},
		{"a &", [][]string{{"a"}}, []string{""}},
		{"git status # a comment; rm x", [][]string{{"git", "status"}}, []string{""}},
		{"echo a#b", [][]string{{"echo", "a#b"}}, []string{""}},
		{"ls ~/x ~", [][]string{{"ls", "/home/u/x", "/home/u"}}, []string{""}},
		{"echo a~b", [][]string{{"echo", "a~b"}}, []string{""}},
		{"a ~;b", [][]string{{"a", "/home/u"}, {"b"}}, []string{";", ""}},
		{"echo ✓", [][]string{{"echo", "✓"}}, []string{""}},
	}
	for _, tt := range tests {
		s, err := Parse(tt.in, "/home/u")
		if err != nil {
			t.Errorf("Parse(%q): %v", tt.in, err)
			continue
		}
		if got := words(s); !reflect.DeepEqual(got, tt.words) {
			t.Errorf("Parse(%q) words = %q, want %q", tt.in, got, tt.words)
		}
		if !reflect.DeepEqual(s.Ops, tt.ops) {
			t.Errorf("Parse(%q) ops = %q, want %q", tt.in, s.Ops, tt.ops)
		}
	}
}

func TestRedirects(t *testing.T) {
	tests := []struct {
		in     string
		want   []Redirect
		writes []bool
	}{
		{"a > f", []Redirect{{Op: ">", Target: "f"}}, []bool{true}},
		{"a >> f", []Redirect{{Op: ">>", Target: "f"}}, []bool{true}},
		{"a >| f", []Redirect{{Op: ">|", Target: "f"}}, []bool{true}},
		{"a < f", []Redirect{{Op: "<", Target: "f"}}, []bool{false}},
		{"a <> f", []Redirect{{Op: "<>", Target: "f"}}, []bool{true}},
		{"a 2>f", []Redirect{{Op: ">", FD: "2", Target: "f"}}, []bool{true}},
		{"a 2>&1", []Redirect{{Op: ">&", FD: "2", Target: "1", Dup: true}}, []bool{false}},
		{"a >&-", []Redirect{{Op: ">&", Target: "-", Dup: true}}, []bool{false}},
		{"a <&0", []Redirect{{Op: "<&", Target: "0", Dup: true}}, []bool{false}},
		{"a >&f", []Redirect{{Op: ">&", Target: "f"}}, []bool{true}},
		{"a >&''", []Redirect{{Op: ">&", Target: ""}}, []bool{true}},
		{"a &> f", []Redirect{{Op: "&>", Target: "f"}}, []bool{true}},
		{"a &>> f", []Redirect{{Op: "&>>", Target: "f"}}, []bool{true}},
		{`a "2">f`, []Redirect{{Op: ">", Target: "f"}}, []bool{true}},
		{"a x2>f", []Redirect{{Op: ">", Target: "f"}}, []bool{true}},
	}
	for _, tt := range tests {
		s, err := Parse(tt.in, "")
		if err != nil {
			t.Errorf("Parse(%q): %v", tt.in, err)
			continue
		}
		got := s.Commands[0].Redirects
		if !reflect.DeepEqual(got, tt.want) {
			t.Errorf("Parse(%q) redirects = %+v, want %+v", tt.in, got, tt.want)
			continue
		}
		for i, r := range got {
			if r.Writes() != tt.writes[i] {
				t.Errorf("Parse(%q) redirect %d Writes() = %v", tt.in, i, r.Writes())
			}
		}
	}
	s, _ := Parse(`a "2">f`, "")
	if !reflect.DeepEqual(s.Commands[0].Words, []string{"a", "2"}) {
		t.Errorf("quoted fd should stay a word: %q", s.Commands[0].Words)
	}
}

func TestAssigns(t *testing.T) {
	tests := map[string]int{
		"FOO=1 git status":      1,
		"A=1 B=2 make":          2,
		"git status FOO=1":      0,
		"A=1 cmd B=2":           1,
		"1A=2 cmd":              0,
		"GIT_SSH_COMMAND=x git": 1,
	}
	for in, want := range tests {
		s, err := Parse(in, "")
		if err != nil {
			t.Fatalf("Parse(%q): %v", in, err)
		}
		if got := s.Commands[0].Assigns; got != want {
			t.Errorf("Parse(%q).Assigns = %d, want %d", in, got, want)
		}
	}
}

func TestParseRefused(t *testing.T) {
	tests := map[string]string{
		"echo $(id)":         "expansion ($)",
		"echo $HOME":         "expansion ($)",
		"echo ${HOME}":       "expansion ($)",
		"echo $((1+1))":      "expansion ($)",
		"echo $'\\x41'":      "expansion ($)",
		"echo `id`":          "backticks",
		`echo "$(id)"`:       "inside double quotes",
		"echo \"`id`\"":      "inside double quotes",
		`echo "$HOME"`:       "inside double quotes",
		"echo 'unterminated": "unterminated single quote",
		`echo "unterminated`: "unterminated double quote",
		`echo "a\`:           "unterminated double quote",
		`echo a\`:            "trailing backslash",
		"(git status)":       "subshells",
		"git status)":        "subshells",
		"{ git status; }":    "braces",
		"echo {a,b}":         "braces",
		"ls *.go":            "glob",
		"ls a?":              "glob",
		"ls [ab]":            "glob",
		"cat <<EOF":          "here-documents",
		"cat <<<word":        "here-documents",
		"diff <(ls) x":       "process substitution",
		"tee >(cat)":         "process substitution",
		"a ;; b":             "';;'",
		"a ;& b":             "';&'",
		"; a":                "empty command",
		"a && && b":          "empty command",
		"| a":                "empty command",
		"a |":                "ends with '|'",
		"a &&":               "ends with '&&'",
		"a ||":               "ends with '||'",
		"a |&":               "ends with '|&'",
		"> f":                "redirection without a command",
		"> f; a":             "redirection without a command",
		"a >":                "has no target",
		"a > ;":              "has no target",
		"a &>":               "has no target",
		"a &> |":             "has no target",
		"a <&f":              "needs a file descriptor",
		"ls ~root":           "~user",
		"":                   "empty command",
		"   ":                "empty command",
		"# only a comment":   "empty command",
		"echo a\x00b":        "control characters",
		"echo a\rb":          "control characters",
		"echo a\x7fb":        "control characters",
		"echo a\x1bb":        "control characters",
	}
	for in, want := range tests {
		_, err := Parse(in, "/h")
		if err == nil {
			t.Errorf("Parse(%q) = nil error, want %q", in, want)
			continue
		}
		if !strings.Contains(err.Error(), want) {
			t.Errorf("Parse(%q) error = %q, want it to contain %q", in, err, want)
		}
	}
}
