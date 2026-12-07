package policy_test

import (
	"strings"
	"testing"

	"github.com/pigfox/pigfox-guard/internal/policy"
	"github.com/pigfox/pigfox-guard/internal/policy/policytest"
)

func TestSharedTables(t *testing.T) {
	f := policytest.New(t)
	p, err := policy.Load(f.Root+"/.pigfox-guard/policy.yaml", f.Home)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range append(policytest.Commands(f), policytest.Files(f)...) {
		req := policy.Request{Tool: c.Tool, Path: c.Input, Cwd: f.Root}
		if c.Tool == "Bash" {
			req = policy.Request{Tool: c.Tool, Command: c.Input, Cwd: f.Root}
		}
		d := p.Decide(req)
		if d.Outcome != c.Outcome || !strings.Contains(d.Reason, c.Reason) {
			t.Errorf("%s %q: got %s (%s), want %s containing %q", c.Tool, c.Input, d.Outcome, d.Reason, c.Outcome, c.Reason)
		}
	}
}
