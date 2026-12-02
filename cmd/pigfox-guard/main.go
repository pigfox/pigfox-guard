// Command pigfox-guard is a policy guard, approval gate and append-only audit
// ledger for AI coding agents.
package main

import (
	"os"

	"github.com/pigfox/pigfox-guard/internal/cli"
)

var exit = os.Exit

func main() {
	exit(cli.Run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
