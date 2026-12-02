package main

import (
	"os"
	"testing"
)

func TestMain_Version(t *testing.T) {
	oldArgs, oldExit := os.Args, exit
	defer func() { os.Args, exit = oldArgs, oldExit }()
	code := -1
	exit = func(c int) { code = c }
	os.Args = []string{"pigfox-guard", "version"}
	main()
	if code != 0 {
		t.Errorf("exit code = %d", code)
	}
}
