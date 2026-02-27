package main

import (
	"io"
	"os"
	"testing"

	"github.com/ryder472/security-alarm/cmd"
)

// TestMain_Success verifies that main() exits without calling osExit when the
// root command succeeds (--help prints usage and returns nil).
func TestMain_Success(t *testing.T) {
	origArgs := os.Args
	t.Cleanup(func() { os.Args = origArgs })
	os.Args = []string{"security-alarm", "--help"}

	// Suppress cobra output so the test log stays clean.
	cmd.SetOutput(io.Discard, io.Discard)
	t.Cleanup(func() { cmd.SetOutput(nil, nil) })

	exitCalled := false
	orig := osExit
	t.Cleanup(func() { osExit = orig })
	osExit = func(_ int) { exitCalled = true }

	main()

	if exitCalled {
		t.Error("main() called osExit but expected no error")
	}
}

// TestMain_Error verifies that main() calls osExit(1) when the command returns
// an error (detection without a config file).
func TestMain_Error(t *testing.T) {
	origArgs := os.Args
	t.Cleanup(func() { os.Args = origArgs })
	os.Args = []string{"security-alarm", "detection"}

	t.Setenv("HOME", t.TempDir()) // no config file → detection returns error

	cmd.SetOutput(io.Discard, io.Discard)
	t.Cleanup(func() { cmd.SetOutput(nil, nil) })

	var exitCode int
	orig := osExit
	t.Cleanup(func() { osExit = orig })
	osExit = func(code int) { exitCode = code }

	main()

	if exitCode != 1 {
		t.Errorf("main() called osExit(%d), want 1", exitCode)
	}
}
