package main

import (
	"fmt"
	"os"

	"github.com/ryder472/security-alarm/cmd"
)

// osExit is a variable so tests can replace it to avoid calling os.Exit.
var osExit = os.Exit

func main() {
	if err := cmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		osExit(1)
	}
}
