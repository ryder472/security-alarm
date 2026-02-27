package cmd

import (
	"io"

	"github.com/spf13/cobra"
)

var rootCmd = &cobra.Command{
	Use:   "security-alarm",
	Short: "CVE detection and notification tool for installed packages",
	Long: `security-alarm retrieves CVE information for installed packages,
detects which ones are affected by known vulnerabilities, and sends
notifications via webhook.

Supported package managers: apt (Debian/Ubuntu), brew (macOS).`,
}

// Execute is the entry point called from main.
func Execute() error {
	return rootCmd.Execute()
}

// SetOutput redirects cobra's stdout and stderr writers. Pass nil to restore
// defaults. Used by tests to suppress help/error output.
func SetOutput(out, err io.Writer) {
	rootCmd.SetOut(out)
	rootCmd.SetErr(err)
}

func init() {
	rootCmd.AddCommand(initCmd)
	rootCmd.AddCommand(detectionCmd)
}
