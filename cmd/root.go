package cmd

import (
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

func init() {
	rootCmd.AddCommand(initCmd)
	rootCmd.AddCommand(detectionCmd)
}
