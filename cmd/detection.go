package cmd

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/ryder472/security-alarm/internal/config"
	"github.com/ryder472/security-alarm/internal/cve"
	"github.com/ryder472/security-alarm/internal/notify"
	"github.com/ryder472/security-alarm/internal/pkgmanager"
)

var detectionCmd = &cobra.Command{
	Use:   "detection",
	Short: "Detect CVE vulnerabilities in installed packages",
	Long: `Read the configuration file written by init, list all installed
packages via the configured package manager, query the OSV API for known
vulnerabilities, and send a webhook notification when any are found.`,
	RunE: runDetection,
}

func runDetection(_ *cobra.Command, _ []string) error {
	// Load configuration
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("loading config (run 'security-alarm init' first): %w", err)
	}

	// Resolve the configured package manager
	pm, err := pkgmanager.Get(cfg.PackageManager)
	if err != nil {
		return fmt.Errorf("getting package manager %q: %w", cfg.PackageManager, err)
	}

	// List installed packages
	fmt.Printf("Listing installed packages via %s...\n", pm.Name())
	packages, err := pm.ListInstalled()
	if err != nil {
		return fmt.Errorf("listing installed packages: %w", err)
	}
	fmt.Printf("Found %d installed package(s)\n", len(packages))

	// Query OSV for CVEs
	fmt.Println("Checking for CVEs via OSV API...")
	vulns, err := cve.Check(packages, cfg.OS)
	if err != nil {
		return fmt.Errorf("checking CVEs: %w", err)
	}

	if len(vulns) == 0 {
		fmt.Println("No vulnerabilities found.")
		return nil
	}

	fmt.Printf("Found %d vulnerability/-ies:\n", len(vulns))
	for _, v := range vulns {
		fmt.Printf("  [%s] %s %s – %s\n", v.ID, v.Package.Name, v.Package.Version, v.Summary)
	}

	// Send webhook notification
	if cfg.WebhookURL != "" {
		fmt.Println("Sending webhook notification...")
		if err := notify.SendWebhook(cfg.WebhookURL, vulns); err != nil {
			return fmt.Errorf("sending webhook: %w", err)
		}
		fmt.Println("Webhook notification sent.")
	}

	return nil
}
