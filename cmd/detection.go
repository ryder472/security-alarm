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

	// Deduplicate to one entry per package (keep the highest fixed version).
	deduped := cve.Deduplicate(vulns)

	// Enrich with remediation instructions and print.
	fmt.Printf("Found %d CVE(s) affecting %d package(s):\n", len(vulns), len(deduped))
	for i := range deduped {
		deduped[i].Remediation = remediationMsg(pm.Name(), deduped[i].Package.Name, deduped[i].FixedVersion)
		if deduped[i].FixedVersion != "" {
			fmt.Printf("  [%s] %s %s → %s – %s\n",
				deduped[i].ID, deduped[i].Package.Name, deduped[i].Package.Version,
				deduped[i].FixedVersion, deduped[i].Summary)
		} else {
			fmt.Printf("  [%s] %s %s – %s\n",
				deduped[i].ID, deduped[i].Package.Name, deduped[i].Package.Version,
				deduped[i].Summary)
		}
		fmt.Printf("    Remediation: %s\n", deduped[i].Remediation)
	}

	// Send webhook notification
	if cfg.WebhookURL != "" {
		fmt.Println("Sending webhook notification...")
		if err := notify.Send(cfg.WebhookType, cfg.WebhookURL, deduped); err != nil {
			return fmt.Errorf("sending webhook: %w", err)
		}
		fmt.Println("Webhook notification sent.")
	}

	return nil
}

// remediationMsg returns a human-readable upgrade instruction for the given
// package manager, package name, and (optional) fixed version.
func remediationMsg(pmName, pkgName, fixedVersion string) string {
	switch pmName {
	case "apt":
		if fixedVersion != "" {
			return fmt.Sprintf("sudo apt-get install %s=%s", pkgName, fixedVersion)
		}
		return fmt.Sprintf("sudo apt-get upgrade %s", pkgName)
	case "brew":
		return fmt.Sprintf("brew upgrade %s", pkgName)
	default:
		if fixedVersion != "" {
			return fmt.Sprintf("upgrade %s to %s", pkgName, fixedVersion)
		}
		return fmt.Sprintf("upgrade %s", pkgName)
	}
}
