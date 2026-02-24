package cmd

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"

	"github.com/spf13/cobra"

	"github.com/ryder472/security-alarm/internal/config"
	"github.com/ryder472/security-alarm/internal/pkgmanager"
)

var initCmd = &cobra.Command{
	Use:   "init",
	Short: "Initialize the configuration file",
	Long: `Detect the operating system and installed package manager, prompt for
a webhook URL and platform, and write the settings to the configuration file.`,
	RunE: runInit,
}

// goos mirrors runtime.GOOS and is a variable so tests can override it.
var goos = runtime.GOOS

func runInit(cmd *cobra.Command, _ []string) error {
	// Detect OS
	osName := detectOS()
	fmt.Printf("Detected OS: %s\n", osName)

	// Detect package manager
	pm, err := pkgmanager.Detect()
	if err != nil {
		return fmt.Errorf("detecting package manager: %w", err)
	}
	fmt.Printf("Detected package manager: %s\n", pm.Name())

	reader := bufio.NewReader(cmd.InOrStdin())

	// Prompt for webhook URL
	fmt.Print("Enter webhook URL (leave blank to skip): ")
	webhookURL, err := reader.ReadString('\n')
	if err != nil {
		return fmt.Errorf("reading webhook URL: %w", err)
	}
	webhookURL = strings.TrimSpace(webhookURL)

	// Prompt for webhook type only when a URL was provided.
	webhookType := ""
	if webhookURL != "" {
		fmt.Print("Select webhook type (slack/teams/discord) [generic]: ")
		line, err := reader.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("reading webhook type: %w", err)
		}
		webhookType = strings.TrimSpace(strings.ToLower(line))
		if webhookType == "" {
			webhookType = "generic"
		}
		if webhookType != "slack" && webhookType != "teams" && webhookType != "discord" && webhookType != "generic" {
			return fmt.Errorf("unsupported webhook type %q: must be slack, teams, discord, or generic", webhookType)
		}
	}

	// Persist configuration
	cfg := &config.Config{
		OS:             osName,
		PackageManager: pm.Name(),
		WebhookURL:     webhookURL,
		WebhookType:    webhookType,
	}
	if err := config.Save(cfg); err != nil {
		return fmt.Errorf("saving config: %w", err)
	}

	path, _ := config.Path()
	fmt.Printf("Configuration saved to %s\n", path)
	return nil
}

// detectOS returns a lower-case OS identifier.
// On Linux it reads /etc/os-release to distinguish distributions.
func detectOS() string {
	if goos != "linux" {
		return goos
	}
	return detectOSFromRelease("/etc/os-release")
}

// detectOSFromRelease parses an os-release file and returns the lower-case ID
// value, falling back to "linux" when the file cannot be read or has no ID=.
func detectOSFromRelease(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return "linux"
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "ID=") {
			id := strings.TrimPrefix(line, "ID=")
			id = strings.Trim(id, `"`)
			return strings.ToLower(id)
		}
	}
	return "linux"
}

