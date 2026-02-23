package cmd

import (
	"bufio"
	"fmt"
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
a webhook URL, and write the settings to the configuration file.`,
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

	// Prompt for webhook URL
	fmt.Print("Enter webhook URL (leave blank to skip): ")
	reader := bufio.NewReader(cmd.InOrStdin())
	webhookURL, err := reader.ReadString('\n')
	if err != nil {
		return fmt.Errorf("reading webhook URL: %w", err)
	}
	webhookURL = strings.TrimSpace(webhookURL)

	// Persist configuration
	cfg := &config.Config{
		OS:             osName,
		PackageManager: pm.Name(),
		WebhookURL:     webhookURL,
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
