package cmd

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/ryder472/security-alarm/internal/config"
)

// ---- detectOSFromRelease -----------------------------------------------------

// TestDetectOSFromRelease verifies parsing of various os-release file contents.
func TestDetectOSFromRelease(t *testing.T) {
	tests := []struct {
		name    string
		content string
		want    string
	}{
		{
			name:    "ubuntu",
			content: "NAME=\"Ubuntu\"\nID=ubuntu\nVERSION_ID=\"22.04\"\n",
			want:    "ubuntu",
		},
		{
			name:    "debian",
			content: "NAME=\"Debian GNU/Linux\"\nID=debian\n",
			want:    "debian",
		},
		{
			name:    "quoted ID",
			content: "ID=\"ubuntu\"\n",
			want:    "ubuntu",
		},
		{
			name:    "no ID line",
			content: "NAME=Some OS\nVERSION=1.0\n",
			want:    "linux",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := filepath.Join(t.TempDir(), "os-release")
			if err := os.WriteFile(f, []byte(tc.content), 0o644); err != nil {
				t.Fatal(err)
			}
			if got := detectOSFromRelease(f); got != tc.want {
				t.Errorf("detectOSFromRelease() = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestDetectOSFromRelease_FileNotFound verifies the fallback when the file is absent.
func TestDetectOSFromRelease_FileNotFound(t *testing.T) {
	got := detectOSFromRelease(filepath.Join(t.TempDir(), "nonexistent"))
	if got != "linux" {
		t.Errorf("detectOSFromRelease(missing) = %q, want %q", got, "linux")
	}
}

// ---- detectOS ----------------------------------------------------------------

// TestDetectOS_Linux verifies that detectOS reads os-release on Linux.
func TestDetectOS_Linux(t *testing.T) {
	orig := goos
	t.Cleanup(func() { goos = orig })
	goos = "linux"

	// The real /etc/os-release should return a non-empty string.
	got := detectOS()
	if got == "" {
		t.Error("detectOS() returned empty string on linux")
	}
}

// TestDetectOS_NonLinux verifies that detectOS returns the GOOS value directly.
func TestDetectOS_NonLinux(t *testing.T) {
	orig := goos
	t.Cleanup(func() { goos = orig })
	goos = "darwin"

	if got := detectOS(); got != "darwin" {
		t.Errorf("detectOS() = %q, want %q", got, "darwin")
	}
}

// ---- runInit -----------------------------------------------------------------

// TestRunInit_Success verifies that runInit detects the package manager, reads
// a webhook URL from stdin, defaults webhook type to "generic" when not provided
// (EOF on the type prompt), and writes the config file.
func TestRunInit_Success(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	c := &cobra.Command{}
	// Provide URL only; the type prompt will hit EOF → defaults to "generic".
	c.SetIn(strings.NewReader("https://example.com/hook\n"))
	c.SetOut(io.Discard)

	if err := runInit(c, nil); err != nil {
		t.Fatalf("runInit() unexpected error: %v", err)
	}

	// Config file must exist.
	cfgPath := filepath.Join(home, ".config", "security-alarm", "config.json")
	if _, err := os.Stat(cfgPath); err != nil {
		t.Errorf("config file not created: %v", err)
	}
}

// TestRunInit_WithWebhookType verifies that an explicit webhook type is stored.
func TestRunInit_WithWebhookType(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	c := &cobra.Command{}
	c.SetIn(strings.NewReader("https://example.com/hook\nslack\n"))
	c.SetOut(io.Discard)

	if err := runInit(c, nil); err != nil {
		t.Fatalf("runInit() unexpected error: %v", err)
	}

	cfg, err := config.Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if cfg.WebhookType != "slack" {
		t.Errorf("WebhookType = %q, want %q", cfg.WebhookType, "slack")
	}
}

// TestRunInit_TeamsWebhookType verifies that "teams" is accepted as a valid type.
func TestRunInit_TeamsWebhookType(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	c := &cobra.Command{}
	c.SetIn(strings.NewReader("https://example.com/hook\nteams\n"))
	c.SetOut(io.Discard)

	if err := runInit(c, nil); err != nil {
		t.Fatalf("runInit() unexpected error: %v", err)
	}
	cfg, err := config.Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if cfg.WebhookType != "teams" {
		t.Errorf("WebhookType = %q, want %q", cfg.WebhookType, "teams")
	}
}

// TestRunInit_DiscordWebhookType verifies that "discord" is accepted as a valid type.
func TestRunInit_DiscordWebhookType(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	c := &cobra.Command{}
	c.SetIn(strings.NewReader("https://example.com/hook\ndiscord\n"))
	c.SetOut(io.Discard)

	if err := runInit(c, nil); err != nil {
		t.Fatalf("runInit() unexpected error: %v", err)
	}
	cfg, err := config.Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if cfg.WebhookType != "discord" {
		t.Errorf("WebhookType = %q, want %q", cfg.WebhookType, "discord")
	}
}

// TestRunInit_GenericWebhookType verifies that "generic" is accepted as a valid type.
func TestRunInit_GenericWebhookType(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	c := &cobra.Command{}
	c.SetIn(strings.NewReader("https://example.com/hook\ngeneric\n"))
	c.SetOut(io.Discard)

	if err := runInit(c, nil); err != nil {
		t.Fatalf("runInit() unexpected error: %v", err)
	}
	cfg, err := config.Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if cfg.WebhookType != "generic" {
		t.Errorf("WebhookType = %q, want %q", cfg.WebhookType, "generic")
	}
}

// TestRunInit_InvalidWebhookType verifies that an unsupported type returns an error.
func TestRunInit_InvalidWebhookType(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	c := &cobra.Command{}
	c.SetIn(strings.NewReader("https://example.com/hook\ninvalid\n"))
	c.SetOut(io.Discard)

	if err := runInit(c, nil); err == nil {
		t.Fatal("runInit() expected error for invalid webhook type, got nil")
	}
}

// TestRunInit_WebhookTypeReadError verifies that a read error on the type prompt
// is returned as an error (non-EOF error).
func TestRunInit_WebhookTypeReadError(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	c := &cobra.Command{}
	// First read (URL) succeeds; second read (type) fails with a non-EOF error.
	c.SetIn(io.MultiReader(strings.NewReader("https://example.com/hook\n"), ioErrReader{}))
	c.SetOut(io.Discard)

	if err := runInit(c, nil); err == nil {
		t.Fatal("runInit() expected error from webhook type read failure, got nil")
	}
}

// TestRunInit_NoPackageManager verifies that runInit returns an error when no
// package manager is found.
func TestRunInit_NoPackageManager(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("PATH", t.TempDir()) // empty PATH – no package manager

	c := &cobra.Command{}
	c.SetIn(strings.NewReader("\n"))
	c.SetOut(io.Discard)

	if err := runInit(c, nil); err == nil {
		t.Fatal("runInit() expected error when no package manager found, got nil")
	}
}

// TestRunInit_StdinError verifies that runInit returns an error when stdin cannot
// be read (EOF without newline via an error reader).
func TestRunInit_StdinError(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	c := &cobra.Command{}
	c.SetIn(ioErrReader{})
	c.SetOut(io.Discard)

	if err := runInit(c, nil); err == nil {
		t.Fatal("runInit() expected error from stdin read failure, got nil")
	}
}

// TestRunInit_SaveError verifies that runInit returns an error when the config
// file cannot be written (a regular file blocks the directory path).
func TestRunInit_SaveError(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	// Block directory creation by placing a regular file where .config dir should be.
	if err := os.WriteFile(filepath.Join(home, ".config"), []byte("block"), 0o400); err != nil {
		t.Fatal(err)
	}

	c := &cobra.Command{}
	c.SetIn(strings.NewReader("\n"))
	c.SetOut(io.Discard)

	if err := runInit(c, nil); err == nil {
		t.Fatal("runInit() expected error when config cannot be saved, got nil")
	}
}

// ioErrReader is an io.Reader that always returns an error.
type ioErrReader struct{}

func (ioErrReader) Read(_ []byte) (int, error) {
	return 0, io.ErrUnexpectedEOF
}
