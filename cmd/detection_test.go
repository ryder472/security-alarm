package cmd

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"

	"github.com/ryder472/security-alarm/internal/config"
	"github.com/ryder472/security-alarm/internal/cve"
)

// ---- helpers -----------------------------------------------------------------

// writeConfig saves cfg to the config file location under the given HOME dir.
func writeConfig(t *testing.T, home string, cfg *config.Config) {
	t.Helper()
	t.Setenv("HOME", home)
	if err := config.Save(cfg); err != nil {
		t.Fatalf("writeConfig: %v", err)
	}
}

// newOSVHandler returns an HTTP handler that answers OSV batch queries with
// a single vulnerability per package when statusCode is 200.
func newOSVHandler(statusCode int, vulnID string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(statusCode)
		if statusCode != http.StatusOK {
			return
		}
		var req struct {
			Queries []json.RawMessage `json:"queries"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		type vuln struct {
			ID string `json:"id"`
		}
		type result struct {
			Vulns []vuln `json:"vulns"`
		}
		type resp struct {
			Results []result `json:"results"`
		}
		results := make([]result, len(req.Queries))
		for i := range results {
			results[i] = result{Vulns: []vuln{{ID: vulnID}}}
		}
		_ = json.NewEncoder(w).Encode(resp{Results: results})
	}
}

// withCVEServer redirects cve.OSVBatchURL to srv for the duration of the test.
func withCVEServer(t *testing.T, srv *httptest.Server) {
	t.Helper()
	orig := cve.OSVBatchURL
	t.Cleanup(func() { cve.OSVBatchURL = orig })
	cve.OSVBatchURL = srv.URL
}

// ---- runDetection ------------------------------------------------------------

// TestRunDetection_NoConfig verifies that runDetection returns an error when
// there is no configuration file.
func TestRunDetection_NoConfig(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	if err := runDetection(&cobra.Command{}, nil); err == nil {
		t.Fatal("runDetection() expected error when config is missing, got nil")
	}
}

// TestRunDetection_UnknownPackageManager verifies that runDetection returns an
// error when the config names an unsupported package manager.
func TestRunDetection_UnknownPackageManager(t *testing.T) {
	home := t.TempDir()
	writeConfig(t, home, &config.Config{OS: "ubuntu", PackageManager: "unknown"})

	if err := runDetection(&cobra.Command{}, nil); err == nil {
		t.Fatal("runDetection() expected error for unknown package manager, got nil")
	}
}

// TestRunDetection_ListInstalledFails verifies that runDetection returns an
// error when the package manager command exits non-zero.
func TestRunDetection_ListInstalledFails(t *testing.T) {
	home := t.TempDir()

	// Create a fake apt that always fails.
	dir := t.TempDir()
	script := "#!/bin/sh\nexit 1\n"
	if err := os.WriteFile(filepath.Join(dir, "apt"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fmt.Sprintf("%s:%s", dir, os.Getenv("PATH")))
	writeConfig(t, home, &config.Config{OS: "ubuntu", PackageManager: "apt"})

	if err := runDetection(&cobra.Command{}, nil); err == nil {
		t.Fatal("runDetection() expected error when apt fails, got nil")
	}
}

// TestRunDetection_CVECheckFails verifies that runDetection returns an error
// when the OSV API returns a non-200 status.
func TestRunDetection_CVECheckFails(t *testing.T) {
	home := t.TempDir()

	srv := httptest.NewServer(newOSVHandler(http.StatusInternalServerError, ""))
	defer srv.Close()
	withCVEServer(t, srv)

	// Use a fake apt that returns one package so the OSV query is actually made.
	dir := t.TempDir()
	outFile := filepath.Join(dir, "apt.out")
	_ = os.WriteFile(outFile, []byte("bash/focal 5.0 amd64 [installed]\n"), 0o644)
	script := fmt.Sprintf("#!/bin/sh\ncat %s\nexit 0\n", outFile)
	_ = os.WriteFile(filepath.Join(dir, "apt"), []byte(script), 0o755)
	t.Setenv("PATH", fmt.Sprintf("%s:%s", dir, os.Getenv("PATH")))

	writeConfig(t, home, &config.Config{OS: "ubuntu", PackageManager: "apt"})

	if err := runDetection(&cobra.Command{}, nil); err == nil {
		t.Fatal("runDetection() expected error for OSV API failure, got nil")
	}
}

// TestRunDetection_NoVulnerabilities verifies that runDetection exits cleanly
// when no vulnerabilities are found (OS is unsupported by OSV → 0 vulns).
func TestRunDetection_NoVulnerabilities(t *testing.T) {
	home := t.TempDir()
	writeConfig(t, home, &config.Config{OS: "darwin", PackageManager: "apt"})

	c := &cobra.Command{}
	c.SetOut(io.Discard)
	if err := runDetection(c, nil); err != nil {
		t.Fatalf("runDetection() unexpected error: %v", err)
	}
}

// TestRunDetection_VulnsFoundNoWebhook verifies that runDetection prints
// vulnerabilities and returns nil when no webhook URL is configured.
func TestRunDetection_VulnsFoundNoWebhook(t *testing.T) {
	home := t.TempDir()

	srv := httptest.NewServer(newOSVHandler(http.StatusOK, "CVE-2024-9999"))
	defer srv.Close()
	withCVEServer(t, srv)

	dir := t.TempDir()
	outFile := filepath.Join(dir, "apt.out")
	_ = os.WriteFile(outFile, []byte("bash/focal 5.0 amd64 [installed]\n"), 0o644)
	script := fmt.Sprintf("#!/bin/sh\ncat %s\nexit 0\n", outFile)
	_ = os.WriteFile(filepath.Join(dir, "apt"), []byte(script), 0o755)
	t.Setenv("PATH", fmt.Sprintf("%s:%s", dir, os.Getenv("PATH")))

	writeConfig(t, home, &config.Config{OS: "ubuntu", PackageManager: "apt", WebhookURL: ""})

	c := &cobra.Command{}
	c.SetOut(io.Discard)
	if err := runDetection(c, nil); err != nil {
		t.Fatalf("runDetection() unexpected error: %v", err)
	}
}

// TestRunDetection_VulnsFoundWithWebhook verifies that runDetection sends a
// webhook notification when a URL is configured and vulnerabilities are found.
func TestRunDetection_VulnsFoundWithWebhook(t *testing.T) {
	home := t.TempDir()

	osvSrv := httptest.NewServer(newOSVHandler(http.StatusOK, "CVE-2024-9999"))
	defer osvSrv.Close()
	withCVEServer(t, osvSrv)

	webhookCalled := false
	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		webhookCalled = true
		w.WriteHeader(http.StatusOK)
	}))
	defer hookSrv.Close()

	dir := t.TempDir()
	outFile := filepath.Join(dir, "apt.out")
	_ = os.WriteFile(outFile, []byte("bash/focal 5.0 amd64 [installed]\n"), 0o644)
	script := fmt.Sprintf("#!/bin/sh\ncat %s\nexit 0\n", outFile)
	_ = os.WriteFile(filepath.Join(dir, "apt"), []byte(script), 0o755)
	t.Setenv("PATH", fmt.Sprintf("%s:%s", dir, os.Getenv("PATH")))

	writeConfig(t, home, &config.Config{OS: "ubuntu", PackageManager: "apt", WebhookURL: hookSrv.URL})

	c := &cobra.Command{}
	c.SetOut(io.Discard)
	if err := runDetection(c, nil); err != nil {
		t.Fatalf("runDetection() unexpected error: %v", err)
	}
	if !webhookCalled {
		t.Error("runDetection() did not call the webhook")
	}
}

// TestRunDetection_WebhookFails verifies that runDetection returns an error
// when the webhook endpoint returns a non-2xx status.
func TestRunDetection_WebhookFails(t *testing.T) {
	home := t.TempDir()

	osvSrv := httptest.NewServer(newOSVHandler(http.StatusOK, "CVE-2024-9999"))
	defer osvSrv.Close()
	withCVEServer(t, osvSrv)

	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer hookSrv.Close()

	dir := t.TempDir()
	outFile := filepath.Join(dir, "apt.out")
	_ = os.WriteFile(outFile, []byte("bash/focal 5.0 amd64 [installed]\n"), 0o644)
	script := fmt.Sprintf("#!/bin/sh\ncat %s\nexit 0\n", outFile)
	_ = os.WriteFile(filepath.Join(dir, "apt"), []byte(script), 0o755)
	t.Setenv("PATH", fmt.Sprintf("%s:%s", dir, os.Getenv("PATH")))

	writeConfig(t, home, &config.Config{OS: "ubuntu", PackageManager: "apt", WebhookURL: hookSrv.URL})

	if err := runDetection(&cobra.Command{}, nil); err == nil {
		t.Fatal("runDetection() expected error when webhook returns 500, got nil")
	}
}

// ---- Execute -----------------------------------------------------------------

// TestExecute verifies that Execute() returns nil when run with --help.
func TestExecute(t *testing.T) {
	rootCmd.SetArgs([]string{"--help"})
	SetOutput(io.Discard, io.Discard)
	t.Cleanup(func() {
		rootCmd.SetArgs(nil)
		SetOutput(nil, nil)
	})

	if err := Execute(); err != nil {
		t.Fatalf("Execute() unexpected error: %v", err)
	}
}
