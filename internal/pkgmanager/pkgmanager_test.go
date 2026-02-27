package pkgmanager

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// ---- helpers -----------------------------------------------------------------

// makeFakeCmd creates a script named `name` inside a fresh temp directory.
// When executed, the script writes `output` to stdout and exits with `exitCode`.
// It returns the directory path so callers can prepend it to PATH.
func makeFakeCmd(t *testing.T, name string, output []byte, exitCode int) string {
	t.Helper()
	dir := t.TempDir()

	// Write the expected output to a data file so the script can cat it.
	dataFile := filepath.Join(dir, name+".out")
	if err := os.WriteFile(dataFile, output, 0o644); err != nil {
		t.Fatal(err)
	}
	script := fmt.Sprintf("#!/bin/sh\ncat %s\nexit %d\n", dataFile, exitCode)
	if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

// prependPATH prepends dir to the current PATH for the duration of the test.
func prependPATH(t *testing.T, dir string) {
	t.Helper()
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
}

// emptyPATH sets PATH to a directory that contains no binaries.
func emptyPATH(t *testing.T) {
	t.Helper()
	t.Setenv("PATH", t.TempDir())
}

// ---- parseAptOutput ----------------------------------------------------------

func TestParseAptOutput(t *testing.T) {
	input := []byte(`Listing... Done
bash/focal,now 5.0-6ubuntu1.1 amd64 [installed]
curl/focal-updates,focal-security,now 7.68.0-1ubuntu2.22 amd64 [installed,automatic]
libssl1.1/focal-updates,focal-security,now 1.1.1f-1ubuntu2.22 amd64 [installed,automatic]
`)
	got := parseAptOutput(input)
	want := []Package{
		{Name: "bash", Version: "5.0-6ubuntu1.1"},
		{Name: "curl", Version: "7.68.0-1ubuntu2.22"},
		{Name: "libssl1.1", Version: "1.1.1f-1ubuntu2.22"},
	}
	if len(got) != len(want) {
		t.Fatalf("parseAptOutput: got %d packages, want %d", len(got), len(want))
	}
	for i, pkg := range got {
		if pkg != want[i] {
			t.Errorf("parseAptOutput[%d]: got %+v, want %+v", i, pkg, want[i])
		}
	}
}

// TestParseAptOutput_SkipsShortLines verifies that lines with fewer than two
// fields (e.g. blank lines) are ignored.
func TestParseAptOutput_SkipsShortLines(t *testing.T) {
	input := []byte("bash/focal,now 5.0-6ubuntu1.1 amd64 [installed]\nonlyonefield\n")
	got := parseAptOutput(input)
	if len(got) != 1 {
		t.Fatalf("parseAptOutput: got %d packages, want 1", len(got))
	}
}

// ---- parseBrewOutput ---------------------------------------------------------

func TestParseBrewOutput(t *testing.T) {
	input := []byte(`openssl@3 3.3.0
curl 8.7.1
git 2.45.0
`)
	got := parseBrewOutput(input)
	want := []Package{
		{Name: "openssl@3", Version: "3.3.0"},
		{Name: "curl", Version: "8.7.1"},
		{Name: "git", Version: "2.45.0"},
	}
	if len(got) != len(want) {
		t.Fatalf("parseBrewOutput: got %d packages, want %d", len(got), len(want))
	}
	for i, pkg := range got {
		if pkg != want[i] {
			t.Errorf("parseBrewOutput[%d]: got %+v, want %+v", i, pkg, want[i])
		}
	}
}

// TestParseBrewOutput_SkipsShortLines verifies that lines with fewer than two
// fields are ignored.
func TestParseBrewOutput_SkipsShortLines(t *testing.T) {
	input := []byte("openssl@3 3.3.0\nonlyonefield\n")
	got := parseBrewOutput(input)
	if len(got) != 1 {
		t.Fatalf("parseBrewOutput: got %d packages, want 1", len(got))
	}
}

// ---- Apt ---------------------------------------------------------------------

func TestNewApt_Found(t *testing.T) {
	// apt is available in this environment
	apt, err := NewApt()
	if err != nil {
		t.Fatalf("NewApt() unexpected error: %v", err)
	}
	if apt.Name() != "apt" {
		t.Errorf("Apt.Name() = %q, want %q", apt.Name(), "apt")
	}
}

func TestNewApt_NotFound(t *testing.T) {
	emptyPATH(t)
	if _, err := NewApt(); err == nil {
		t.Fatal("NewApt() expected error when apt is not in PATH, got nil")
	}
}

func TestApt_ListInstalled_Success(t *testing.T) {
	output := []byte("Listing... Done\nbash/focal,now 5.0-6ubuntu1.1 amd64 [installed]\n")
	dir := makeFakeCmd(t, "apt", output, 0)
	prependPATH(t, dir)

	apt, err := NewApt()
	if err != nil {
		t.Fatalf("NewApt() unexpected error: %v", err)
	}
	pkgs, err := apt.ListInstalled()
	if err != nil {
		t.Fatalf("ListInstalled() unexpected error: %v", err)
	}
	if len(pkgs) != 1 || pkgs[0].Name != "bash" {
		t.Errorf("ListInstalled() = %v, want [{bash 5.0-6ubuntu1.1}]", pkgs)
	}
}

func TestApt_ListInstalled_CommandFails(t *testing.T) {
	dir := makeFakeCmd(t, "apt", nil, 1)
	prependPATH(t, dir)

	apt, err := NewApt()
	if err != nil {
		t.Fatalf("NewApt() unexpected error: %v", err)
	}
	if _, err := apt.ListInstalled(); err == nil {
		t.Fatal("ListInstalled() expected error when apt exits non-zero, got nil")
	}
}

// ---- Brew --------------------------------------------------------------------

func TestNewBrew_NotFound(t *testing.T) {
	emptyPATH(t)
	if _, err := NewBrew(); err == nil {
		t.Fatal("NewBrew() expected error when brew is not in PATH, got nil")
	}
}

func TestNewBrew_Found(t *testing.T) {
	dir := makeFakeCmd(t, "brew", []byte("openssl@3 3.3.0\n"), 0)
	prependPATH(t, dir)

	brew, err := NewBrew()
	if err != nil {
		t.Fatalf("NewBrew() unexpected error: %v", err)
	}
	if brew.Name() != "brew" {
		t.Errorf("Brew.Name() = %q, want %q", brew.Name(), "brew")
	}
}

func TestBrew_ListInstalled_Success(t *testing.T) {
	output := []byte("openssl@3 3.3.0\ncurl 8.7.1\n")
	dir := makeFakeCmd(t, "brew", output, 0)
	prependPATH(t, dir)

	brew, err := NewBrew()
	if err != nil {
		t.Fatalf("NewBrew() unexpected error: %v", err)
	}
	pkgs, err := brew.ListInstalled()
	if err != nil {
		t.Fatalf("ListInstalled() unexpected error: %v", err)
	}
	if len(pkgs) != 2 {
		t.Fatalf("ListInstalled() returned %d packages, want 2", len(pkgs))
	}
}

func TestBrew_ListInstalled_CommandFails(t *testing.T) {
	dir := makeFakeCmd(t, "brew", nil, 1)
	prependPATH(t, dir)

	brew, err := NewBrew()
	if err != nil {
		t.Fatalf("NewBrew() unexpected error: %v", err)
	}
	if _, err := brew.ListInstalled(); err == nil {
		t.Fatal("ListInstalled() expected error when brew exits non-zero, got nil")
	}
}

// ---- Detect ------------------------------------------------------------------

func TestDetect_FindsApt(t *testing.T) {
	// apt is available; Detect should return it first.
	pm, err := Detect()
	if err != nil {
		t.Fatalf("Detect() unexpected error: %v", err)
	}
	if pm.Name() != "apt" {
		t.Errorf("Detect() name = %q, want %q", pm.Name(), "apt")
	}
}

func TestDetect_NoneAvailable(t *testing.T) {
	emptyPATH(t)
	if _, err := Detect(); err == nil {
		t.Fatal("Detect() expected error when no package manager is available, got nil")
	}
}

func TestDetect_FindsBrew(t *testing.T) {
	// Hide the real apt and expose only a fake brew so Detect() falls back to brew.
	dir := makeFakeCmd(t, "brew", []byte("openssl@3 3.3.0\n"), 0)
	t.Setenv("PATH", dir) // only fake brew is in PATH; apt is not

	pm, err := Detect()
	if err != nil {
		t.Fatalf("Detect() unexpected error: %v", err)
	}
	if pm.Name() != "brew" {
		t.Errorf("Detect() name = %q, want %q", pm.Name(), "brew")
	}
}

// ---- Get ---------------------------------------------------------------------

func TestGet_Apt(t *testing.T) {
	pm, err := Get("apt")
	if err != nil {
		t.Fatalf("Get(\"apt\") unexpected error: %v", err)
	}
	if pm.Name() != "apt" {
		t.Errorf("Get(\"apt\") name = %q, want %q", pm.Name(), "apt")
	}
}

func TestGet_Brew_NotFound(t *testing.T) {
	emptyPATH(t)
	if _, err := Get("brew"); err == nil {
		t.Fatal("Get(\"brew\") expected error when brew is not in PATH, got nil")
	}
}

func TestGet_Unknown(t *testing.T) {
	if _, err := Get("unknown"); err == nil {
		t.Fatal("Get(\"unknown\") expected error for unsupported manager, got nil")
	}
}

