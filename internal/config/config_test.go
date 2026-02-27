package config

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestPath verifies that Path() constructs the correct path under $HOME.
func TestPath(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	got, err := Path()
	if err != nil {
		t.Fatalf("Path() unexpected error: %v", err)
	}
	want := filepath.Join(home, ".config", "security-alarm", "config.json")
	if got != want {
		t.Errorf("Path() = %q, want %q", got, want)
	}
}

// TestPath_UserHomeDirError verifies that Path() propagates a UserHomeDir error.
func TestPath_UserHomeDirError(t *testing.T) {
	orig := userHomeDir
	t.Cleanup(func() { userHomeDir = orig })
	userHomeDir = func() (string, error) { return "", errors.New("no home directory") }

	if _, err := Path(); err == nil {
		t.Fatal("Path() expected error when UserHomeDir fails, got nil")
	}
}

// TestSave_Load verifies that a saved configuration can be loaded back unchanged.
func TestSave_Load(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	want := &Config{
		OS:             "ubuntu",
		PackageManager: "apt",
		WebhookURL:     "https://example.com/hook",
	}

	if err := Save(want); err != nil {
		t.Fatalf("Save() unexpected error: %v", err)
	}

	got, err := Load()
	if err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}
	if *got != *want {
		t.Errorf("Load() = %+v, want %+v", *got, *want)
	}
}

// TestSave_CreatesDirectories verifies that Save() creates parent directories.
func TestSave_CreatesDirectories(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	if err := Save(&Config{OS: "ubuntu", PackageManager: "apt"}); err != nil {
		t.Fatalf("Save() unexpected error: %v", err)
	}

	path, _ := Path()
	if _, err := os.Stat(path); err != nil {
		t.Errorf("config file not created at %s: %v", path, err)
	}
}

// TestSave_FileMode verifies that the config file is written with mode 0600.
func TestSave_FileMode(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	if err := Save(&Config{OS: "ubuntu", PackageManager: "apt"}); err != nil {
		t.Fatalf("Save() unexpected error: %v", err)
	}

	path, _ := Path()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat() error: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("file mode = %o, want 0600", info.Mode().Perm())
	}
}

// TestSave_MkdirAllFails verifies that Save() returns an error when the directory
// cannot be created (a regular file blocks the path).
func TestSave_MkdirAllFails(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	// Place a regular file where .config should be created as a directory.
	configPath := filepath.Join(home, ".config")
	if err := os.WriteFile(configPath, []byte("block"), 0o400); err != nil {
		t.Fatal(err)
	}

	if err := Save(&Config{OS: "ubuntu"}); err == nil {
		t.Fatal("Save() expected error when MkdirAll fails, got nil")
	}
}

// TestSave_MarshalError verifies that Save() propagates a JSON marshal error.
func TestSave_MarshalError(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	orig := jsonMarshalIndent
	t.Cleanup(func() { jsonMarshalIndent = orig })
	jsonMarshalIndent = func(_ any, _, _ string) ([]byte, error) {
		return nil, errors.New("marshal error")
	}

	if err := Save(&Config{OS: "ubuntu"}); err == nil {
		t.Fatal("Save() expected error when Marshal fails, got nil")
	}
}

// TestSave_PathError verifies that Save() propagates a Path() error.
func TestSave_PathError(t *testing.T) {
	orig := userHomeDir
	t.Cleanup(func() { userHomeDir = orig })
	userHomeDir = func() (string, error) { return "", errors.New("no home") }

	if err := Save(&Config{OS: "ubuntu"}); err == nil {
		t.Fatal("Save() expected error when Path() fails, got nil")
	}
}

// TestLoad_FileNotFound verifies that Load() returns an error when there is no
// config file.
func TestLoad_FileNotFound(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	if _, err := Load(); err == nil {
		t.Fatal("Load() expected error for missing file, got nil")
	}
}

// TestLoad_InvalidJSON verifies that Load() returns an error for malformed JSON.
func TestLoad_InvalidJSON(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	path, _ := Path()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("not valid json"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := Load(); err == nil {
		t.Fatal("Load() expected error for invalid JSON, got nil")
	}
}

// TestLoad_PathError verifies that Load() propagates a Path() error.
func TestLoad_PathError(t *testing.T) {
	orig := userHomeDir
	t.Cleanup(func() { userHomeDir = orig })
	userHomeDir = func() (string, error) { return "", errors.New("no home") }

	if _, err := Load(); err == nil {
		t.Fatal("Load() expected error when Path() fails, got nil")
	}
}
