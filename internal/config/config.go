package config

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// Config holds the persisted settings for security-alarm.
type Config struct {
	OS             string `json:"os"`
	PackageManager string `json:"package_manager"`
	WebhookURL     string `json:"webhook_url"`
	WebhookType    string `json:"webhook_type,omitempty"`
}

// userHomeDir is a variable so tests can replace os.UserHomeDir.
var userHomeDir = os.UserHomeDir

// jsonMarshalIndent is a variable so tests can inject errors.
var jsonMarshalIndent = json.MarshalIndent

// Path returns the absolute path to the configuration file.
func Path() (string, error) {
	home, err := userHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "security-alarm", "config.json"), nil
}

// Load reads the configuration from the settings file.
func Load() (*Config, error) {
	path, err := Path()
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Save writes the configuration to the settings file, creating directories as needed.
func Save(cfg *Config) error {
	path, err := Path()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	data, err := jsonMarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}
