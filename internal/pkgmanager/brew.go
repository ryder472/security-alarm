package pkgmanager

import (
	"bufio"
	"bytes"
	"fmt"
	"os/exec"
	"strings"
)

// Brew is the package manager implementation for macOS Homebrew.
type Brew struct{}

// NewBrew returns a Brew instance if the brew binary is available on PATH.
func NewBrew() (*Brew, error) {
	if _, err := exec.LookPath("brew"); err != nil {
		return nil, fmt.Errorf("brew not found in PATH")
	}
	return &Brew{}, nil
}

// Name returns "brew".
func (b *Brew) Name() string { return "brew" }

// ListInstalled runs `brew list --formula --versions` and parses the output
// into a slice of Package values.
//
// brew output format (one formula per line):
//
//	<name> <version> [<version> ...]
//
// Example:
//
//	openssl@3 3.3.0
func (b *Brew) ListInstalled() ([]Package, error) {
	out, err := exec.Command("brew", "list", "--formula", "--versions").Output()
	if err != nil {
		return nil, fmt.Errorf("running brew list: %w", err)
	}
	return parseBrewOutput(out), nil
}

// parseBrewOutput parses the raw bytes produced by
// `brew list --formula --versions`.
func parseBrewOutput(out []byte) []Package {
	var packages []Package
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		line := scanner.Text()
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		// Use the first (lowest) version listed for each formula
		packages = append(packages, Package{Name: fields[0], Version: fields[1]})
	}
	return packages
}
