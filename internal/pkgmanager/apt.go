package pkgmanager

import (
	"bufio"
	"bytes"
	"fmt"
	"os/exec"
	"strings"
)

// Apt is the package manager implementation for Debian/Ubuntu systems.
type Apt struct{}

// NewApt returns an Apt instance if the apt binary is available on PATH.
func NewApt() (*Apt, error) {
	if _, err := exec.LookPath("apt"); err != nil {
		return nil, fmt.Errorf("apt not found in PATH")
	}
	return &Apt{}, nil
}

// Name returns "apt".
func (a *Apt) Name() string { return "apt" }

// ListInstalled runs `apt list --installed` and parses the output into a slice
// of Package values.
//
// apt output format (one package per line):
//
//	<name>/<suite>[,<suite>] <version> <arch> [installed[,<detail>]]
//
// Example:
//
//	bash/focal,now 5.0-6ubuntu1.1 amd64 [installed]
func (a *Apt) ListInstalled() ([]Package, error) {
	out, err := exec.Command("apt", "list", "--installed").Output()
	if err != nil {
		return nil, fmt.Errorf("running apt list: %w", err)
	}
	return parseAptOutput(out), nil
}

// parseAptOutput parses the raw bytes produced by `apt list --installed`.
func parseAptOutput(out []byte) []Package {
	var packages []Package
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		line := scanner.Text()
		// Skip the "Listing..." header line
		if strings.HasPrefix(line, "Listing...") {
			continue
		}
		// Fields: <name/suite> <version> <arch> [installed]
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		name := strings.SplitN(fields[0], "/", 2)[0]
		version := fields[1]
		packages = append(packages, Package{Name: name, Version: version})
	}
	return packages
}
