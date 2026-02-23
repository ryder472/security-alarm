package pkgmanager

import "fmt"

// Package represents an installed package with its name and version.
type Package struct {
	Name    string
	Version string
}

// PackageManager is the interface implemented by all supported package managers.
type PackageManager interface {
	// Name returns the identifier of the package manager (e.g. "apt", "brew").
	Name() string
	// ListInstalled returns the list of installed packages.
	ListInstalled() ([]Package, error)
}

// Detect probes the system for a supported package manager and returns the
// first one that is available.
func Detect() (PackageManager, error) {
	if pm, err := NewApt(); err == nil {
		return pm, nil
	}
	if pm, err := NewBrew(); err == nil {
		return pm, nil
	}
	return nil, fmt.Errorf("no supported package manager found (tried apt, brew)")
}

// Get returns the package manager identified by name.
func Get(name string) (PackageManager, error) {
	switch name {
	case "apt":
		return NewApt()
	case "brew":
		return NewBrew()
	default:
		return nil, fmt.Errorf("unsupported package manager: %s", name)
	}
}
