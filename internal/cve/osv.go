package cve

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ryder472/security-alarm/internal/pkgmanager"
)

// OSVBatchURL is the endpoint for the OSV batch query API.
// It is a variable (not a constant) so tests can redirect to a local server.
var OSVBatchURL = "https://api.osv.dev/v1/querybatch"

// httpClient is a shared HTTP client with a sensible timeout so that
// network requests never hang indefinitely.
var httpClient = &http.Client{Timeout: 30 * time.Second}

// jsonMarshal is a variable so tests can inject marshal errors.
var jsonMarshal = json.Marshal

// osvEcosystemFor maps the OS string (stored in config) to the OSV ecosystem
// identifier used by the OSV batch query API.
//
// Supported OSV ecosystems relevant to this tool:
//   - "Debian" – packages installed via apt on Debian
//   - "Ubuntu" – packages installed via apt on Ubuntu
//
// Returns an empty string when the OS does not map to a known OSV ecosystem
// (e.g. "darwin" / brew). The caller should treat an empty ecosystem as a
// signal that CVE checking is not supported and return an empty result.
func osvEcosystemFor(os string) string {
	switch os {
	case "ubuntu":
		return "Ubuntu"
	case "debian":
		return "Debian"
	default:
		return ""
	}
}

// Vulnerability describes a single CVE/vulnerability affecting a package.
type Vulnerability struct {
	ID           string
	Summary      string
	FixedVersion string // Minimum version that fixes the vulnerability; empty if unknown.
	Remediation  string // Human-readable upgrade instruction; set by the caller.
	Package      pkgmanager.Package
}

// ---- OSV API request / response types ----------------------------------------

type osvPackage struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type osvQuery struct {
	Package osvPackage `json:"package"`
	Version string     `json:"version,omitempty"`
}

type osvBatchRequest struct {
	Queries []osvQuery `json:"queries"`
}

// osvRangeEvent is one item in a version range – either an "introduced" or
// "fixed" event.
type osvRangeEvent struct {
	Introduced string `json:"introduced,omitempty"`
	Fixed      string `json:"fixed,omitempty"`
}

// osvAffectedRange is one range entry inside an affected record.
type osvAffectedRange struct {
	Type   string          `json:"type"`
	Events []osvRangeEvent `json:"events"`
}

// osvAffected carries package-specific affected version information.
type osvAffected struct {
	Package osvPackage         `json:"package"`
	Ranges  []osvAffectedRange `json:"ranges"`
}

type osvVuln struct {
	ID       string        `json:"id"`
	Summary  string        `json:"summary"`
	Affected []osvAffected `json:"affected"`
}

type osvResult struct {
	Vulns []osvVuln `json:"vulns"`
}

type osvBatchResponse struct {
	Results []osvResult `json:"results"`
}

// ---- Public API --------------------------------------------------------------

const batchSize = 500

// Check queries the OSV API for vulnerabilities in the supplied package list.
// os is the OS identifier stored in the configuration (e.g. "ubuntu", "debian").
// Large package lists are automatically split into batches of 500.
// When the OS does not map to a supported OSV ecosystem the function returns
// an empty slice without error.
func Check(packages []pkgmanager.Package, os string) ([]Vulnerability, error) {
	if len(packages) == 0 {
		return nil, nil
	}

	ecosystem := osvEcosystemFor(os)
	if ecosystem == "" {
		// OS not supported by OSV (e.g. macOS / brew); skip silently.
		return nil, nil
	}

	var all []Vulnerability
	for i := 0; i < len(packages); i += batchSize {
		end := i + batchSize
		if end > len(packages) {
			end = len(packages)
		}
		batch := packages[i:end]
		vulns, err := queryOSV(batch, ecosystem)
		if err != nil {
			return nil, err
		}
		all = append(all, vulns...)
	}
	return all, nil
}

// Deduplicate reduces vulns to at most one entry per package name. When a
// package appears multiple times the entry with the highest FixedVersion is
// kept, since upgrading to that version resolves all lower-version CVEs for
// that package. The relative order of first occurrences is preserved.
// Note: CVE IDs and summaries from other entries for the same package are not
// retained; only the entry requiring the highest upgrade version is surfaced.
func Deduplicate(vulns []Vulnerability) []Vulnerability {
	// First pass: find the best (highest fixed version) entry per package.
	best := make(map[string]Vulnerability, len(vulns))
	for _, v := range vulns {
		if existing, ok := best[v.Package.Name]; !ok || compareVersions(v.FixedVersion, existing.FixedVersion) > 0 {
			best[v.Package.Name] = v
		}
	}
	// Second pass: emit in first-occurrence order, using the best entry.
	seen := make(map[string]bool, len(best))
	result := make([]Vulnerability, 0, len(best))
	for _, v := range vulns {
		name := v.Package.Name
		if !seen[name] {
			seen[name] = true
			result = append(result, best[name])
		}
	}
	return result
}

// queryOSV sends a single batch request for the given packages and returns
// the matching vulnerabilities.
func queryOSV(packages []pkgmanager.Package, ecosystem string) ([]Vulnerability, error) {
	queries := make([]osvQuery, len(packages))
	for i, p := range packages {
		queries[i] = osvQuery{
			Package: osvPackage{Name: p.Name, Ecosystem: ecosystem},
			Version: p.Version,
		}
	}

	body, err := jsonMarshal(osvBatchRequest{Queries: queries})
	if err != nil {
		return nil, fmt.Errorf("marshaling OSV request: %w", err)
	}

	resp, err := httpClient.Post(OSVBatchURL, "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("querying OSV API: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OSV API returned HTTP %d", resp.StatusCode)
	}

	var batchResp osvBatchResponse
	if err := json.NewDecoder(resp.Body).Decode(&batchResp); err != nil {
		return nil, fmt.Errorf("decoding OSV response: %w", err)
	}

	var vulns []Vulnerability
	for i, result := range batchResp.Results {
		if i >= len(packages) {
			break
		}
		for _, v := range result.Vulns {
			vulns = append(vulns, Vulnerability{
				ID:           v.ID,
				Summary:      v.Summary,
				FixedVersion: extractFixedVersion(v, packages[i].Name, ecosystem),
				Package:      packages[i],
			})
		}
	}
	return vulns, nil
}

// extractFixedVersion returns the first "fixed" version found for the given
// package name and ecosystem in the vulnerability's affected list.
// Returns "" when no fixed version information is available.
func extractFixedVersion(v osvVuln, pkgName, ecosystem string) string {
	for _, aff := range v.Affected {
		if !strings.EqualFold(aff.Package.Name, pkgName) {
			continue
		}
		if !strings.EqualFold(aff.Package.Ecosystem, ecosystem) {
			continue
		}
		for _, r := range aff.Ranges {
			for _, ev := range r.Events {
				if ev.Fixed != "" {
					return ev.Fixed
				}
			}
		}
	}
	return ""
}

// compareVersions compares two version strings. Returns a negative number when
// a < b, zero when a == b, and a positive number when a > b. Segments are
// separated by '.', '-', ':', or '~'; each segment is compared numerically
// when both sides consist entirely of digits, otherwise lexicographically.
// An empty string sorts below any non-empty string.
func compareVersions(a, b string) int {
	if a == b {
		return 0
	}
	if a == "" {
		return -1
	}
	if b == "" {
		return 1
	}
	aSeg := versionSegments(a)
	bSeg := versionSegments(b)
	limit := len(aSeg)
	if len(bSeg) < limit {
		limit = len(bSeg)
	}
	for i := 0; i < limit; i++ {
		if c := compareSegment(aSeg[i], bSeg[i]); c != 0 {
			return c
		}
	}
	return len(aSeg) - len(bSeg)
}

// versionSegments splits a version string at '.', '-', ':', and '~'.
func versionSegments(v string) []string {
	return strings.FieldsFunc(v, func(r rune) bool {
		return r == '.' || r == '-' || r == ':' || r == '~'
	})
}

// compareSegment compares two version segments. When both are all-digit they
// are compared as integers; otherwise they are compared lexicographically.
func compareSegment(a, b string) int {
	aNum, aErr := strconv.Atoi(a)
	bNum, bErr := strconv.Atoi(b)
	if aErr == nil && bErr == nil {
		return aNum - bNum
	}
	return strings.Compare(a, b)
}
