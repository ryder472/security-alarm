package cve

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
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
	ID      string
	Summary string
	Package pkgmanager.Package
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

type osvVuln struct {
	ID      string `json:"id"`
	Summary string `json:"summary"`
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
				ID:      v.ID,
				Summary: v.Summary,
				Package: packages[i],
			})
		}
	}
	return vulns, nil
}
