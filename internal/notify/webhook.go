package notify

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/ryder472/security-alarm/internal/cve"
)

// httpClient is a shared HTTP client with a sensible timeout so that
// webhook requests never hang indefinitely.
var httpClient = &http.Client{Timeout: 30 * time.Second}

// jsonMarshal is a variable so tests can inject marshal errors.
var jsonMarshal = json.Marshal

// VulnInfo is the per-vulnerability entry in the webhook payload.
type VulnInfo struct {
	PackageName    string `json:"package_name"`
	PackageVersion string `json:"package_version"`
	CVEID          string `json:"cve_id"`
	Summary        string `json:"summary"`
	FixedVersion   string `json:"fixed_version,omitempty"`
	Remediation    string `json:"remediation,omitempty"`
}

// Payload is the JSON body sent to the webhook URL.
type Payload struct {
	Vulnerabilities []VulnInfo `json:"vulnerabilities"`
}

// SendWebhook POSTs a JSON payload containing all discovered vulnerabilities to
// the given webhook URL. It is a no-op when vulns is empty.
func SendWebhook(url string, vulns []cve.Vulnerability) error {
	if len(vulns) == 0 {
		return nil
	}

	infos := make([]VulnInfo, len(vulns))
	for i, v := range vulns {
		infos[i] = VulnInfo{
			PackageName:    v.Package.Name,
			PackageVersion: v.Package.Version,
			CVEID:          v.ID,
			Summary:        v.Summary,
			FixedVersion:   v.FixedVersion,
			Remediation:    v.Remediation,
		}
	}

	body, err := jsonMarshal(Payload{Vulnerabilities: infos})
	if err != nil {
		return fmt.Errorf("marshaling webhook payload: %w", err)
	}

	resp, err := httpClient.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("sending webhook: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook endpoint returned HTTP %d", resp.StatusCode)
	}
	return nil
}
