package notify

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/ryder472/security-alarm/internal/cve"
)

// httpClient is shared across all webhook senders.
var httpClient = &http.Client{Timeout: 30 * time.Second}

// jsonMarshal is a variable so tests can inject marshal errors.
var jsonMarshal = json.Marshal

// VulnInfo is the per-vulnerability entry in the generic JSON webhook payload.
type VulnInfo struct {
	PackageName    string `json:"package_name"`
	PackageVersion string `json:"package_version"`
	CVEID          string `json:"cve_id"`
	Summary        string `json:"summary"`
	FixedVersion   string `json:"fixed_version,omitempty"`
	Remediation    string `json:"remediation,omitempty"`
}

// Payload is the JSON body sent for the "generic" webhook type.
type Payload struct {
	Vulnerabilities []VulnInfo `json:"vulnerabilities"`
}

// Send delivers vulnerability data to the webhook URL using the format required
// by the specified platform. Supported types: "slack", "teams", "discord",
// "generic" (the default when type is "" or "generic").
// Returns an error for unrecognised types.
// It is a no-op when vulns is empty.
func Send(webhookType, url string, vulns []cve.Vulnerability) error {
	if len(vulns) == 0 {
		return nil
	}
	switch webhookType {
	case "slack":
		return sendSlack(url, vulns)
	case "teams":
		return sendTeams(url, vulns)
	case "discord":
		return sendDiscord(url, vulns)
	case "generic", "":
		return sendGeneric(url, vulns)
	default:
		return fmt.Errorf("unsupported webhook type %q: must be slack, teams, discord, or generic", webhookType)
	}
}

// sendGeneric POSTs a flat JSON payload containing all discovered vulnerabilities.
func sendGeneric(url string, vulns []cve.Vulnerability) error {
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
	return sendHTTP(url, Payload{Vulnerabilities: infos})
}

// sendHTTP marshals payload to JSON and POSTs it to url, returning an error
// for non-2xx responses.
func sendHTTP(url string, payload any) error {
	body, err := jsonMarshal(payload)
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
