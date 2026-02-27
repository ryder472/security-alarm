package notify

import (
	"fmt"

	"github.com/ryder472/security-alarm/internal/cve"
)

// teamsFact is a name-value pair inside a Teams MessageCard section.
type teamsFact struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// teamsSection is one section in a Teams MessageCard.
type teamsSection struct {
	ActivityTitle string      `json:"activityTitle"`
	ActivityText  string      `json:"activityText,omitempty"`
	Facts         []teamsFact `json:"facts,omitempty"`
}

// teamsPayload is the JSON body for Microsoft Teams incoming webhooks
// using the legacy MessageCard format (still widely supported).
type teamsPayload struct {
	Type       string         `json:"@type"`
	Context    string         `json:"@context"`
	Summary    string         `json:"summary"`
	ThemeColor string         `json:"themeColor"`
	Sections   []teamsSection `json:"sections"`
}

// sendTeams builds and sends a Microsoft Teams-formatted webhook notification.
func sendTeams(url string, vulns []cve.Vulnerability) error {
	return sendHTTP(url, buildTeamsPayload(vulns))
}

// buildTeamsPayload constructs a Teams MessageCard payload from the given vulnerabilities.
func buildTeamsPayload(vulns []cve.Vulnerability) teamsPayload {
	sections := make([]teamsSection, 0, len(vulns))
	for _, v := range vulns {
		title := fmt.Sprintf("[%s] %s %s", v.ID, v.Package.Name, v.Package.Version)
		if v.FixedVersion != "" {
			title += fmt.Sprintf(" → %s", v.FixedVersion)
		}
		var facts []teamsFact
		if v.Remediation != "" {
			facts = append(facts, teamsFact{Name: "Remediation", Value: v.Remediation})
		}
		sections = append(sections, teamsSection{
			ActivityTitle: title,
			ActivityText:  v.Summary,
			Facts:         facts,
		})
	}
	return teamsPayload{
		Type:       "MessageCard",
		Context:    "http://schema.org/extensions",
		Summary:    fmt.Sprintf("Security Alarm: %d vulnerability(s) detected", len(vulns)),
		ThemeColor: "FF0000",
		Sections:   sections,
	}
}
