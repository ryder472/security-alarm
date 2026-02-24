package notify

import (
	"fmt"

	"github.com/ryder472/security-alarm/internal/cve"
)

// discordField is one field in a Discord embed.
type discordField struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// discordEmbed is one embed object in a Discord webhook message.
type discordEmbed struct {
	Title       string         `json:"title"`
	Description string         `json:"description"`
	Color       int            `json:"color"`
	Fields      []discordField `json:"fields"`
}

// discordPayload is the JSON body for Discord incoming webhooks.
type discordPayload struct {
	Embeds []discordEmbed `json:"embeds"`
}

// sendDiscord builds and sends a Discord-formatted webhook notification.
func sendDiscord(url string, vulns []cve.Vulnerability) error {
	return sendHTTP(url, buildDiscordPayload(vulns))
}

// buildDiscordPayload constructs a Discord Embeds payload from the given vulnerabilities.
func buildDiscordPayload(vulns []cve.Vulnerability) discordPayload {
	fields := make([]discordField, 0, len(vulns))
	for _, v := range vulns {
		name := fmt.Sprintf("[%s] %s", v.ID, v.Package.Name)
		value := v.Package.Version
		if v.FixedVersion != "" {
			value += fmt.Sprintf(" → %s", v.FixedVersion)
		}
		if v.Remediation != "" {
			value += fmt.Sprintf("\nRemediation: `%s`", v.Remediation)
		}
		fields = append(fields, discordField{Name: name, Value: value})
	}
	return discordPayload{
		Embeds: []discordEmbed{
			{
				Title:       "⚠️ Security Alarm",
				Description: fmt.Sprintf("%d vulnerability(s) detected", len(vulns)),
				Color:       15158332, // 0xE74C3C – red
				Fields:      fields,
			},
		},
	}
}
