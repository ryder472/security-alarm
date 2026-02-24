package notify

import (
	"fmt"

	"github.com/ryder472/security-alarm/internal/cve"
)

// slackTextObject is a Slack text composition object.
type slackTextObject struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// slackBlock is one element in the Slack blocks array.
type slackBlock struct {
	Type string           `json:"type"`
	Text *slackTextObject `json:"text,omitempty"`
}

// slackPayload is the JSON body for Slack incoming webhooks (Blocks Kit format).
type slackPayload struct {
	Blocks []slackBlock `json:"blocks"`
}

// sendSlack builds and sends a Slack Blocks Kit webhook notification.
func sendSlack(url string, vulns []cve.Vulnerability) error {
	return sendHTTP(url, buildSlackPayload(vulns))
}

// buildSlackPayload constructs a Slack Blocks payload from the given vulnerabilities.
func buildSlackPayload(vulns []cve.Vulnerability) slackPayload {
	blocks := []slackBlock{
		{
			Type: "header",
			Text: &slackTextObject{
				Type: "plain_text",
				Text: fmt.Sprintf("⚠️ Security Alarm: %d vulnerability(s) detected", len(vulns)),
			},
		},
	}
	for _, v := range vulns {
		text := fmt.Sprintf("*%s* — *%s* %s", v.ID, v.Package.Name, v.Package.Version)
		if v.FixedVersion != "" {
			text += fmt.Sprintf(" → %s", v.FixedVersion)
		}
		if v.Summary != "" {
			text += fmt.Sprintf("\n>%s", v.Summary)
		}
		if v.Remediation != "" {
			text += fmt.Sprintf("\n>`%s`", v.Remediation)
		}
		blocks = append(blocks,
			slackBlock{Type: "section", Text: &slackTextObject{Type: "mrkdwn", Text: text}},
			slackBlock{Type: "divider"},
		)
	}
	return slackPayload{Blocks: blocks}
}
