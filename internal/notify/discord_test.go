package notify

import (
	"strings"
	"testing"

	"github.com/ryder472/security-alarm/internal/cve"
	"github.com/ryder472/security-alarm/internal/pkgmanager"
)

// vulnsForDiscord returns two vulnerabilities to exercise all branches in
// buildDiscordPayload: one with FixedVersion and Remediation, one without.
func vulnsForDiscord() []cve.Vulnerability {
	return []cve.Vulnerability{
		{
			ID:           "CVE-A",
			FixedVersion: "2.0",
			Remediation:  "sudo apt-get install pkg=2.0",
			Package:      pkgmanager.Package{Name: "pkg", Version: "1.0"},
		},
		{
			ID:      "CVE-B",
			Package: pkgmanager.Package{Name: "pkg2", Version: "3.0"},
			// FixedVersion and Remediation both empty
		},
	}
}

// TestBuildDiscordPayload verifies that buildDiscordPayload covers every branch
// (with/without FixedVersion and Remediation).
func TestBuildDiscordPayload(t *testing.T) {
	vulns := vulnsForDiscord()
	p := buildDiscordPayload(vulns)

	if len(p.Embeds) != 1 {
		t.Fatalf("got %d embeds, want 1", len(p.Embeds))
	}
	embed := p.Embeds[0]
	if !strings.Contains(embed.Description, "2 vulnerability") {
		t.Errorf("embed description %q does not contain vuln count", embed.Description)
	}
	if len(embed.Fields) != 2 {
		t.Fatalf("got %d fields, want 2", len(embed.Fields))
	}

	// Field for CVE-A: value should include the arrow and remediation.
	fieldA := embed.Fields[0]
	if !strings.Contains(fieldA.Value, "→ 2.0") {
		t.Errorf("field A value missing fixed-version arrow: %q", fieldA.Value)
	}
	if !strings.Contains(fieldA.Value, "sudo apt-get install pkg=2.0") {
		t.Errorf("field A value missing remediation: %q", fieldA.Value)
	}

	// Field for CVE-B: value should NOT include an arrow or remediation.
	fieldB := embed.Fields[1]
	if strings.Contains(fieldB.Value, "→") {
		t.Errorf("field B value should not contain '→': %q", fieldB.Value)
	}
	if strings.Contains(fieldB.Value, "Remediation") {
		t.Errorf("field B value should not contain 'Remediation': %q", fieldB.Value)
	}
}

// TestSendDiscord_Success verifies that sendDiscord dispatches correctly via HTTP.
func TestSendDiscord_Success(t *testing.T) {
	srv := okServer(t)
	defer srv.Close()
	if err := sendDiscord(srv.URL, vulnsForDiscord()); err != nil {
		t.Fatalf("sendDiscord() unexpected error: %v", err)
	}
}
