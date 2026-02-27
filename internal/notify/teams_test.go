package notify

import (
	"strings"
	"testing"

	"github.com/ryder472/security-alarm/internal/cve"
	"github.com/ryder472/security-alarm/internal/pkgmanager"
)

// vulnsForTeams returns two vulnerabilities to exercise all branches in
// buildTeamsPayload: one with FixedVersion and Remediation, one without.
func vulnsForTeams() []cve.Vulnerability {
	return []cve.Vulnerability{
		{
			ID:           "CVE-A",
			Summary:      "a summary",
			FixedVersion: "2.0",
			Remediation:  "sudo apt-get install pkg=2.0",
			Package:      pkgmanager.Package{Name: "pkg", Version: "1.0"},
		},
		{
			ID:      "CVE-B",
			Summary: "another summary",
			Package: pkgmanager.Package{Name: "pkg2", Version: "3.0"},
			// FixedVersion and Remediation both empty
		},
	}
}

// TestBuildTeamsPayload verifies that buildTeamsPayload covers every branch
// (with/without FixedVersion, with/without Remediation).
func TestBuildTeamsPayload(t *testing.T) {
	vulns := vulnsForTeams()
	p := buildTeamsPayload(vulns)

	if p.Type != "MessageCard" {
		t.Errorf("@type = %q, want MessageCard", p.Type)
	}
	if !strings.Contains(p.Summary, "2 vulnerability") {
		t.Errorf("summary %q does not contain vuln count", p.Summary)
	}
	if len(p.Sections) != 2 {
		t.Fatalf("got %d sections, want 2", len(p.Sections))
	}

	// Section for CVE-A: title should include the fixed-version arrow,
	// and facts should contain the remediation.
	secA := p.Sections[0]
	if !strings.Contains(secA.ActivityTitle, "→ 2.0") {
		t.Errorf("section A title missing fixed version: %q", secA.ActivityTitle)
	}
	if len(secA.Facts) != 1 || secA.Facts[0].Name != "Remediation" {
		t.Errorf("section A facts = %v, want one Remediation fact", secA.Facts)
	}

	// Section for CVE-B: no arrow and no facts.
	secB := p.Sections[1]
	if strings.Contains(secB.ActivityTitle, "→") {
		t.Errorf("section B title should not contain '→': %q", secB.ActivityTitle)
	}
	if len(secB.Facts) != 0 {
		t.Errorf("section B should have no facts, got %v", secB.Facts)
	}
}

// TestSendTeams_Success verifies that sendTeams dispatches correctly via HTTP.
func TestSendTeams_Success(t *testing.T) {
	srv := okServer(t)
	defer srv.Close()
	if err := sendTeams(srv.URL, vulnsForTeams()); err != nil {
		t.Fatalf("sendTeams() unexpected error: %v", err)
	}
}
