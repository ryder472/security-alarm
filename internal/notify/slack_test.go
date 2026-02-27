package notify

import (
	"strings"
	"testing"

	"github.com/ryder472/security-alarm/internal/cve"
	"github.com/ryder472/security-alarm/internal/pkgmanager"
)

// vulnsForSlack returns two vulnerabilities to exercise all branches in
// buildSlackPayload: one with all optional fields set, one with none.
func vulnsForSlack() []cve.Vulnerability {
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
			Package: pkgmanager.Package{Name: "pkg2", Version: "3.0"},
			// Summary, FixedVersion, Remediation all empty
		},
	}
}

// TestBuildSlackPayload verifies that buildSlackPayload covers every branch
// (with/without FixedVersion, Summary, Remediation).
func TestBuildSlackPayload(t *testing.T) {
	vulns := vulnsForSlack()
	p := buildSlackPayload(vulns)

	// header + (section + divider) per vuln = 1 + 2*2 = 5 blocks
	wantBlocks := 5
	if len(p.Blocks) != wantBlocks {
		t.Fatalf("buildSlackPayload: got %d blocks, want %d", len(p.Blocks), wantBlocks)
	}

	// First block is the header.
	if p.Blocks[0].Type != "header" {
		t.Errorf("block[0] type = %q, want %q", p.Blocks[0].Type, "header")
	}
	if !strings.Contains(p.Blocks[0].Text.Text, "2 vulnerability") {
		t.Errorf("header text %q does not contain vuln count", p.Blocks[0].Text.Text)
	}

	// CVE-A section (block[1]) should have the fixed version arrow, summary, and remediation.
	sectionA := p.Blocks[1]
	if sectionA.Type != "section" {
		t.Errorf("block[1] type = %q, want section", sectionA.Type)
	}
	if !strings.Contains(sectionA.Text.Text, "→ 2.0") {
		t.Errorf("section A missing fixed-version arrow: %q", sectionA.Text.Text)
	}
	if !strings.Contains(sectionA.Text.Text, "a summary") {
		t.Errorf("section A missing summary: %q", sectionA.Text.Text)
	}
	if !strings.Contains(sectionA.Text.Text, "sudo apt-get install pkg=2.0") {
		t.Errorf("section A missing remediation: %q", sectionA.Text.Text)
	}

	// CVE-B section (block[3]) should have no arrow, no summary, no remediation.
	sectionB := p.Blocks[3]
	if strings.Contains(sectionB.Text.Text, "→") {
		t.Errorf("section B should not contain '→': %q", sectionB.Text.Text)
	}
}

// TestSendSlack_Success verifies that sendSlack dispatches correctly via HTTP.
func TestSendSlack_Success(t *testing.T) {
	srv := okServer(t)
	defer srv.Close()
	if err := sendSlack(srv.URL, vulnsForSlack()); err != nil {
		t.Fatalf("sendSlack() unexpected error: %v", err)
	}
}
