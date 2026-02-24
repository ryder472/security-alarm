package cve

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ryder472/security-alarm/internal/pkgmanager"
)

// ---- helpers -----------------------------------------------------------------

// newOSVServer creates a test HTTP server that returns a canned OSV batch
// response where every queried package has exactly the provided vulnerabilities.
func newOSVServer(t *testing.T, statusCode int, vulns []osvVuln) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req osvBatchRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		w.WriteHeader(statusCode)
		if statusCode != http.StatusOK {
			return
		}
		results := make([]osvResult, len(req.Queries))
		for i := range results {
			results[i] = osvResult{Vulns: vulns}
		}
		_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: results})
	}))
}

// withOSVServer redirects OSVBatchURL to srv for the duration of the test.
func withOSVServer(t *testing.T, srv *httptest.Server) {
	t.Helper()
	orig := OSVBatchURL
	t.Cleanup(func() { OSVBatchURL = orig })
	OSVBatchURL = srv.URL
}

// ---- osvEcosystemFor ---------------------------------------------------------

func TestOSVEcosystemFor(t *testing.T) {
	tests := []struct {
		os   string
		want string
	}{
		{os: "ubuntu", want: "Ubuntu"},
		{os: "debian", want: "Debian"},
		{os: "darwin", want: ""},
		{os: "windows", want: ""},
		{os: "", want: ""},
	}
	for _, tc := range tests {
		t.Run(tc.os, func(t *testing.T) {
			if got := osvEcosystemFor(tc.os); got != tc.want {
				t.Errorf("osvEcosystemFor(%q) = %q, want %q", tc.os, got, tc.want)
			}
		})
	}
}

// ---- extractFixedVersion -----------------------------------------------------

func TestExtractFixedVersion(t *testing.T) {
	makeVuln := func(pkgName, ecosystem, fixed string) osvVuln {
		return osvVuln{
			ID:      "CVE-test",
			Summary: "test",
			Affected: []osvAffected{
				{
					Package: osvPackage{Name: pkgName, Ecosystem: ecosystem},
					Ranges: []osvAffectedRange{
						{
							Type: "ECOSYSTEM",
							Events: []osvRangeEvent{
								{Introduced: "0"},
								{Fixed: fixed},
							},
						},
					},
				},
			},
		}
	}

	tests := []struct {
		name      string
		vuln      osvVuln
		pkgName   string
		ecosystem string
		want      string
	}{
		{
			name:      "matching package and ecosystem",
			vuln:      makeVuln("openssl", "Ubuntu", "1.1.1g"),
			pkgName:   "openssl",
			ecosystem: "Ubuntu",
			want:      "1.1.1g",
		},
		{
			name:      "case-insensitive match",
			vuln:      makeVuln("OpenSSL", "ubuntu", "1.1.1g"),
			pkgName:   "openssl",
			ecosystem: "Ubuntu",
			want:      "1.1.1g",
		},
		{
			name:      "wrong package name",
			vuln:      makeVuln("curl", "Ubuntu", "7.1"),
			pkgName:   "openssl",
			ecosystem: "Ubuntu",
			want:      "",
		},
		{
			name:      "wrong ecosystem",
			vuln:      makeVuln("openssl", "Debian", "1.1.1g"),
			pkgName:   "openssl",
			ecosystem: "Ubuntu",
			want:      "",
		},
		{
			name:      "no affected entries",
			vuln:      osvVuln{ID: "CVE-test"},
			pkgName:   "openssl",
			ecosystem: "Ubuntu",
			want:      "",
		},
		{
			name: "no fixed event",
			vuln: osvVuln{
				Affected: []osvAffected{
					{
						Package: osvPackage{Name: "openssl", Ecosystem: "Ubuntu"},
						Ranges: []osvAffectedRange{
							{Type: "ECOSYSTEM", Events: []osvRangeEvent{{Introduced: "0"}}},
						},
					},
				},
			},
			pkgName:   "openssl",
			ecosystem: "Ubuntu",
			want:      "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := extractFixedVersion(tc.vuln, tc.pkgName, tc.ecosystem); got != tc.want {
				t.Errorf("extractFixedVersion() = %q, want %q", got, tc.want)
			}
		})
	}
}

// ---- compareVersions ---------------------------------------------------------

func TestCompareVersions(t *testing.T) {
	tests := []struct {
		a, b string
		sign int // -1, 0, or 1 (we test sign of result, not exact value)
	}{
		{a: "1.0", b: "1.0", sign: 0},
		{a: "", b: "1.0", sign: -1},
		{a: "1.0", b: "", sign: 1},
		{a: "", b: "", sign: 0},
		{a: "1.1.1f", b: "1.1.1g", sign: -1},
		{a: "1.1.1g", b: "1.1.1f", sign: 1},
		{a: "1.1.1f-1ubuntu2.22", b: "1.1.1f-1ubuntu2.23", sign: -1},
		{a: "1.1.1f-1ubuntu2.23", b: "1.1.1f-1ubuntu2.22", sign: 1},
		{a: "2.0", b: "10.0", sign: -1},   // numeric comparison (2 < 10)
		{a: "10.0", b: "2.0", sign: 1},    // numeric comparison (10 > 2)
		{a: "1.0.0", b: "1.0", sign: 1},   // more segments → greater
		{a: "1.0", b: "1.0.0", sign: -1},  // fewer segments → lesser
	}
	sign := func(n int) int {
		if n < 0 {
			return -1
		}
		if n > 0 {
			return 1
		}
		return 0
	}
	for _, tc := range tests {
		t.Run(fmt.Sprintf("%q_vs_%q", tc.a, tc.b), func(t *testing.T) {
			if got := sign(compareVersions(tc.a, tc.b)); got != tc.sign {
				t.Errorf("compareVersions(%q, %q) sign = %d, want %d", tc.a, tc.b, got, tc.sign)
			}
		})
	}
}

// ---- versionSegments ---------------------------------------------------------

func TestVersionSegments(t *testing.T) {
	got := versionSegments("1.2-3:4~5")
	want := []string{"1", "2", "3", "4", "5"}
	if len(got) != len(want) {
		t.Fatalf("versionSegments: got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("versionSegments[%d]: got %q, want %q", i, got[i], want[i])
		}
	}
}

// ---- compareSegment ----------------------------------------------------------

func TestCompareSegment(t *testing.T) {
	tests := []struct {
		a, b string
		sign int
	}{
		{a: "1", b: "2", sign: -1},   // both numeric, a < b
		{a: "2", b: "1", sign: 1},    // both numeric, a > b
		{a: "5", b: "5", sign: 0},    // both numeric, equal
		{a: "alpha", b: "beta", sign: -1}, // both non-numeric
		{a: "beta", b: "alpha", sign: 1},  // both non-numeric, a > b
		{a: "1a", b: "2", sign: -1},  // mixed: "1a" not numeric → string compare
	}
	sign := func(n int) int {
		if n < 0 {
			return -1
		}
		if n > 0 {
			return 1
		}
		return 0
	}
	for _, tc := range tests {
		t.Run(fmt.Sprintf("%q_vs_%q", tc.a, tc.b), func(t *testing.T) {
			if got := sign(compareSegment(tc.a, tc.b)); got != tc.sign {
				t.Errorf("compareSegment(%q, %q) sign = %d, want %d", tc.a, tc.b, got, tc.sign)
			}
		})
	}
}

// ---- Deduplicate -------------------------------------------------------------

func TestDeduplicate_Empty(t *testing.T) {
	if got := Deduplicate(nil); len(got) != 0 {
		t.Errorf("Deduplicate(nil) = %v, want empty", got)
	}
}

func TestDeduplicate_Single(t *testing.T) {
	v := Vulnerability{ID: "CVE-1", FixedVersion: "1.0", Package: pkgmanager.Package{Name: "pkg"}}
	got := Deduplicate([]Vulnerability{v})
	if len(got) != 1 || got[0].ID != "CVE-1" {
		t.Errorf("Deduplicate(single) = %v, want single entry with CVE-1", got)
	}
}

func TestDeduplicate_KeepsHighestFixedVersion(t *testing.T) {
	// Two CVEs for the same package; the second has a higher fixed version.
	pkg := pkgmanager.Package{Name: "openssl", Version: "1.1.1f"}
	low := Vulnerability{ID: "CVE-A", FixedVersion: "1.1.1g", Package: pkg}
	high := Vulnerability{ID: "CVE-B", FixedVersion: "1.1.1h", Package: pkg}

	got := Deduplicate([]Vulnerability{low, high})

	if len(got) != 1 {
		t.Fatalf("Deduplicate: got %d entries, want 1", len(got))
	}
	if got[0].ID != "CVE-B" || got[0].FixedVersion != "1.1.1h" {
		t.Errorf("Deduplicate: got %+v, want CVE-B with 1.1.1h", got[0])
	}
}

func TestDeduplicate_PreservesOrderOfFirstOccurrence(t *testing.T) {
	// Three entries: A (low), B, A (high) → result order should be A, B.
	pkgA := pkgmanager.Package{Name: "a"}
	pkgB := pkgmanager.Package{Name: "b"}
	entries := []Vulnerability{
		{ID: "CVE-A1", FixedVersion: "1.0", Package: pkgA},
		{ID: "CVE-B1", FixedVersion: "2.0", Package: pkgB},
		{ID: "CVE-A2", FixedVersion: "1.1", Package: pkgA},
	}

	got := Deduplicate(entries)

	if len(got) != 2 {
		t.Fatalf("Deduplicate: got %d entries, want 2", len(got))
	}
	if got[0].Package.Name != "a" || got[0].FixedVersion != "1.1" {
		t.Errorf("Deduplicate[0]: got %+v, want a with FixedVersion=1.1", got[0])
	}
	if got[1].Package.Name != "b" {
		t.Errorf("Deduplicate[1]: got %+v, want b", got[1])
	}
}

func TestDeduplicate_EmptyFixedVersionSortsLow(t *testing.T) {
	// Entry without a fixed version should lose to one with a fixed version.
	pkg := pkgmanager.Package{Name: "curl"}
	noFix := Vulnerability{ID: "CVE-X", FixedVersion: "", Package: pkg}
	withFix := Vulnerability{ID: "CVE-Y", FixedVersion: "8.0", Package: pkg}

	got := Deduplicate([]Vulnerability{noFix, withFix})

	if len(got) != 1 || got[0].FixedVersion != "8.0" {
		t.Errorf("Deduplicate: got %+v, want entry with FixedVersion=8.0", got)
	}
}

// ---- Check -------------------------------------------------------------------

// TestCheck_EmptyPackages verifies that Check returns nil for an empty list.
func TestCheck_EmptyPackages(t *testing.T) {
	vulns, err := Check(nil, "ubuntu")
	if err != nil || vulns != nil {
		t.Errorf("Check(nil, ...) = (%v, %v), want (nil, nil)", vulns, err)
	}
}

// TestCheck_UnsupportedOS verifies that Check skips the API for unknown OSes.
func TestCheck_UnsupportedOS(t *testing.T) {
	pkgs := []pkgmanager.Package{{Name: "openssl", Version: "1.0"}}
	vulns, err := Check(pkgs, "darwin")
	if err != nil || vulns != nil {
		t.Errorf("Check(pkgs, \"darwin\") = (%v, %v), want (nil, nil)", vulns, err)
	}
}

// TestCheck_NoVulnerabilities verifies that Check returns nil when no CVEs are found.
func TestCheck_NoVulnerabilities(t *testing.T) {
	srv := newOSVServer(t, http.StatusOK, nil)
	defer srv.Close()
	withOSVServer(t, srv)

	pkgs := []pkgmanager.Package{{Name: "curl", Version: "7.0"}}
	vulns, err := Check(pkgs, "ubuntu")
	if err != nil {
		t.Fatalf("Check() unexpected error: %v", err)
	}
	if len(vulns) != 0 {
		t.Errorf("Check() returned %d vulns, want 0", len(vulns))
	}
}

// TestCheck_WithVulnerabilities verifies that Check returns found CVEs including
// the fixed version extracted from the OSV affected data.
func TestCheck_WithVulnerabilities(t *testing.T) {
	canned := []osvVuln{
		{
			ID:      "CVE-2024-1234",
			Summary: "test vuln",
			Affected: []osvAffected{
				{
					Package: osvPackage{Name: "openssl", Ecosystem: "Ubuntu"},
					Ranges: []osvAffectedRange{
						{
							Type: "ECOSYSTEM",
							Events: []osvRangeEvent{
								{Introduced: "0"},
								{Fixed: "1.1.1g"},
							},
						},
					},
				},
			},
		},
	}
	srv := newOSVServer(t, http.StatusOK, canned)
	defer srv.Close()
	withOSVServer(t, srv)

	pkgs := []pkgmanager.Package{{Name: "openssl", Version: "1.1.1f"}}
	vulns, err := Check(pkgs, "ubuntu")
	if err != nil {
		t.Fatalf("Check() unexpected error: %v", err)
	}
	if len(vulns) != 1 || vulns[0].ID != "CVE-2024-1234" {
		t.Errorf("Check() = %v, want 1 vuln with CVE-2024-1234", vulns)
	}
	if vulns[0].Package.Name != "openssl" {
		t.Errorf("Check() vuln package = %q, want %q", vulns[0].Package.Name, "openssl")
	}
	if vulns[0].FixedVersion != "1.1.1g" {
		t.Errorf("Check() vuln FixedVersion = %q, want %q", vulns[0].FixedVersion, "1.1.1g")
	}
}

// TestCheck_MultiBatch verifies that packages are split into batches of 500.
func TestCheck_MultiBatch(t *testing.T) {
	canned := []osvVuln{{ID: "CVE-2024-0001", Summary: "batch test"}}
	srv := newOSVServer(t, http.StatusOK, canned)
	defer srv.Close()
	withOSVServer(t, srv)

	// 501 packages → two batches (500 + 1)
	pkgs := make([]pkgmanager.Package, 501)
	for i := range pkgs {
		pkgs[i] = pkgmanager.Package{Name: fmt.Sprintf("pkg%d", i), Version: "1.0"}
	}
	vulns, err := Check(pkgs, "ubuntu")
	if err != nil {
		t.Fatalf("Check() unexpected error: %v", err)
	}
	if len(vulns) != 501 {
		t.Errorf("Check() returned %d vulns, want 501", len(vulns))
	}
}

// TestCheck_APIError verifies that Check propagates an HTTP error from the OSV API.
func TestCheck_APIError(t *testing.T) {
	srv := newOSVServer(t, http.StatusInternalServerError, nil)
	defer srv.Close()
	withOSVServer(t, srv)

	pkgs := []pkgmanager.Package{{Name: "curl", Version: "7.0"}}
	if _, err := Check(pkgs, "ubuntu"); err == nil {
		t.Fatal("Check() expected error for HTTP 500, got nil")
	}
}

// ---- queryOSV ----------------------------------------------------------------

// TestQueryOSV_MarshalError verifies that queryOSV propagates a marshal error.
func TestQueryOSV_MarshalError(t *testing.T) {
	orig := jsonMarshal
	t.Cleanup(func() { jsonMarshal = orig })
	jsonMarshal = func(_ any) ([]byte, error) { return nil, errors.New("marshal error") }

	pkgs := []pkgmanager.Package{{Name: "curl", Version: "7.0"}}
	if _, err := queryOSV(pkgs, "Ubuntu"); err == nil {
		t.Fatal("queryOSV() expected error when marshal fails, got nil")
	}
}

// TestQueryOSV_NetworkError verifies that queryOSV propagates a network error.
func TestQueryOSV_NetworkError(t *testing.T) {
	orig := httpClient
	t.Cleanup(func() { httpClient = orig })
	httpClient = &http.Client{Transport: errTransport{}}

	pkgs := []pkgmanager.Package{{Name: "curl", Version: "7.0"}}
	if _, err := queryOSV(pkgs, "Ubuntu"); err == nil {
		t.Fatal("queryOSV() expected error for network failure, got nil")
	}
}

// TestQueryOSV_InvalidJSONResponse verifies that queryOSV returns an error for
// a malformed JSON response body.
func TestQueryOSV_InvalidJSONResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("not valid json"))
	}))
	defer srv.Close()
	withOSVServer(t, srv)

	pkgs := []pkgmanager.Package{{Name: "curl", Version: "7.0"}}
	if _, err := queryOSV(pkgs, "Ubuntu"); err == nil {
		t.Fatal("queryOSV() expected error for invalid JSON, got nil")
	}
}

// TestQueryOSV_ExtraResults verifies that queryOSV stops iterating when the
// server returns more results than there are packages (guarding slice bounds).
func TestQueryOSV_ExtraResults(t *testing.T) {
	// Server always returns one extra result beyond what was requested.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req osvBatchRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		// Return len(queries)+1 results to trigger the i >= len(packages) guard.
		results := make([]osvResult, len(req.Queries)+1)
		for i := range results {
			results[i] = osvResult{Vulns: []osvVuln{{ID: "CVE-extra"}}}
		}
		_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: results})
	}))
	defer srv.Close()
	withOSVServer(t, srv)

	pkgs := []pkgmanager.Package{{Name: "curl", Version: "7.0"}}
	vulns, err := queryOSV(pkgs, "Ubuntu")
	if err != nil {
		t.Fatalf("queryOSV() unexpected error: %v", err)
	}
	// Only the first result (matching the one package) should be returned.
	if len(vulns) != 1 {
		t.Errorf("queryOSV() returned %d vulns, want 1", len(vulns))
	}
}

// errTransport is an http.RoundTripper that always returns an error.
type errTransport struct{}

func (errTransport) RoundTrip(_ *http.Request) (*http.Response, error) {
	return nil, errors.New("simulated network error")
}
