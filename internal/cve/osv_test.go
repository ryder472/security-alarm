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

// TestCheck_WithVulnerabilities verifies that Check returns found CVEs.
func TestCheck_WithVulnerabilities(t *testing.T) {
	canned := []osvVuln{{ID: "CVE-2024-1234", Summary: "test vuln"}}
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
