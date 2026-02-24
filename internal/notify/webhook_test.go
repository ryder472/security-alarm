package notify

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ryder472/security-alarm/internal/cve"
	"github.com/ryder472/security-alarm/internal/pkgmanager"
)

// TestSendWebhook_NoOp verifies that SendWebhook is a no-op for empty vulns.
func TestSendWebhook_NoOp(t *testing.T) {
	if err := SendWebhook("http://example.invalid/hook", nil); err != nil {
		t.Fatalf("expected no error for empty vulns, got: %v", err)
	}
}

// TestSendWebhook_Success verifies that the vulnerability payload is POSTed correctly,
// including the new fixed_version and remediation fields.
func TestSendWebhook_Success(t *testing.T) {
	var received Payload
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&received); err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	vulns := []cve.Vulnerability{
		{
			ID:           "CVE-2024-1234",
			Summary:      "A test vulnerability",
			FixedVersion: "1.1.1g",
			Remediation:  "sudo apt-get install openssl=1.1.1g",
			Package:      pkgmanager.Package{Name: "openssl", Version: "1.1.1"},
		},
	}

	if err := SendWebhook(srv.URL, vulns); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(received.Vulnerabilities) != 1 {
		t.Fatalf("expected 1 vulnerability in payload, got %d", len(received.Vulnerabilities))
	}
	got := received.Vulnerabilities[0]
	if got.CVEID != "CVE-2024-1234" || got.PackageName != "openssl" {
		t.Errorf("unexpected payload entry: %+v", got)
	}
	if got.FixedVersion != "1.1.1g" {
		t.Errorf("FixedVersion = %q, want %q", got.FixedVersion, "1.1.1g")
	}
	if got.Remediation != "sudo apt-get install openssl=1.1.1g" {
		t.Errorf("Remediation = %q, want %q", got.Remediation, "sudo apt-get install openssl=1.1.1g")
	}
}

// TestSendWebhook_HTTPError verifies that a non-2xx response is treated as an error.
func TestSendWebhook_HTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	vulns := []cve.Vulnerability{{ID: "CVE-2024-0001", Package: pkgmanager.Package{Name: "pkg", Version: "1.0"}}}
	if err := SendWebhook(srv.URL, vulns); err == nil {
		t.Fatal("expected error for HTTP 500, got nil")
	}
}

// TestSendWebhook_NetworkError verifies that a network-level failure is propagated.
func TestSendWebhook_NetworkError(t *testing.T) {
	orig := httpClient
	t.Cleanup(func() { httpClient = orig })
	httpClient = &http.Client{Transport: errTransport{}}

	vulns := []cve.Vulnerability{{ID: "CVE-2024-0001", Package: pkgmanager.Package{Name: "pkg", Version: "1.0"}}}
	if err := SendWebhook("http://example.invalid/hook", vulns); err == nil {
		t.Fatal("expected error for network failure, got nil")
	}
}

// TestSendWebhook_MarshalError verifies that a JSON marshal error is propagated.
func TestSendWebhook_MarshalError(t *testing.T) {
	orig := jsonMarshal
	t.Cleanup(func() { jsonMarshal = orig })
	jsonMarshal = func(_ any) ([]byte, error) { return nil, errors.New("marshal error") }

	vulns := []cve.Vulnerability{{ID: "CVE-2024-0001", Package: pkgmanager.Package{Name: "pkg", Version: "1.0"}}}
	if err := SendWebhook("http://example.invalid/hook", vulns); err == nil {
		t.Fatal("expected error when marshal fails, got nil")
	}
}

// errTransport is an http.RoundTripper that always returns an error.
type errTransport struct{}

func (errTransport) RoundTrip(_ *http.Request) (*http.Response, error) {
	return nil, errors.New("simulated network error")
}

