package notify

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ryder472/security-alarm/internal/cve"
	"github.com/ryder472/security-alarm/internal/pkgmanager"
)

func TestSendWebhook_NoOp(t *testing.T) {
	// SendWebhook should be a no-op when there are no vulnerabilities.
	if err := SendWebhook("http://example.invalid/hook", nil); err != nil {
		t.Fatalf("expected no error for empty vulns, got: %v", err)
	}
}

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
			ID:      "CVE-2024-1234",
			Summary: "A test vulnerability",
			Package: pkgmanager.Package{Name: "openssl", Version: "1.1.1"},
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
}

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
