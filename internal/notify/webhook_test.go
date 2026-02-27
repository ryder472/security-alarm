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

// singleVuln is a helper that returns a one-element vulnerability slice.
func singleVuln() []cve.Vulnerability {
	return []cve.Vulnerability{
		{ID: "CVE-2024-0001", Package: pkgmanager.Package{Name: "pkg", Version: "1.0"}},
	}
}

// okServer returns a test server that always responds 200 OK.
func okServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
}

// ---- Send (dispatch) ---------------------------------------------------------

// TestSend_NoOp verifies that Send is a no-op when vulns is empty.
func TestSend_NoOp(t *testing.T) {
	if err := Send("generic", "http://example.invalid/hook", nil); err != nil {
		t.Fatalf("expected no error for empty vulns, got: %v", err)
	}
}

// TestSend_UnknownType verifies that Send returns an error for unrecognised types.
func TestSend_UnknownType(t *testing.T) {
	if err := Send("foobar", "http://example.invalid/hook", singleVuln()); err == nil {
		t.Fatal("expected error for unknown webhook type, got nil")
	}
}

// TestSend_EmptyTypeDefaultsToGeneric verifies that "" uses the generic format.
func TestSend_EmptyTypeDefaultsToGeneric(t *testing.T) {
	srv := okServer(t)
	defer srv.Close()
	if err := Send("", srv.URL, singleVuln()); err != nil {
		t.Fatalf("Send(\"\") unexpected error: %v", err)
	}
}

// TestSend_Generic dispatches to sendGeneric and verifies the Payload shape.
func TestSend_Generic(t *testing.T) {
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
	if err := Send("generic", srv.URL, vulns); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(received.Vulnerabilities) != 1 {
		t.Fatalf("expected 1 vuln in payload, got %d", len(received.Vulnerabilities))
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

// TestSend_Slack verifies that "slack" type dispatches to the Slack sender.
func TestSend_Slack(t *testing.T) {
	srv := okServer(t)
	defer srv.Close()
	if err := Send("slack", srv.URL, singleVuln()); err != nil {
		t.Fatalf("Send(\"slack\") unexpected error: %v", err)
	}
}

// TestSend_Teams verifies that "teams" type dispatches to the Teams sender.
func TestSend_Teams(t *testing.T) {
	srv := okServer(t)
	defer srv.Close()
	if err := Send("teams", srv.URL, singleVuln()); err != nil {
		t.Fatalf("Send(\"teams\") unexpected error: %v", err)
	}
}

// TestSend_Discord verifies that "discord" type dispatches to the Discord sender.
func TestSend_Discord(t *testing.T) {
	srv := okServer(t)
	defer srv.Close()
	if err := Send("discord", srv.URL, singleVuln()); err != nil {
		t.Fatalf("Send(\"discord\") unexpected error: %v", err)
	}
}

// ---- sendHTTP shared error paths -----------------------------------------------

// TestSendHTTP_HTTPError verifies that a non-2xx response is returned as an error.
func TestSendHTTP_HTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	if err := Send("generic", srv.URL, singleVuln()); err == nil {
		t.Fatal("expected error for HTTP 500, got nil")
	}
}

// TestSendHTTP_NetworkError verifies that a network-level failure is propagated.
func TestSendHTTP_NetworkError(t *testing.T) {
	orig := httpClient
	t.Cleanup(func() { httpClient = orig })
	httpClient = &http.Client{Transport: errTransport{}}
	if err := Send("generic", "http://example.invalid/hook", singleVuln()); err == nil {
		t.Fatal("expected error for network failure, got nil")
	}
}

// TestSendHTTP_MarshalError verifies that a JSON marshal error is propagated.
func TestSendHTTP_MarshalError(t *testing.T) {
	orig := jsonMarshal
	t.Cleanup(func() { jsonMarshal = orig })
	jsonMarshal = func(_ any) ([]byte, error) { return nil, errors.New("marshal error") }
	if err := Send("generic", "http://example.invalid/hook", singleVuln()); err == nil {
		t.Fatal("expected error when marshal fails, got nil")
	}
}

// errTransport is an http.RoundTripper that always returns an error.
type errTransport struct{}

func (errTransport) RoundTrip(_ *http.Request) (*http.Response, error) {
	return nil, errors.New("simulated network error")
}

