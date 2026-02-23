package pkgmanager

import (
	"testing"
)

func TestParseAptOutput(t *testing.T) {
	input := []byte(`Listing... Done
bash/focal,now 5.0-6ubuntu1.1 amd64 [installed]
curl/focal-updates,focal-security,now 7.68.0-1ubuntu2.22 amd64 [installed,automatic]
libssl1.1/focal-updates,focal-security,now 1.1.1f-1ubuntu2.22 amd64 [installed,automatic]
`)
	got := parseAptOutput(input)
	want := []Package{
		{Name: "bash", Version: "5.0-6ubuntu1.1"},
		{Name: "curl", Version: "7.68.0-1ubuntu2.22"},
		{Name: "libssl1.1", Version: "1.1.1f-1ubuntu2.22"},
	}
	if len(got) != len(want) {
		t.Fatalf("parseAptOutput: got %d packages, want %d", len(got), len(want))
	}
	for i, pkg := range got {
		if pkg != want[i] {
			t.Errorf("parseAptOutput[%d]: got %+v, want %+v", i, pkg, want[i])
		}
	}
}

func TestParseBrewOutput(t *testing.T) {
	input := []byte(`openssl@3 3.3.0
curl 8.7.1
git 2.45.0
`)
	got := parseBrewOutput(input)
	want := []Package{
		{Name: "openssl@3", Version: "3.3.0"},
		{Name: "curl", Version: "8.7.1"},
		{Name: "git", Version: "2.45.0"},
	}
	if len(got) != len(want) {
		t.Fatalf("parseBrewOutput: got %d packages, want %d", len(got), len(want))
	}
	for i, pkg := range got {
		if pkg != want[i] {
			t.Errorf("parseBrewOutput[%d]: got %+v, want %+v", i, pkg, want[i])
		}
	}
}
