package version

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVersionMatchesRootVERSIONFile(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "VERSION"))
	if err != nil {
		t.Fatalf("read root VERSION file: %v", err)
	}
	fileVer := strings.TrimSpace(string(raw))
	if !IsValidSemVer(fileVer) {
		t.Fatalf("VERSION file %q is not valid SemVer 2.0.0", fileVer)
	}
	if Version != fileVer {
		t.Fatalf("internal/version.Version (%q) drifted from root VERSION file (%q)", Version, fileVer)
	}
}

func TestCurrentAndSummary(t *testing.T) {
	info := Current()
	if !IsValidSemVer(info.Version) {
		t.Fatalf("Current().Version %q is not valid SemVer", info.Version)
	}
	if info.Commit == "" || info.BuildDate == "" || info.GoVersion == "" || info.Platform == "" {
		t.Fatalf("expected populated build info, got %+v", info)
	}
	sum := Summary("wallphp-cli")
	if !strings.Contains(sum, "wallphp-cli "+info.Version) {
		t.Fatalf("unexpected Summary: %q", sum)
	}
}

func TestIsValidSemVer(t *testing.T) {
	for _, good := range []string{"0.8.0", "1.0.0", "2.1.3-rc.1", "1.4.0+20261205"} {
		if !IsValidSemVer(good) {
			t.Errorf("expected valid SemVer for %q", good)
		}
	}
	for _, bad := range []string{"", "v0.8.0", "1.0", "abc", "1.2.3.4"} {
		if IsValidSemVer(bad) {
			t.Errorf("expected invalid SemVer for %q", bad)
		}
	}
}
