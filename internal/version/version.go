package version

import (
	"fmt"
	"regexp"
	"runtime"
	"strings"
)

// Version, Commit, and BuildDate are overridden at link time via -ldflags:
//
//	-X github.com/fastunlocker2016/whalephp/internal/version.Version=0.8.0
//	-X github.com/fastunlocker2016/whalephp/internal/version.Commit=<sha>
//	-X github.com/fastunlocker2016/whalephp/internal/version.BuildDate=<rfc3339>
var (
	Version   = "0.8.0"
	Commit    = "dev"
	BuildDate = "unknown"
)

var semverPattern = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$`)

// Info captures immutable build provenance metadata for CLI, Desktop, and Owner API binaries.
type Info struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	BuildDate string `json:"build_date"`
	GoVersion string `json:"go_version"`
	Platform  string `json:"platform"`
}

// Current returns the active build metadata snapshot.
func Current() Info {
	v := strings.TrimSpace(Version)
	if v == "" {
		v = "0.0.0-dev"
	}
	c := strings.TrimSpace(Commit)
	if c == "" {
		c = "dev"
	}
	d := strings.TrimSpace(BuildDate)
	if d == "" {
		d = "unknown"
	}
	return Info{
		Version:   v,
		Commit:    c,
		BuildDate: d,
		GoVersion: runtime.Version(),
		Platform:  runtime.GOOS + "/" + runtime.GOARCH,
	}
}

// Summary formats a concise human-readable build stamp.
func Summary(product string) string {
	info := Current()
	return fmt.Sprintf("%s %s (commit %s, built %s, %s %s)",
		product, info.Version, info.Commit, info.BuildDate, info.GoVersion, info.Platform)
}

// IsValidSemVer reports whether v conforms to Semantic Versioning 2.0.0.
func IsValidSemVer(v string) bool {
	return semverPattern.MatchString(strings.TrimSpace(v))
}
