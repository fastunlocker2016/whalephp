package bootstrap

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/aipolicy"
)

const (
	maxMetadataResponseBytes int64 = 16 * 1024 * 1024  // 16 MiB cap for official release index JSON/checksum files
	maxDownloadPayloadBytes  int64 = 256 * 1024 * 1024 // 256 MiB hard download cap per toolchain archive
	maxRedirectHops                = 5
)

// OfficialAllowedHosts is the strict HTTPS download allowlist for verified open-source toolchains.
var OfficialAllowedHosts = []string{
	"downloads.php.net",
	"windows.php.net",
	"getcomposer.org",
	"go.dev",
	"dl.google.com",
	"nodejs.org",
}

// CatalogEndpoints holds official HTTPS feed URLs (overridable in unit tests via local TLS test servers).
type CatalogEndpoints struct {
	PHPWindowsBaseURL string
	ComposerBaseURL   string
	GoBaseURL         string
	NodeBaseURL       string
}

// DefaultCatalogEndpoints returns the official upstream HTTPS endpoints for all supported toolchains.
func DefaultCatalogEndpoints() CatalogEndpoints {
	return CatalogEndpoints{
		PHPWindowsBaseURL: "https://downloads.php.net/~windows/releases",
		ComposerBaseURL:   "https://getcomposer.org",
		GoBaseURL:         "https://go.dev/dl",
		NodeBaseURL:       "https://nodejs.org/dist",
	}
}

// ValidateDownloadURL enforces HTTPS-only, zero-AI-host, zero-userinfo, and strict host allowlisting.
// When allowTestLoopback is true (unit tests only), loopback HTTPS hosts (127.0.0.1 / localhost) are permitted.
func ValidateDownloadURL(rawURL string, allowTestLoopback bool) (*url.URL, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: empty URL", ErrDisallowedOrigin)
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid URL %q: %v", ErrDisallowedOrigin, rawURL, err)
	}
	if parsed.User != nil {
		return nil, fmt.Errorf("%w: URL userinfo credentials are prohibited", ErrDisallowedOrigin)
	}
	if !strings.EqualFold(parsed.Scheme, "https") {
		return nil, fmt.Errorf("%w: only HTTPS URLs are permitted (got %q)", ErrDisallowedOrigin, parsed.Scheme)
	}
	host := strings.ToLower(strings.TrimSpace(parsed.Hostname()))
	if host == "" {
		return nil, fmt.Errorf("%w: missing hostname", ErrDisallowedOrigin)
	}

	// Enforce zero-AI-egress host block via canonical EgressGuard policy.
	guard := aipolicy.NewDefaultEgressGuard()
	guard.LocalFirstOnly = false
	guard.AllowlistedHosts = append([]string(nil), OfficialAllowedHosts...)
	if allowTestLoopback && isLoopbackHost(host) {
		guard.AllowlistedHosts = append(guard.AllowlistedHosts, host)
	}
	if _, err := guard.Check(aipolicy.EgressRequest{
		Endpoint:        trimmed,
		Purpose:         "toolchain_bootstrap",
		ContainsSource:  false,
		ExplicitConsent: true,
	}); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDisallowedOrigin, err)
	}

	if allowTestLoopback && isLoopbackHost(host) {
		return parsed, nil
	}
	for _, allowed := range OfficialAllowedHosts {
		if host == allowed {
			return parsed, nil
		}
	}
	return nil, fmt.Errorf("%w: host %q is not in official toolchain allowlist", ErrDisallowedOrigin, host)
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// NewHardenedHTTPClient constructs an HTTP client enforcing TLS >= 1.2, bounded timeouts,
// and strict per-hop redirect host allowlisting.
func NewHardenedHTTPClient(timeout time.Duration, allowTestLoopback bool, baseTransport http.RoundTripper) *http.Client {
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	transport := baseTransport
	if transport == nil {
		transport = &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: (&net.Dialer{
				Timeout:   20 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			TLSHandshakeTimeout:   15 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second,
			ExpectContinueTimeout: 2 * time.Second,
			ForceAttemptHTTP2:     true,
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
			},
		}
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirectHops {
				return fmt.Errorf("%w: exceeded maximum redirect hops (%d)", ErrDisallowedOrigin, maxRedirectHops)
			}
			if _, err := ValidateDownloadURL(req.URL.String(), allowTestLoopback); err != nil {
				return err
			}
			return nil
		},
	}
}

func fetchBoundedBytes(ctx context.Context, client *http.Client, rawURL string, allowTestLoopback bool, maxBytes int64) ([]byte, error) {
	if _, err := ValidateDownloadURL(rawURL, allowTestLoopback); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("create request %q: %w", rawURL, err)
	}
	req.Header.Set("User-Agent", "WALLPHP-Bootstrapper/0.1 (SHA256-Verified)")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch %q: %w", rawURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch %q: unexpected HTTP status %d", rawURL, resp.StatusCode)
	}
	if resp.ContentLength > maxBytes {
		return nil, fmt.Errorf("%w: content-length %d exceeds cap %d", ErrDownloadTooLarge, resp.ContentLength, maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", rawURL, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: response from %q exceeded cap %d bytes", ErrDownloadTooLarge, rawURL, maxBytes)
	}
	return data, nil
}

// ResolvePHPWindowsRelease resolves the newest official Windows PHP 8.4 (or 8.3 fallback) NTS x64 ZIP
// and its mandatory SHA-256 digest from downloads.php.net / windows.php.net.
func ResolvePHPWindowsRelease(ctx context.Context, client *http.Client, endpoints CatalogEndpoints, targetArch string, allowTestLoopback bool) (ToolchainRelease, error) {
	if targetArch != "amd64" {
		return ToolchainRelease{}, fmt.Errorf("official Windows PHP portable builds support amd64 only (got %q)", targetArch)
	}
	base := strings.TrimRight(endpoints.PHPWindowsBaseURL, "/")
	releasesURL := base + "/releases.json"
	raw, err := fetchBoundedBytes(ctx, client, releasesURL, allowTestLoopback, maxMetadataResponseBytes)
	if err != nil {
		return ToolchainRelease{}, fmt.Errorf("resolve Windows PHP releases.json: %w", err)
	}

	var parsed map[string]map[string]json.RawMessage
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return ToolchainRelease{}, fmt.Errorf("parse Windows PHP releases.json: %w", err)
	}

	type zipEntry struct {
		Path   string `json:"path"`
		Size   string `json:"size"`
		SHA256 string `json:"sha256"`
	}
	type buildFlavor struct {
		Zip zipEntry `json:"zip"`
	}

	preferredMinors := []string{"8.4", "8.3"}
	preferredFlavors := []string{"nts-vs17-x64", "nts-vs16-x64"}

	for _, minor := range preferredMinors {
		minorObj, ok := parsed[minor]
		if !ok {
			continue
		}
		var ver string
		if rawVer, hasVer := minorObj["version"]; hasVer {
			_ = json.Unmarshal(rawVer, &ver)
		}
		for _, flavorKey := range preferredFlavors {
			rawFlavor, hasFlavor := minorObj[flavorKey]
			if !hasFlavor {
				continue
			}
			var flavor buildFlavor
			if err := json.Unmarshal(rawFlavor, &flavor); err != nil {
				continue
			}
			zipPath := strings.TrimLeft(strings.TrimSpace(flavor.Zip.Path), "/")
			if zipPath == "" || strings.Contains(zipPath, "..") || strings.Contains(zipPath, "/") {
				continue
			}
			sha := normalizeSHA256(flavor.Zip.SHA256)
			checksumURL := releasesURL
			if sha == "" {
				// Fallback to official sha256sum.txt in same directory.
				sumURL := base + "/sha256sum.txt"
				sumBytes, sumErr := fetchBoundedBytes(ctx, client, sumURL, allowTestLoopback, maxMetadataResponseBytes)
				if sumErr != nil {
					return ToolchainRelease{}, fmt.Errorf("fetch PHP sha256sum.txt: %w", sumErr)
				}
				sha, err = ParseSHA256FromChecksumText(string(sumBytes), zipPath)
				if err != nil {
					return ToolchainRelease{}, fmt.Errorf("locate PHP checksum for %q: %w", zipPath, err)
				}
				checksumURL = sumURL
			}
			if ver == "" {
				ver = minor
			}
			return ToolchainRelease{
				ComponentID:       ComponentPHP,
				Version:           ver,
				Filename:          zipPath,
				DownloadURL:       base + "/" + zipPath,
				ChecksumSourceURL: checksumURL,
				ExpectedSHA256:    sha,
				Format:            "zip",
			}, nil
		}
	}
	return ToolchainRelease{}, errors.New("no compatible PHP 8.4/8.3 NTS x64 Windows release found in releases.json")
}

// ResolveComposerRelease resolves the newest official stable Composer 2 PHAR and its SHA-256 digest.
func ResolveComposerRelease(ctx context.Context, client *http.Client, endpoints CatalogEndpoints, allowTestLoopback bool) (ToolchainRelease, error) {
	base := strings.TrimRight(endpoints.ComposerBaseURL, "/")
	versionsURL := base + "/versions"
	raw, err := fetchBoundedBytes(ctx, client, versionsURL, allowTestLoopback, maxMetadataResponseBytes)
	if err != nil {
		return ToolchainRelease{}, fmt.Errorf("resolve Composer versions: %w", err)
	}

	var doc struct {
		Stable []struct {
			Path    string `json:"path"`
			Version string `json:"version"`
		} `json:"stable"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return ToolchainRelease{}, fmt.Errorf("parse Composer versions JSON: %w", err)
	}
	if len(doc.Stable) == 0 {
		return ToolchainRelease{}, errors.New("Composer versions feed returned no stable releases")
	}
	entry := doc.Stable[0]
	relPath := strings.TrimSpace(entry.Path)
	if relPath == "" || !strings.HasPrefix(relPath, "/") || strings.Contains(relPath, "..") {
		return ToolchainRelease{}, fmt.Errorf("invalid Composer release path %q", relPath)
	}
	dlURL := base + relPath
	sumURL := dlURL + ".sha256sum"
	sumBytes, err := fetchBoundedBytes(ctx, client, sumURL, allowTestLoopback, maxMetadataResponseBytes)
	if err != nil {
		return ToolchainRelease{}, fmt.Errorf("fetch Composer SHA-256 checksum: %w", err)
	}
	sha, err := ParseSHA256FromChecksumText(string(sumBytes), "composer.phar")
	if err != nil {
		return ToolchainRelease{}, fmt.Errorf("parse Composer SHA-256 checksum: %w", err)
	}
	return ToolchainRelease{
		ComponentID:       ComponentComposer,
		Version:           strings.TrimSpace(entry.Version),
		Filename:          "composer.phar",
		DownloadURL:       dlURL,
		ChecksumSourceURL: sumURL,
		ExpectedSHA256:    sha,
		Format:            "phar",
	}, nil
}

// ResolveGoRelease resolves the newest official stable Go toolchain archive matching targetOS/targetArch.
func ResolveGoRelease(ctx context.Context, client *http.Client, endpoints CatalogEndpoints, targetOS, targetArch string, allowTestLoopback bool) (ToolchainRelease, error) {
	base := strings.TrimRight(endpoints.GoBaseURL, "/")
	feedURL := base + "/?mode=json"
	raw, err := fetchBoundedBytes(ctx, client, feedURL, allowTestLoopback, maxMetadataResponseBytes)
	if err != nil {
		return ToolchainRelease{}, fmt.Errorf("resolve Go releases feed: %w", err)
	}

	var releases []struct {
		Version string `json:"version"`
		Stable  bool   `json:"stable"`
		Files   []struct {
			Filename string `json:"filename"`
			OS       string `json:"os"`
			Arch     string `json:"arch"`
			SHA256   string `json:"sha256"`
			Size     int64  `json:"size"`
			Kind     string `json:"kind"`
		} `json:"files"`
	}
	if err := json.Unmarshal(raw, &releases); err != nil {
		return ToolchainRelease{}, fmt.Errorf("parse Go releases JSON: %w", err)
	}

	expectedExt := ".tar.gz"
	format := "targz"
	if targetOS == "windows" {
		expectedExt = ".zip"
		format = "zip"
	}

	for _, rel := range releases {
		if !rel.Stable {
			continue
		}
		for _, f := range rel.Files {
			if f.Kind != "archive" || f.OS != targetOS || f.Arch != targetArch {
				continue
			}
			fname := strings.TrimSpace(f.Filename)
			if !strings.HasSuffix(fname, expectedExt) || strings.Contains(fname, "/") || strings.Contains(fname, "..") {
				continue
			}
			sha := normalizeSHA256(f.SHA256)
			if sha == "" {
				continue
			}
			return ToolchainRelease{
				ComponentID:       ComponentGo,
				Version:           strings.TrimPrefix(strings.TrimSpace(rel.Version), "go"),
				Filename:          fname,
				DownloadURL:       base + "/" + fname,
				ChecksumSourceURL: feedURL,
				ExpectedSHA256:    sha,
				Format:            format,
				ExpectedBytes:     f.Size,
			}, nil
		}
	}
	return ToolchainRelease{}, fmt.Errorf("no stable Go archive found for %s/%s", targetOS, targetArch)
}

// ResolveNodeRelease resolves the newest official Node.js LTS release satisfying WALLPHP's
// frontend engine requirement (^22.22.2 || ^24.15.0 || >=26.0.0) and its SHASUMS256.txt digest.
func ResolveNodeRelease(ctx context.Context, client *http.Client, endpoints CatalogEndpoints, targetOS, targetArch string, allowTestLoopback bool) (ToolchainRelease, error) {
	base := strings.TrimRight(endpoints.NodeBaseURL, "/")
	indexURL := base + "/index.json"
	raw, err := fetchBoundedBytes(ctx, client, indexURL, allowTestLoopback, maxMetadataResponseBytes)
	if err != nil {
		return ToolchainRelease{}, fmt.Errorf("resolve Node.js dist index.json: %w", err)
	}

	var entries []struct {
		Version string          `json:"version"`
		LTS     json.RawMessage `json:"lts"`
	}
	if err := json.Unmarshal(raw, &entries); err != nil {
		return ToolchainRelease{}, fmt.Errorf("parse Node.js index.json: %w", err)
	}

	platformSlug, ext, format, err := nodePlatformArtifact(targetOS, targetArch)
	if err != nil {
		return ToolchainRelease{}, err
	}

	// Prefer Node 22 LTS (>=22.22.2) first to match .nvmrc & CI, then Node 24 LTS (>=24.15.0) or >=26 LTS.
	var selected string
	for _, preferredMajor := range []int{22, 24, 26} {
		for _, e := range entries {
			if !isNodeLTSFlag(e.LTS) {
				continue
			}
			maj, min, pat, ok := parseSemver(e.Version)
			if !ok || maj != preferredMajor {
				continue
			}
			if !nodeVersionSatisfiesWALLPHP(maj, min, pat) {
				continue
			}
			selected = strings.TrimSpace(e.Version)
			break
		}
		if selected != "" {
			break
		}
	}
	if selected == "" {
		return ToolchainRelease{}, errors.New("no official Node.js LTS release found matching ^22.22.2 || ^24.15.0 || >=26.0.0")
	}

	filename := fmt.Sprintf("node-%s-%s.%s", selected, platformSlug, ext)
	sumURL := fmt.Sprintf("%s/%s/SHASUMS256.txt", base, selected)
	sumBytes, err := fetchBoundedBytes(ctx, client, sumURL, allowTestLoopback, maxMetadataResponseBytes)
	if err != nil {
		return ToolchainRelease{}, fmt.Errorf("fetch Node.js SHASUMS256.txt: %w", err)
	}
	sha, err := ParseSHA256FromChecksumText(string(sumBytes), filename)
	if err != nil {
		return ToolchainRelease{}, fmt.Errorf("locate Node.js checksum for %q: %w", filename, err)
	}

	return ToolchainRelease{
		ComponentID:       ComponentNode,
		Version:           strings.TrimPrefix(selected, "v"),
		Filename:          filename,
		DownloadURL:       fmt.Sprintf("%s/%s/%s", base, selected, filename),
		ChecksumSourceURL: sumURL,
		ExpectedSHA256:    sha,
		Format:            format,
	}, nil
}

func nodePlatformArtifact(targetOS, targetArch string) (slug, ext, format string, err error) {
	switch targetOS {
	case "windows":
		switch targetArch {
		case "amd64":
			return "win-x64", "zip", "zip", nil
		case "arm64":
			return "win-arm64", "zip", "zip", nil
		}
	case "linux":
		switch targetArch {
		case "amd64":
			return "linux-x64", "tar.gz", "targz", nil
		case "arm64":
			return "linux-arm64", "tar.gz", "targz", nil
		}
	case "darwin":
		switch targetArch {
		case "amd64":
			return "darwin-x64", "tar.gz", "targz", nil
		case "arm64":
			return "darwin-arm64", "tar.gz", "targz", nil
		}
	}
	return "", "", "", fmt.Errorf("unsupported Node.js target platform %s/%s", targetOS, targetArch)
}

func isNodeLTSFlag(raw json.RawMessage) bool {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "false" || trimmed == "null" {
		return false
	}
	var codename string
	return json.Unmarshal(raw, &codename) == nil && strings.TrimSpace(codename) != ""
}

// ParseSHA256FromChecksumText parses standard GNU/Node/Composer SHA-256 checksum text files
// (`<64-hex>  <filename>` or single-line `<64-hex>`) and returns a validated lowercase 64-hex SHA-256.
func ParseSHA256FromChecksumText(content, targetFilename string) (string, error) {
	target := strings.TrimSpace(targetFilename)
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")

	var bareCandidate string
	nonEmptyCount := 0

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		nonEmptyCount++
		fields := strings.Fields(trimmed)
		if len(fields) == 1 {
			if h := normalizeSHA256(fields[0]); h != "" {
				bareCandidate = h
			}
			continue
		}
		h := normalizeSHA256(fields[0])
		if h == "" {
			continue
		}
		name := strings.TrimPrefix(strings.TrimSpace(fields[len(fields)-1]), "*")
		name = strings.TrimPrefix(name, "./")
		if strings.EqualFold(name, target) {
			return h, nil
		}
	}
	if nonEmptyCount == 1 && bareCandidate != "" {
		return bareCandidate, nil
	}
	return "", fmt.Errorf("valid 64-hex SHA-256 digest for %q not found", targetFilename)
}

func normalizeSHA256(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if len(s) != 64 {
		return ""
	}
	if _, err := hex.DecodeString(s); err != nil {
		return ""
	}
	return s
}

func parseSemver(raw string) (major, minor, patch int, ok bool) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "v")
	s = strings.TrimPrefix(s, "go")
	if idx := strings.IndexAny(s, "-+ "); idx >= 0 {
		s = s[:idx]
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 {
		return 0, 0, 0, false
	}
	maj, err1 := strconv.Atoi(parts[0])
	min, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || maj < 0 || min < 0 {
		return 0, 0, 0, false
	}
	pat := 0
	if len(parts) >= 3 {
		p, err3 := strconv.Atoi(parts[2])
		if err3 != nil || p < 0 {
			return 0, 0, 0, false
		}
		pat = p
	}
	return maj, min, pat, true
}

func nodeVersionSatisfiesWALLPHP(maj, min, pat int) bool {
	if maj == 22 {
		return min > 22 || (min == 22 && pat >= 22)
	}
	if maj == 24 {
		return min >= 15
	}
	return maj >= 26
}

func goVersionSatisfiesWALLPHP(maj, min int) bool {
	return maj > 1 || (maj == 1 && min >= 24)
}

func phpVersionSatisfiesWALLPHP(maj, min int) bool {
	return maj > 8 || (maj == 8 && min >= 3)
}
