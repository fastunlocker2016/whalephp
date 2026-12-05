package project

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode"
)

const (
	maxComposerJSONBytes  = 1 * 1024 * 1024 // 1 MiB bounded read for untrusted composer.json
	maxShallowScanEntries = 256
	maxConstraintRunes    = 128
	maxComposerNameRunes  = 128
)

type composerManifest struct {
	Name    string            `json:"name"`
	Require map[string]string `json:"require"`
}

// DetectStack performs bounded, strictly read-only inspection of rootDir to identify
// PHP, Composer, and framework markers without executing PHP, Composer, or shell commands.
func DetectStack(rootDir string) (StackSummary, error) {
	canonicalRoot, err := validateAndCanonicalizeRoot(rootDir)
	if err != nil {
		return StackSummary{}, err
	}

	summary := StackSummary{
		Framework: "unknown",
	}
	markerSet := make(map[string]struct{})
	addMarker := func(m string) {
		markerSet[m] = struct{}{}
	}

	var composer composerManifest
	composerParsed := false

	composerPath := filepath.Join(canonicalRoot, "composer.json")
	if exists, isRegular, isSymlink := probeEntry(composerPath); exists {
		if isSymlink {
			summary.Warnings = append(summary.Warnings, "composer.json is a symlink and was not followed")
		} else if isRegular {
			summary.HasComposerJSON = true
			addMarker("composer.json")
			parsed, warn := readAndParseComposerJSON(composerPath)
			if warn != "" {
				summary.Warnings = append(summary.Warnings, warn)
			} else {
				composer = parsed
				composerParsed = true
				summary.ComposerName = sanitizeShortString(composer.Name, maxComposerNameRunes)
				if phpReq, ok := composer.Require["php"]; ok {
					summary.PHPConstraint = sanitizeShortString(phpReq, maxConstraintRunes)
				}
			}
		} else {
			summary.Warnings = append(summary.Warnings, "composer.json is not a regular file and was skipped")
		}
	}

	if hasRegularFile(canonicalRoot, "composer.lock") {
		summary.HasComposerLock = true
		addMarker("composer.lock")
	}
	if hasRegularFile(canonicalRoot, "artisan") {
		summary.HasArtisan = true
		addMarker("artisan")
	}
	hasBootstrapApp := hasRegularFile(canonicalRoot, "bootstrap", "app.php")
	if hasBootstrapApp {
		addMarker("bootstrap/app.php")
	}
	hasSymfonyLock := hasRegularFile(canonicalRoot, "symfony.lock")
	if hasSymfonyLock {
		addMarker("symfony.lock")
	}
	if hasRegularFile(canonicalRoot, "bin", "console") {
		addMarker("bin/console")
	}
	hasWPConfig := hasRegularFile(canonicalRoot, "wp-config.php")
	if hasWPConfig {
		addMarker("wp-config.php")
	}
	hasWPVersion := hasRegularFile(canonicalRoot, "wp-includes", "version.php")
	if hasWPVersion {
		addMarker("wp-includes/version.php")
	}
	if hasRegularFile(canonicalRoot, "public", "index.php") {
		addMarker("public/index.php")
		summary.HasPHPFiles = true
	}
	if hasRegularFile(canonicalRoot, "index.php") {
		addMarker("index.php")
		summary.HasPHPFiles = true
	}

	if !summary.HasPHPFiles {
		summary.HasPHPFiles = detectShallowPHPFiles(canonicalRoot)
	}
	if summary.HasPHPFiles {
		addMarker("php-source")
	}

	// Determine framework conservatively from validated markers.
	if composerParsed && composer.Require["laravel/framework"] != "" {
		summary.Framework = "laravel"
		summary.FrameworkVersion = sanitizeShortString(composer.Require["laravel/framework"], maxConstraintRunes)
		addMarker("laravel/framework")
	} else if summary.HasArtisan && hasBootstrapApp {
		summary.Framework = "laravel"
	} else if composerParsed && composer.Require["symfony/framework-bundle"] != "" {
		summary.Framework = "symfony"
		summary.FrameworkVersion = sanitizeShortString(composer.Require["symfony/framework-bundle"], maxConstraintRunes)
		addMarker("symfony/framework-bundle")
	} else if hasSymfonyLock {
		summary.Framework = "symfony"
	} else if hasWPVersion || hasWPConfig {
		summary.Framework = "wordpress"
	} else if summary.HasComposerJSON {
		summary.Framework = "php-composer"
	} else if summary.HasPHPFiles {
		summary.Framework = "php"
	}

	if len(markerSet) > 0 {
		summary.DetectedMarkers = make([]string, 0, len(markerSet))
		for m := range markerSet {
			summary.DetectedMarkers = append(summary.DetectedMarkers, m)
		}
		sort.Strings(summary.DetectedMarkers)
	}

	return summary, nil
}

func probeEntry(path string) (exists bool, isRegular bool, isSymlink bool) {
	info, err := os.Lstat(path)
	if err != nil {
		return false, false, false
	}
	mode := info.Mode()
	return true, mode.IsRegular(), mode&os.ModeSymlink != 0
}

func hasRegularFile(root string, elems ...string) bool {
	parts := append([]string{root}, elems...)
	// Verify none of the intermediate path components or leaf is a symlink.
	cur := root
	for i := 0; i < len(elems); i++ {
		cur = filepath.Join(cur, elems[i])
		info, err := os.Lstat(cur)
		if err != nil {
			return false
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return false
		}
		if i < len(elems)-1 && !info.IsDir() {
			return false
		}
		if i == len(elems)-1 && !info.Mode().IsRegular() {
			return false
		}
	}
	_ = parts
	return true
}

func readAndParseComposerJSON(path string) (composerManifest, string) {
	f, err := os.Open(path)
	if err != nil {
		return composerManifest{}, fmt.Sprintf("composer.json could not be read: %v", err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return composerManifest{}, "composer.json is not a readable regular file"
	}

	limited := io.LimitReader(f, maxComposerJSONBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return composerManifest{}, fmt.Sprintf("composer.json read failed: %v", err)
	}
	if int64(len(raw)) > maxComposerJSONBytes {
		return composerManifest{}, "composer.json exceeds 1 MiB safety limit and was not parsed"
	}

	var parsed composerManifest
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return composerManifest{}, "composer.json is malformed JSON and was ignored"
	}
	return parsed, ""
}

func detectShallowPHPFiles(root string) bool {
	dirsToCheck := []string{
		root,
		filepath.Join(root, "src"),
		filepath.Join(root, "app"),
		filepath.Join(root, "public"),
	}

	for _, dir := range dirsToCheck {
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		limit := len(entries)
		if limit > maxShallowScanEntries {
			limit = maxShallowScanEntries
		}
		for i := 0; i < limit; i++ {
			entry := entries[i]
			if entry.Type()&os.ModeSymlink != 0 || entry.IsDir() {
				continue
			}
			ext := strings.ToLower(filepath.Ext(entry.Name()))
			if ext == ".php" || ext == ".phtml" {
				return true
			}
		}
	}
	return false
}

func sanitizeShortString(raw string, maxRunes int) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	var b strings.Builder
	count := 0
	for _, r := range trimmed {
		if r == '\x00' || unicode.IsControl(r) {
			return ""
		}
		if count >= maxRunes {
			break
		}
		b.WriteRune(r)
		count++
	}
	return b.String()
}
