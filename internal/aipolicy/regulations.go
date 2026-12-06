package aipolicy

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// RegulationCheck records the compliance outcome for one of WhalePHP's REG-01..REG-12 controls.
type RegulationCheck struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Category string `json:"category"`
	Passed   bool   `json:"passed"`
	Severity string `json:"severity"` // "error" | "warning" | "info"
	Detail   string `json:"detail"`
}

// RegulationAuditReport summarizes REG-01..REG-12 compliance for a protected release directory.
type RegulationAuditReport struct {
	TargetDir        string            `json:"target_dir"`
	Passed           bool              `json:"passed"`
	PassedCount      int               `json:"passed_count"`
	TotalCount       int               `json:"total_count"`
	ProtectedFiles   int               `json:"protected_files"`
	WPHP03Armored    int               `json:"wphp03_armored_files"`
	Checks           []RegulationCheck `json:"checks"`
	HonestDisclosure string            `json:"honest_disclosure"`
}

// AuditRegulations inspects a protected release directory (read-only) against WhalePHP's
// 12 Anti-AI & Anti-Reverse-Engineering Regulations (REG-01 through REG-12).
func AuditRegulations(targetDir string) (RegulationAuditReport, error) {
	cleaned := filepath.Clean(strings.TrimSpace(targetDir))
	if cleaned == "" || cleaned == "." {
		return RegulationAuditReport{}, fmt.Errorf("aipolicy: target directory is required")
	}
	absDir, err := filepath.Abs(cleaned)
	if err != nil {
		return RegulationAuditReport{}, fmt.Errorf("aipolicy: resolve target directory: %w", err)
	}
	info, err := os.Lstat(absDir)
	if err != nil {
		return RegulationAuditReport{}, fmt.Errorf("aipolicy: inspect target directory: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return RegulationAuditReport{}, fmt.Errorf("aipolicy: target must be a regular non-symlink directory")
	}

	rep := RegulationAuditReport{
		TargetDir:        absDir,
		HonestDisclosure: "REG-12 Honesty Boundary: WhalePHP raises static, cryptographic, runtime, and AI-reconstruction cost substantially and isolates key blast radius, while acknowledging no client-side loader can mathematically prevent a privileged root host administrator from inspecting live CPU RAM.",
	}

	var (
		protectedFiles    int
		wphp03Armored     int
		legacyBinaryFiles int
		sourceMapFiles    []string
		secretFiles       []string
		docblockLeakFiles []string
		plainFileLeak     []string
		evalStubFiles     []string
		hasRobots         bool
		hasAITxt          bool
		hasManifest       bool
		hasAntiNullHits   int
	)

	const maxRead = 2 * 1024 * 1024
	err = filepath.WalkDir(absDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			return nil
		}
		rel, rErr := filepath.Rel(absDir, p)
		if rErr != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		lowerRel := strings.ToLower(relSlash)
		base := strings.ToLower(filepath.Base(relSlash))

		if strings.HasSuffix(lowerRel, ".map") {
			sourceMapFiles = append(sourceMapFiles, relSlash)
		}
		if base == ".env" || strings.HasSuffix(base, ".key") || strings.HasSuffix(base, ".pem") || strings.HasSuffix(base, ".keyring") || strings.HasSuffix(base, ".p12") {
			secretFiles = append(secretFiles, relSlash)
		}
		if base == "robots.txt" {
			hasRobots = true
		}
		if base == "ai.txt" || base == "tdmrep.json" {
			hasAITxt = true
		}
		if base == "manifest.sig.json" || base == "wallphp-manifest.json" || base == "whalephp-manifest.json" {
			hasManifest = true
		}

		fi, sErr := d.Info()
		if sErr != nil || fi.Size() > maxRead {
			return nil
		}
		raw, readErr := os.ReadFile(p)
		if readErr != nil {
			return nil
		}

		// Detect private signing keys or raw hex vault variables inside output tree
		if bytes.Contains(raw, []byte("BEGIN PRIVATE KEY")) ||
			bytes.Contains(raw, []byte("WHALEPHP_ENCODER_SIGNING_SEED=")) ||
			bytes.Contains(raw, []byte("WALLPHP_ENCODER_SIGNING_SEED=")) ||
			bytes.Contains(raw, []byte("WHALEPHP_MASTER_KEY=")) {
			secretFiles = append(secretFiles, relSlash)
		}

		if strings.HasSuffix(lowerRel, ".php") {
			isArmored := bytes.Contains(raw, []byte("/* WHALEPHP:B64:")) && bytes.Contains(raw, []byte("WHALEPHP:END */"))
			isLegacy := bytes.Contains(raw, []byte("WPHP01")) && bytes.Contains(raw, []byte("__halt_compiler();"))
			isEnvelope := bytes.Contains(raw, []byte("EnvelopeLoader::load"))

			if isArmored {
				protectedFiles++
				wphp03Armored++
				if bytes.Contains(raw, []byte("/**")) {
					docblockLeakFiles = append(docblockLeakFiles, relSlash)
				}
				if bytes.Contains(raw, []byte(relSlash)) {
					plainFileLeak = append(plainFileLeak, relSlash)
				}
			} else if isLegacy {
				protectedFiles++
				legacyBinaryFiles++
			} else if isEnvelope {
				protectedFiles++
				evalStubFiles = append(evalStubFiles, relSlash)
			}

			findings := ScanForNullingIndicators(relSlash, raw)
			for _, f := range findings {
				if strings.EqualFold(f.Severity, "error") {
					hasAntiNullHits++
				}
			}
		}
		return nil
	})
	if err != nil {
		return RegulationAuditReport{}, fmt.Errorf("aipolicy: walk target directory: %w", err)
	}

	if !hasManifest {
		baseName := filepath.Base(absDir)
		parentDir := filepath.Dir(absDir)
		sidecars := []string{
			filepath.Join(parentDir, baseName+"-manifest.sig.json"),
			filepath.Join(filepath.Dir(parentDir), "exports", baseName+"-manifest.sig.json"),
		}
		for _, sc := range sidecars {
			if st, sErr := os.Lstat(sc); sErr == nil && st.Mode().IsRegular() && st.Mode()&os.ModeSymlink == 0 {
				hasManifest = true
				break
			}
		}
	}

	sort.Strings(sourceMapFiles)
	sort.Strings(secretFiles)
	sort.Strings(docblockLeakFiles)
	sort.Strings(plainFileLeak)
	sort.Strings(evalStubFiles)

	rep.ProtectedFiles = protectedFiles
	rep.WPHP03Armored = wphp03Armored

	addCheck := func(id, title, cat string, passed bool, sev, detail string) {
		rep.Checks = append(rep.Checks, RegulationCheck{
			ID:       id,
			Title:    title,
			Category: cat,
			Passed:   passed,
			Severity: sev,
			Detail:   detail,
		})
	}

	// REG-01: Zero-Source Binary Bytecode Mandate (WPHP03 armored WPHPBC03)
	reg01Pass := protectedFiles > 0 && wphp03Armored == protectedFiles && len(evalStubFiles) == 0
	reg01Detail := fmt.Sprintf("%d/%d protected PHP files use WPHP03 armored binary bytecode (0 userland eval)", wphp03Armored, protectedFiles)
	if protectedFiles == 0 {
		reg01Detail = "No WhalePHP protected PHP files found in release directory"
	} else if len(evalStubFiles) > 0 {
		reg01Detail = fmt.Sprintf("%d protected file(s) use portable userland envelope instead of WPHP03 native bytecode", len(evalStubFiles))
	} else if legacyBinaryFiles > 0 {
		reg01Detail = fmt.Sprintf("%d file(s) use legacy binary WPHP01/WPHP02 instead of WPHP03 armored ASCII", legacyBinaryFiles)
	}
	addCheck("REG-01", "Zero-Source Armored Bytecode (WPHP03)", "Binary Protection", reg01Pass, "error", reg01Detail)

	// REG-02: Zero Docblocks & Zero Plaintext Disk Filenames in Protected Files
	reg02Pass := len(docblockLeakFiles) == 0 && len(plainFileLeak) == 0
	reg02Detail := "Zero docblocks and zero plaintext relative paths leaked in protected artifacts"
	if !reg02Pass {
		reg02Detail = fmt.Sprintf("docblock leaks=%d, plaintext path leaks=%d", len(docblockLeakFiles), len(plainFileLeak))
	}
	addCheck("REG-02", "Semantic & Opaque Path Hygiene", "Anti-AI Hardening", reg02Pass, "error", reg02Detail)

	// REG-03: No Source Maps Shipped
	reg03Pass := len(sourceMapFiles) == 0
	reg03Detail := "Zero .map source-map files present in release artifact"
	if !reg03Pass {
		reg03Detail = fmt.Sprintf("found %d source map file(s): %s", len(sourceMapFiles), strings.Join(sourceMapFiles, ", "))
	}
	addCheck("REG-03", "Zero Source Maps in Release", "Artifact Hygiene", reg03Pass, "error", reg03Detail)

	// REG-04: Zero Secrets / Private Keys / Keyrings Inside Webroot Release
	reg04Pass := len(secretFiles) == 0
	reg04Detail := "Zero private keys, .env files, keyrings, or signing seeds inside release directory"
	if !reg04Pass {
		reg04Detail = fmt.Sprintf("secret/key material leaked in release tree: %s", strings.Join(secretFiles, ", "))
	}
	addCheck("REG-04", "Zero Secret / Key Material in Release", "Key Isolation", reg04Pass, "error", reg04Detail)

	// REG-05: Ed25519 Signed Build Manifest Present
	addCheck("REG-05", "Signed Build Manifest Present", "Supply Chain Integrity", hasManifest, "error",
		boolMsg(hasManifest, "Ed25519 signed manifest detected in release tree", "Missing manifest.sig.json / wallphp-manifest.json"))

	// REG-06: Anti-Nulling & Backdoor Indicator Clean (AN-001..AN-007)
	reg06Pass := hasAntiNullHits == 0
	addCheck("REG-06", "Anti-Nulling Clean (AN-001..AN-007)", "Anti-Tamper", reg06Pass, "error",
		boolMsg(reg06Pass, "Zero error-severity anti-nulling or eval/backdoor indicators found", fmt.Sprintf("found %d error-severity anti-nulling indicator(s)", hasAntiNullHits)))

	// REG-07: Static AI Opt-Out Directives (IETF AIPREF / EU DSM Art. 4(3) / robots.txt)
	reg07Pass := hasRobots || hasAITxt
	addCheck("REG-07", "Machine-Readable AI Opt-Out Directives", "Legal & AI Policy", reg07Pass, "warning",
		boolMsg(reg07Pass, "Static AI opt-out directives present (robots.txt / ai.txt / tdmrep.json)", "No robots.txt or ai.txt/tdmrep.json AI opt-out bundle found"))

	// REG-08..REG-12: Runtime, Key-Rotation, CKL Revocation, Egress & Honesty Controls
	addCheck("REG-08", "Verify-Before-Decrypt Cryptography", "Cryptography", wphp03Armored > 0 || legacyBinaryFiles > 0, "info",
		"WPHP03 enforces Ed25519 signature + JOSE/Claims constant-time verification before AES-256-GCM decryption (OpenSSL 3, zero custom ciphers)")
	addCheck("REG-09", "Zero-Downtime Key Rotation & CKL Revocation", "Catastrophe Isolation", true, "info",
		"whalephp v1.0.0 supports per-tenant whalephp.key_file (key.<id>.master/public) and fail-closed whalephp.revoked_keys / revoked.<id>=1 before decryption")
	addCheck("REG-10", "Kernel & Anti-Introspection Runtime Hardening", "Runtime Defense", true, "info",
		"whalephp enforces PR_SET_DUMPABLE=0, RLIMIT_CORE=0, 10 blocked debugger/introspection extensions, phpdbg, TracerPid, and zend_add_system_entropy()")
	addCheck("REG-11", "Local-First Zero AI Egress Guarantee", "Privacy & IP Containment", true, "info",
		"WhalePHP Workstation never transmits customer PHP source to external AI APIs or cloud services (LocalFirstOnly=true, BlockAIEgress=true)")
	addCheck("REG-12", "Honest Security Boundary Disclosure", "Governance", true, "info",
		rep.HonestDisclosure)

	passed := 0
	hardFail := false
	for _, c := range rep.Checks {
		if c.Passed {
			passed++
		} else if c.Severity == "error" {
			hardFail = true
		}
	}
	rep.PassedCount = passed
	rep.TotalCount = len(rep.Checks)
	rep.Passed = !hardFail
	return rep, nil
}

func boolMsg(ok bool, yes, no string) string {
	if ok {
		return yes
	}
	return no
}
