package skills

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fastunlocker2016/whalephp/internal/plugins"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	// internal/skills -> repo root is ../..
	return filepath.Clean(filepath.Join(wd, "..", ".."))
}

func TestValidateRealWorkspaceAgentSkills(t *testing.T) {
	skillsRoot := filepath.Join(repoRoot(t), ".agents", "skills")
	loaded, err := LoadAgentSkillsRoot(skillsRoot)
	if err != nil {
		t.Fatalf("LoadAgentSkillsRoot(%s) failed: %v", skillsRoot, err)
	}
	if len(loaded) < 5 {
		t.Fatalf("expected at least 5 real wallphp-* workspace skills, got %d", len(loaded))
	}

	found := make(map[string]bool, len(loaded))
	for _, s := range loaded {
		found[s.Name] = true
		if s.Description == "" || s.LineCount <= 0 || s.LineCount > MaxAgentSkillLines {
			t.Errorf("unexpected skill metadata for %q: %+v", s.Name, s)
		}
	}
	for _, want := range []string{
		"wallphp-architecture",
		"wallphp-billing-licensing",
		"wallphp-php-compat",
		"wallphp-release-gate",
		"wallphp-security-audit",
	} {
		if !found[want] {
			t.Errorf("expected real workspace skill %q to be validated", want)
		}
	}
}

func TestValidateAgentSkillDirNegativeCases(t *testing.T) {
	writeSkill := func(dirName, content string) string {
		t.Helper()
		dir := filepath.Join(t.TempDir(), dirName)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return dir
	}

	// 1. Bad name format (uppercase / underscore).
	badNameDir := writeSkill("Bad_Skill", "---\nname: Bad_Skill\ndescription: invalid name\n---\n# Title\n")
	if _, err := ValidateAgentSkillDir(badNameDir); !errors.Is(err, ErrInvalidAgentSkill) {
		t.Fatalf("expected ErrInvalidAgentSkill for bad name, got %v", err)
	}

	// 2. Folder name mismatch.
	mismatchDir := writeSkill("my-folder", "---\nname: different-name\ndescription: mismatch\n---\n# Title\n")
	if _, err := ValidateAgentSkillDir(mismatchDir); !errors.Is(err, ErrInvalidAgentSkill) {
		t.Fatalf("expected ErrInvalidAgentSkill for folder mismatch, got %v", err)
	}

	// 3. Empty description.
	emptyDescDir := writeSkill("empty-desc", "---\nname: empty-desc\ndescription:\n---\n# Title\n")
	if _, err := ValidateAgentSkillDir(emptyDescDir); !errors.Is(err, ErrInvalidAgentSkill) {
		t.Fatalf("expected ErrInvalidAgentSkill for empty description, got %v", err)
	}

	// 4. Exceeds 500 lines.
	longContent := "---\nname: too-long\ndescription: valid description\n---\n" + strings.Repeat("line\n", 505)
	longDir := writeSkill("too-long", longContent)
	if _, err := ValidateAgentSkillDir(longDir); !errors.Is(err, ErrInvalidAgentSkill) {
		t.Fatalf("expected ErrInvalidAgentSkill for >500 lines, got %v", err)
	}

	// 5. Missing SKILL.md.
	missingDir := filepath.Join(t.TempDir(), "no-skill-file")
	if err := os.MkdirAll(missingDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateAgentSkillDir(missingDir); !errors.Is(err, ErrInvalidAgentSkill) {
		t.Fatalf("expected ErrInvalidAgentSkill when SKILL.md missing, got %v", err)
	}
}

func TestLoadRealBuiltInSkillPacks(t *testing.T) {
	packsRoot := filepath.Join(repoRoot(t), "skills")
	packs, err := LoadSkillPacksRoot(packsRoot, nil, LoadOptions{})
	if err != nil {
		t.Fatalf("LoadSkillPacksRoot(%s) failed: %v", packsRoot, err)
	}
	if len(packs) != 4 {
		t.Fatalf("expected 4 built-in declarative skill packs under skills/, got %d", len(packs))
	}

	seen := make(map[string]LoadedSkillPack, len(packs))
	for _, p := range packs {
		seen[p.Manifest.SkillID] = p
		if p.TrustLevel != plugins.TrustBuiltIn {
			t.Errorf("expected built-in trust level for %q, got %q", p.Manifest.SkillID, p.TrustLevel)
		}
	}

	for _, wantID := range []string{
		"pack.laravel-architecture",
		"pack.ai-policy-hardening",
		"pack.payment-mor-integration",
		"pack.php-runtime-validation",
	} {
		if _, ok := seen[wantID]; !ok {
			t.Errorf("missing built-in skill pack %q", wantID)
		}
	}

	// Desktop host check must reject owner-api payment-mor-integration pack!
	paymentDir := filepath.Join(packsRoot, "payment-mor-integration")
	if _, err := LoadSkillPackWithOptions(paymentDir, nil, LoadOptions{RuntimeHost: "desktop"}); !errors.Is(err, ErrSkillPackCapability) {
		t.Fatalf("expected desktop host to reject payment-mor-integration pack, got %v", err)
	}

	// RequireSignature mode must reject unsigned built-in pack (prevents third-party spoofing trust_mode=built-in).
	laravelDir := filepath.Join(packsRoot, "laravel-architecture")
	if _, err := LoadSkillPackWithOptions(laravelDir, nil, LoadOptions{RequireSignature: true}); !errors.Is(err, ErrSkillPackSignature) {
		t.Fatalf("expected ErrSkillPackSignature in RequireSignature mode for unsigned pack, got %v", err)
	}
}

func TestSignedThirdPartySkillPackAndNegativeCases(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	_, wrongPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey wrong: %v", err)
	}
	trusted := map[string]ed25519.PublicKey{"kid_thirdparty_2026": pub}

	packDir := t.TempDir()
	readmeBytes := []byte("# Custom Declarative Pack\n")
	sum := sha256.Sum256(readmeBytes)
	readmeHash := hex.EncodeToString(sum[:])
	if err := os.WriteFile(filepath.Join(packDir, "README.md"), readmeBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	unsigned := SkillPackManifest{
		SchemaVersion:     1,
		SkillID:           "pack.custom-audit",
		Name:              "Custom Audit Pack",
		Version:           "1.0.0",
		Tier:              "declarative-pack",
		RuntimeHost:       "desktop",
		MinWallphpVersion: "0.1.0",
		TrustMode:         "signed",
		Description:       "Third-party signed declarative pack.",
		Capabilities:      []plugins.Capability{plugins.CapFSRead, plugins.CapReportExport},
		Files: []SkillPackFile{
			{Path: "README.md", SHA256: readmeHash},
		},
	}

	signed, err := SignSkillPackManifest(unsigned, "kid_thirdparty_2026", priv)
	if err != nil {
		t.Fatalf("SignSkillPackManifest: %v", err)
	}
	rawSigned, err := json.MarshalIndent(signed, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	manifestFile := filepath.Join(packDir, "skill.manifest.json")
	if err := os.WriteFile(manifestFile, rawSigned, 0o644); err != nil {
		t.Fatal(err)
	}

	// Happy path: LoadSkillPackWithOptions with RequireSignature=true passes.
	loaded, err := LoadSkillPackWithOptions(packDir, trusted, LoadOptions{
		RequireSignature: true,
		RuntimeHost:      "desktop",
	})
	if err != nil {
		t.Fatalf("LoadSkillPackWithOptions valid signed pack failed: %v", err)
	}
	if !loaded.SignatureVerified || loaded.TrustLevel != plugins.TrustVerified {
		t.Fatalf("expected verified trust level, got %+v", loaded)
	}

	// Also verify detached skill.manifest.sig flow.
	detachedDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(detachedDir, "README.md"), readmeBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	detachedManifest := unsigned
	detachedManifest.SigningKeyID = "kid_thirdparty_2026"
	rawDetached, err := json.MarshalIndent(detachedManifest, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(detachedDir, "skill.manifest.json"), rawDetached, 0o644); err != nil {
		t.Fatal(err)
	}
	detachedSig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, rawDetached))
	if err := os.WriteFile(filepath.Join(detachedDir, "skill.manifest.sig"), []byte(detachedSig), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, err := LoadSkillPackWithOptions(detachedDir, trusted, LoadOptions{RequireSignature: true}); err != nil || !got.SignatureVerified {
		t.Fatalf("expected detached skill.manifest.sig to verify, got %+v err=%v", got, err)
	}

	// Negative 1: wrong signature rejected.
	badSigManifest, err := SignSkillPackManifest(unsigned, "kid_thirdparty_2026", wrongPriv)
	if err != nil {
		t.Fatal(err)
	}
	rawBadSig, _ := json.Marshal(badSigManifest)
	if err := os.WriteFile(manifestFile, rawBadSig, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSkillPack(packDir, trusted); !errors.Is(err, ErrSkillPackSignature) {
		t.Fatalf("expected ErrSkillPackSignature for wrong key, got %v", err)
	}

	// Restore valid manifest, then tamper README.md -> SHA-256 pinning rejects it!
	if err := os.WriteFile(manifestFile, rawSigned, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(packDir, "README.md"), []byte("# Tampered!\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSkillPack(packDir, trusted); !errors.Is(err, ErrInvalidSkillPack) {
		t.Fatalf("expected ErrInvalidSkillPack on tampered file hash, got %v", err)
	}

	// Restore README.md, drop forbidden shell script inside declarative pack -> rejected!
	if err := os.WriteFile(filepath.Join(packDir, "README.md"), readmeBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(packDir, "hook.sh"), []byte("#!/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSkillPack(packDir, trusted); !errors.Is(err, ErrInvalidSkillPack) {
		t.Fatalf("expected ErrInvalidSkillPack for executable .sh in declarative pack, got %v", err)
	}
	_ = os.Remove(filepath.Join(packDir, "hook.sh"))

	// Negative: unknown capability in manifest rejected.
	badCap := unsigned
	badCap.Capabilities = []plugins.Capability{plugins.Capability("shell:exec")}
	rawBadCap, _ := json.Marshal(badCap)
	if err := os.WriteFile(manifestFile, rawBadCap, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSkillPack(packDir, trusted); !errors.Is(err, ErrSkillPackCapability) {
		t.Fatalf("expected ErrSkillPackCapability for invalid capability, got %v", err)
	}
}
