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
	"runtime"
	"strings"
	"testing"

	"github.com/fastunlocker2016/whalephp/internal/plugins"
)

func sha256HexBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func writeSignedSkillPackFixture(
	t *testing.T,
	priv ed25519.PrivateKey,
	keyID string,
	files map[string][]byte,
	manifestOverrides func(*SkillPackManifest),
) (string, SkillPackManifest, []byte) {
	t.Helper()

	dir := t.TempDir()
	var declared []SkillPackFile
	for rel, content := range files {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("MkdirAll(%s): %v", rel, err)
		}
		if err := os.WriteFile(full, content, 0o644); err != nil {
			t.Fatalf("WriteFile(%s): %v", rel, err)
		}
		declared = append(declared, SkillPackFile{
			Path:   rel,
			SHA256: sha256HexBytes(content),
		})
	}

	m := SkillPackManifest{
		SchemaVersion:     1,
		SkillID:           "pack.security-verified",
		Name:              "Security Verified Skill Pack",
		Version:           "1.2.3",
		Tier:              "declarative-pack",
		RuntimeHost:       "desktop",
		MinWallphpVersion: "0.1.0",
		TrustMode:         "signed",
		Description:       "Signed declarative skill pack fixture.",
		Capabilities:      []plugins.Capability{plugins.CapFSRead, plugins.CapPolicyAI},
		Files:             declared,
	}
	if manifestOverrides != nil {
		manifestOverrides(&m)
	}

	signed, err := SignSkillPackManifest(m, keyID, priv)
	if err != nil {
		t.Fatalf("SignSkillPackManifest: %v", err)
	}
	raw, err := json.MarshalIndent(signed, "", "  ")
	if err != nil {
		t.Fatalf("MarshalIndent: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "skill.manifest.json"), raw, 0o644); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
	return dir, signed, raw
}

func TestSignedSkillPackVerificationMatrix(t *testing.T) {
	t.Parallel()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	wrongPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey wrong: %v", err)
	}
	const kid = "kid-skill-2026"
	trusted := map[string]ed25519.PublicKey{kid: pub}

	skillMD := []byte("# Hardening Skill\n\nVerify strict opt-out headers and checksum pinning.\n")
	nestedMD := []byte("# Notes\n\nNested declarative reference.\n")

	t.Run("valid Ed25519 signature and matching SHA-256 passes", func(t *testing.T) {
		dir, _, _ := writeSignedSkillPackFixture(t, priv, kid, map[string][]byte{
			"SKILL.md":      skillMD,
			"docs/NOTES.md": nestedMD,
		}, nil)

		loaded, err := LoadSkillPackWithOptions(dir, trusted, LoadOptions{
			RequireSignature: true,
			RuntimeHost:      "desktop",
		})
		if err != nil {
			t.Fatalf("valid signed pack failed: %v", err)
		}
		if !loaded.SignatureVerified || loaded.TrustLevel != plugins.TrustVerified {
			t.Fatalf("unexpected trust result: %+v", loaded)
		}
	})

	t.Run("single tampered byte in skill markdown fails closed", func(t *testing.T) {
		dir, _, _ := writeSignedSkillPackFixture(t, priv, kid, map[string][]byte{
			"SKILL.md": skillMD,
		}, nil)

		tampered := append([]byte(nil), skillMD...)
		tampered[len(tampered)-2] ^= 0x01
		if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), tampered, 0o644); err != nil {
			t.Fatal(err)
		}

		if _, err := LoadSkillPackWithOptions(dir, trusted, LoadOptions{RequireSignature: true}); !errors.Is(err, ErrInvalidSkillPack) {
			t.Fatalf("tampered single byte: got %v, want ErrInvalidSkillPack", err)
		}
	})

	t.Run("missing listed file fails closed", func(t *testing.T) {
		dir, _, _ := writeSignedSkillPackFixture(t, priv, kid, map[string][]byte{
			"SKILL.md":      skillMD,
			"docs/NOTES.md": nestedMD,
		}, nil)

		if err := os.Remove(filepath.Join(dir, "docs", "NOTES.md")); err != nil {
			t.Fatal(err)
		}

		if _, err := LoadSkillPackWithOptions(dir, trusted, LoadOptions{RequireSignature: true}); !errors.Is(err, ErrInvalidSkillPack) {
			t.Fatalf("missing listed file: got %v, want ErrInvalidSkillPack", err)
		}
	})

	t.Run("unexpected extra file at root fails closed", func(t *testing.T) {
		dir, _, _ := writeSignedSkillPackFixture(t, priv, kid, map[string][]byte{
			"SKILL.md": skillMD,
		}, nil)

		if err := os.WriteFile(filepath.Join(dir, "INJECTED.md"), []byte("# Unlisted prompt override\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		if _, err := LoadSkillPackWithOptions(dir, trusted, LoadOptions{RequireSignature: true}); !errors.Is(err, ErrInvalidSkillPack) {
			t.Fatalf("unexpected extra root file: got %v, want ErrInvalidSkillPack", err)
		}
	})

	t.Run("unexpected extra file in subdirectory fails closed", func(t *testing.T) {
		dir, _, _ := writeSignedSkillPackFixture(t, priv, kid, map[string][]byte{
			"SKILL.md": skillMD,
		}, nil)

		subDir := filepath.Join(dir, "nested")
		if err := os.MkdirAll(subDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(subDir, "unlisted.json"), []byte(`{"rogue":true}`), 0o644); err != nil {
			t.Fatal(err)
		}

		if _, err := LoadSkillPackWithOptions(dir, trusted, LoadOptions{RequireSignature: true}); !errors.Is(err, ErrInvalidSkillPack) {
			t.Fatalf("unexpected extra nested file: got %v, want ErrInvalidSkillPack", err)
		}
	})

	t.Run("wrong Ed25519 public key fails closed", func(t *testing.T) {
		dir, signed, _ := writeSignedSkillPackFixture(t, priv, kid, map[string][]byte{
			"SKILL.md": skillMD,
		}, nil)

		wrongTrusted := map[string]ed25519.PublicKey{kid: wrongPub}
		if _, err := LoadSkillPackWithOptions(dir, wrongTrusted, LoadOptions{RequireSignature: true}); !errors.Is(err, ErrSkillPackSignature) {
			t.Fatalf("wrong public key: got %v, want ErrSkillPackSignature", err)
		}
		if _, err := LoadSkillPackWithOptions(dir, map[string]ed25519.PublicKey{"other-kid": pub}, LoadOptions{RequireSignature: true}); !errors.Is(err, ErrSkillPackSignature) {
			t.Fatalf("unknown key_id: got %v, want ErrSkillPackSignature", err)
		}
		if err := VerifySkillPackSignature(signed, []byte("short-key")); !errors.Is(err, ErrSkillPackSignature) {
			t.Fatalf("short public key: got %v, want ErrSkillPackSignature", err)
		}
		// Corrupt signature_base64 after signing.
		badSig := signed
		badSig.SignatureBase64 = "not-valid-base64!!!"
		if err := VerifySkillPackSignature(badSig, pub); !errors.Is(err, ErrSkillPackSignature) {
			t.Fatalf("corrupted base64 signature: got %v, want ErrSkillPackSignature", err)
		}
	})

	t.Run("detached raw 64-byte binary skill.manifest.sig valid and tampered", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), skillMD, 0o644); err != nil {
			t.Fatal(err)
		}
		m := SkillPackManifest{
			SchemaVersion:     1,
			SkillID:           "pack.detached-raw",
			Name:              "Detached Raw Pack",
			Version:           "1.0.0",
			Tier:              "declarative-pack",
			RuntimeHost:       "desktop",
			MinWallphpVersion: "0.1.0",
			TrustMode:         "signed",
			Description:       "Detached binary signature test.",
			Capabilities:      []plugins.Capability{plugins.CapFSRead},
			SigningKeyID:      kid,
			Files:             []SkillPackFile{{Path: "SKILL.md", SHA256: sha256HexBytes(skillMD)}},
		}
		rawM, _ := json.MarshalIndent(m, "", "  ")
		if err := os.WriteFile(filepath.Join(dir, "skill.manifest.json"), rawM, 0o644); err != nil {
			t.Fatal(err)
		}
		rawSig := ed25519.Sign(priv, rawM)
		if err := os.WriteFile(filepath.Join(dir, "skill.manifest.sig"), rawSig, 0o644); err != nil {
			t.Fatal(err)
		}
		if loaded, err := LoadSkillPackWithOptions(dir, trusted, LoadOptions{RequireSignature: true}); err != nil || !loaded.SignatureVerified {
			t.Fatalf("raw binary detached sig failed: %+v err=%v", loaded, err)
		}
		// Wrong key rejects detached sig.
		if _, err := LoadSkillPackWithOptions(dir, map[string]ed25519.PublicKey{kid: wrongPub}, LoadOptions{RequireSignature: true}); !errors.Is(err, ErrSkillPackSignature) {
			t.Fatalf("detached wrong key: got %v, want ErrSkillPackSignature", err)
		}
		// Malformed detached sig rejects.
		if err := os.WriteFile(filepath.Join(dir, "skill.manifest.sig"), []byte("bad-sig"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadSkillPackWithOptions(dir, trusted, LoadOptions{RequireSignature: true}); !errors.Is(err, ErrSkillPackSignature) {
			t.Fatalf("malformed detached sig: got %v, want ErrSkillPackSignature", err)
		}
	})

	t.Run("invalid and disallowed capability scopes rejected", func(t *testing.T) {
		capCases := []struct {
			name        string
			runtimeHost string
			activeHost  string
			caps        []plugins.Capability
			wantErr     error
		}{
			{"unknown_shell_exec", "desktop", "desktop", []plugins.Capability{"shell:exec"}, ErrSkillPackCapability},
			{"unknown_net_all", "owner-api", "owner-api", []plugins.Capability{"net:all"}, ErrSkillPackCapability},
			{"payment_webhook_on_desktop_manifest", "desktop", "", []plugins.Capability{plugins.CapPaymentWebhook}, ErrSkillPackCapability},
			{"payment_webhook_both_on_desktop_host", "both", "desktop", []plugins.Capability{plugins.CapPaymentWebhook}, ErrSkillPackCapability},
			{"desktop_pack_on_owner_api_host", "desktop", "owner-api", []plugins.Capability{plugins.CapFSRead}, ErrSkillPackCapability},
			{"duplicate_capability", "desktop", "desktop", []plugins.Capability{plugins.CapFSRead, plugins.CapFSRead}, ErrInvalidSkillPack},
		}

		for _, tc := range capCases {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), skillMD, 0o644); err != nil {
				t.Fatal(err)
			}
			m := SkillPackManifest{
				SchemaVersion:     1,
				SkillID:           "pack.cap-test",
				Name:              "Cap Test",
				Version:           "1.0.0",
				Tier:              "declarative-pack",
				RuntimeHost:       tc.runtimeHost,
				MinWallphpVersion: "0.1.0",
				TrustMode:         "built-in",
				Description:       "Capability boundary check.",
				Capabilities:      tc.caps,
				Files:             []SkillPackFile{{Path: "SKILL.md", SHA256: sha256HexBytes(skillMD)}},
			}
			raw, _ := json.Marshal(m)
			if err := os.WriteFile(filepath.Join(dir, "skill.manifest.json"), raw, 0o644); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadSkillPackWithOptions(dir, trusted, LoadOptions{RuntimeHost: tc.activeHost}); !errors.Is(err, tc.wantErr) {
				t.Fatalf("case %s: got %v, want %v", tc.name, err, tc.wantErr)
			}
		}
	})
}

func TestSkillPackPathTraversalSchemaAndAgentSkillBoundaries(t *testing.T) {
	t.Parallel()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_ = pub

	// 1. SignSkillPackManifest input validation.
	baseM := SkillPackManifest{
		SchemaVersion: 1,
		SkillID:       "pack.valid",
		Name:          "Valid",
		Version:       "1.0.0",
		Tier:          "declarative-pack",
		RuntimeHost:   "desktop",
		Description:   "Valid pack",
	}
	if _, err := SignSkillPackManifest(baseM, "", priv); !errors.Is(err, ErrInvalidSkillPack) {
		t.Fatalf("SignSkillPackManifest empty keyID: %v", err)
	}
	if _, err := SignSkillPackManifest(baseM, "kid", []byte("short")); !errors.Is(err, ErrSkillPackSignature) {
		t.Fatalf("SignSkillPackManifest short priv: %v", err)
	}

	// 2. validatePackRelPath rejects traversal, absolute, drive, backslash, non-canonical, and NUL paths.
	for _, badPath := range []string{
		"",
		"../escape.md",
		"a/../../escape.md",
		"/etc/passwd",
		"~/secret.md",
		"C:/Windows/win.ini",
		`sub\file.md`,
		"./README.md",
		"sub//README.md",
		"bad\x00.md",
	} {
		if err := validatePackRelPath(badPath); !errors.Is(err, ErrInvalidSkillPack) {
			t.Fatalf("validatePackRelPath(%q) = %v, want ErrInvalidSkillPack", badPath, err)
		}
	}

	// 3. Manifest schema negative cases.
	badManifests := []SkillPackManifest{
		{SchemaVersion: 2, SkillID: "pack.a", Name: "A", Version: "1", Tier: "declarative-pack", RuntimeHost: "desktop", Description: "D"},
		{SchemaVersion: 1, SkillID: "INVALID_ID", Name: "A", Version: "1", Tier: "declarative-pack", RuntimeHost: "desktop", Description: "D"},
		{SchemaVersion: 1, SkillID: "pack.a", Name: "", Version: "1", Tier: "declarative-pack", RuntimeHost: "desktop", Description: "D"},
		{SchemaVersion: 1, SkillID: "pack.a", Name: "A", Version: "", Tier: "declarative-pack", RuntimeHost: "desktop", Description: "D"},
		{SchemaVersion: 1, SkillID: "pack.a", Name: "A", Version: "1", Tier: "wasm", RuntimeHost: "desktop", Description: "D"},
		{SchemaVersion: 1, SkillID: "pack.a", Name: "A", Version: "1", Tier: "declarative-pack", RuntimeHost: "cloud", Description: "D"},
		{SchemaVersion: 1, SkillID: "pack.a", Name: "A", Version: "1", Tier: "declarative-pack", RuntimeHost: "desktop", Description: ""},
		{SchemaVersion: 1, SkillID: "pack.a", Name: "A", Version: "1", Tier: "declarative-pack", RuntimeHost: "desktop", Description: "D", TrustMode: "unsigned"},
		{SchemaVersion: 1, SkillID: "pack.a", Name: "A", Version: "1", Tier: "declarative-pack", RuntimeHost: "desktop", Description: "D", Files: []SkillPackFile{{Path: "README.md", SHA256: "UPPERCASE_BAD"}}},
		{SchemaVersion: 1, SkillID: "pack.a", Name: "A", Version: "1", Tier: "declarative-pack", RuntimeHost: "desktop", Description: "D", Files: []SkillPackFile{{Path: "README.md"}, {Path: "README.md"}}},
	}
	for i, bm := range badManifests {
		if err := validateSkillPackManifest(bm, ""); !errors.Is(err, ErrInvalidSkillPack) {
			t.Fatalf("badManifest[%d]: got %v, want ErrInvalidSkillPack", i, err)
		}
	}

	// 4. Empty / NUL path on LoadSkillPack & ValidateAgentSkillDir.
	if _, err := LoadSkillPack("", nil); !errors.Is(err, ErrInvalidSkillPack) {
		t.Fatalf("LoadSkillPack empty dir: %v", err)
	}
	if _, err := LoadSkillPack("dir\x00bad", nil); !errors.Is(err, ErrInvalidSkillPack) {
		t.Fatalf("LoadSkillPack NUL dir: %v", err)
	}
	if _, err := ValidateAgentSkillDir(""); !errors.Is(err, ErrInvalidAgentSkill) {
		t.Fatalf("ValidateAgentSkillDir empty: %v", err)
	}
	if _, err := ValidateAgentSkillDir("dir\x00bad"); !errors.Is(err, ErrInvalidAgentSkill) {
		t.Fatalf("ValidateAgentSkillDir NUL: %v", err)
	}

	// 5. AgentSkill YAML block scalar, quotes, comments, exact 500-line boundary, and malformed YAML.
	root := t.TempDir()
	// Regular file in root is skipped by LoadAgentSkillsRoot.
	if err := os.WriteFile(filepath.Join(root, "README.md"), []byte("root readme"), 0o644); err != nil {
		t.Fatal(err)
	}
	validBlockDir := filepath.Join(root, "block-scalar-skill")
	if err := os.MkdirAll(validBlockDir, 0o755); err != nil {
		t.Fatal(err)
	}
	blockContent := "---\r\n" +
		"# comment line\r\n" +
		"name: 'block-scalar-skill'\r\n" +
		"license: \"MIT\"\r\n" +
		"metadata:\r\n" +
		"  nested_key: ignored\r\n" +
		"description: >-\r\n" +
		"  First line of description\r\n" +
		"  second line of description\r\n" +
		"---\r\n" +
		strings.Repeat("body line\r\n", 490) // total = 10 + 490 = 500 lines exact boundary!
	if err := os.WriteFile(filepath.Join(validBlockDir, "SKILL.md"), []byte(blockContent), 0o644); err != nil {
		t.Fatal(err)
	}
	loadedAgents, err := LoadAgentSkillsRoot(root)
	if err != nil || len(loadedAgents) != 1 {
		t.Fatalf("LoadAgentSkillsRoot block scalar: %+v err=%v", loadedAgents, err)
	}
	if loadedAgents[0].LineCount != 500 || loadedAgents[0].License != "MIT" || !strings.Contains(loadedAgents[0].Description, "second line") {
		t.Fatalf("unexpected AgentSkill metadata: %+v", loadedAgents[0])
	}

	// Malformed frontmatter cases + NUL byte inside SKILL.md.
	for _, tc := range []struct {
		name    string
		content string
	}{
		{"no_opening_delim", "name: x\n---\n"},
		{"no_closing_delim", "---\nname: x\ndescription: y\n"},
		{"missing_colon", "---\nname: x\ninvalid_line_without_colon\n---\n"},
		{"nul_byte_in_file", "---\nname: nul-test\ndescription: bad\x00desc\n---\n"},
	} {
		d := filepath.Join(t.TempDir(), tc.name)
		_ = os.MkdirAll(d, 0o755)
		_ = os.WriteFile(filepath.Join(d, "SKILL.md"), []byte(tc.content), 0o644)
		if _, err := ValidateAgentSkillDir(d); !errors.Is(err, ErrInvalidAgentSkill) {
			t.Fatalf("AgentSkill case %s: got %v, want ErrInvalidAgentSkill", tc.name, err)
		}
	}

	// Symlink rejection in skill pack and agent skill root (Unix/POSIX).
	if runtime.GOOS != "windows" {
		symRoot := t.TempDir()
		target := t.TempDir()
		if err := os.Symlink(target, filepath.Join(symRoot, "linked-skill")); err == nil {
			if _, err := LoadAgentSkillsRoot(symRoot); !errors.Is(err, ErrInvalidAgentSkill) {
				t.Fatalf("expected symlink rejection in LoadAgentSkillsRoot, got %v", err)
			}
			if _, err := LoadSkillPacksRoot(symRoot, nil, LoadOptions{}); !errors.Is(err, ErrInvalidSkillPack) {
				t.Fatalf("expected symlink rejection in LoadSkillPacksRoot, got %v", err)
			}
		}

		// Symlink inside a skill pack directory rejected.
		packDir, _, _ := writeSignedSkillPackFixture(t, priv, "kid-sym", map[string][]byte{
			"SKILL.md": []byte("# Ok\n"),
		}, nil)
		outside := filepath.Join(t.TempDir(), "outside.md")
		_ = os.WriteFile(outside, []byte("secret"), 0o644)
		if err := os.Symlink(outside, filepath.Join(packDir, "link.md")); err == nil {
			if _, err := LoadSkillPackWithOptions(packDir, map[string]ed25519.PublicKey{"kid-sym": pub}, LoadOptions{RequireSignature: true}); !errors.Is(err, ErrInvalidSkillPack) {
				t.Fatalf("expected symlink inside pack rejected, got %v", err)
			}
		}
	}

	// Verify base64 signature verification helper rejects empty key_id / signature.
	if err := VerifySkillPackSignature(SkillPackManifest{SigningKeyID: "", SignatureBase64: base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))}, pub); !errors.Is(err, ErrSkillPackSignature) {
		t.Fatalf("empty signing_key_id in VerifySkillPackSignature: %v", err)
	}
}
