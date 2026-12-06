package skills

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/fastunlocker2016/whalephp/internal/plugins"
)

const (
	skillPackDomainPrefix       = "wallphp.skillpack.v1\n"
	maxSkillManifestBytes int64 = 512 * 1024
	maxSkillPackFileBytes int64 = 4 * 1024 * 1024
)

var (
	// ErrInvalidSkillPack indicates malformed metadata, unsafe paths, or disallowed files in a Skill Pack.
	ErrInvalidSkillPack = errors.New("skills: invalid skill pack")
	// ErrSkillPackSignature indicates missing or failed Ed25519 verification on a Skill Pack.
	ErrSkillPackSignature = errors.New("skills: skill pack signature verification failed")
	// ErrSkillPackCapability indicates an unknown or host-disallowed capability in a Skill Pack.
	ErrSkillPackCapability = errors.New("skills: disallowed skill pack capability")

	reSkillPackID = regexp.MustCompile(`^[a-z0-9]+([._-][a-z0-9]+)*$`)
)

var disallowedDeclarativeExts = map[string]struct{}{
	".so":    {},
	".dll":   {},
	".dylib": {},
	".exe":   {},
	".bat":   {},
	".cmd":   {},
	".ps1":   {},
	".sh":    {},
	".wasm":  {},
	".phar":  {},
}

// SkillPackFile pins a declarative file inside a WALLPHP Skill Pack by path and SHA-256.
type SkillPackFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256,omitempty"`
}

// SkillPackManifest is the canonical schema for WALLPHP Declarative Skill Packs (`skill.manifest.json`).
type SkillPackManifest struct {
	SchemaVersion     int                  `json:"schema_version"`
	SkillID           string               `json:"skill_id"`
	Name              string               `json:"name"`
	Version           string               `json:"version"`
	Tier              string               `json:"tier"`
	RuntimeHost       string               `json:"runtime_host"`
	MinWallphpVersion string               `json:"min_wallphp_version"`
	TrustMode         string               `json:"trust_mode"`
	Description       string               `json:"description"`
	Capabilities      []plugins.Capability `json:"capabilities"`
	SigningKeyID      string               `json:"signing_key_id,omitempty"`
	SignatureBase64   string               `json:"signature_base64,omitempty"`
	Files             []SkillPackFile      `json:"files,omitempty"`
	Rules             map[string]any       `json:"rules,omitempty"`
}

type canonicalSkillPackPayload struct {
	SchemaVersion     int                  `json:"schema_version"`
	SkillID           string               `json:"skill_id"`
	Name              string               `json:"name"`
	Version           string               `json:"version"`
	Tier              string               `json:"tier"`
	RuntimeHost       string               `json:"runtime_host"`
	MinWallphpVersion string               `json:"min_wallphp_version"`
	Description       string               `json:"description"`
	Capabilities      []plugins.Capability `json:"capabilities"`
	SigningKeyID      string               `json:"signing_key_id"`
	Files             []SkillPackFile      `json:"files,omitempty"`
}

// LoadOptions configures trust verification and host capability gating when loading Skill Packs.
type LoadOptions struct {
	// RequireSignature enforces Ed25519 signature verification for all packs (mandatory for third-party packs).
	RequireSignature bool
	// RuntimeHost optionally enforces host-specific capability rules (e.g. "desktop" rejects payment:webhook).
	RuntimeHost string
}

// LoadedSkillPack holds a verified WALLPHP Declarative Skill Pack.
type LoadedSkillPack struct {
	Manifest          SkillPackManifest  `json:"manifest"`
	Dir               string             `json:"dir"`
	SignatureVerified bool               `json:"signature_verified"`
	TrustLevel        plugins.TrustLevel `json:"trust_level"`
}

// SignSkillPackManifest signs the canonical skill pack manifest using Ed25519.
func SignSkillPackManifest(manifest SkillPackManifest, keyID string, priv ed25519.PrivateKey) (SkillPackManifest, error) {
	if strings.TrimSpace(keyID) == "" {
		return SkillPackManifest{}, fmt.Errorf("%w: signing_key_id is required", ErrInvalidSkillPack)
	}
	if len(priv) != ed25519.PrivateKeySize {
		return SkillPackManifest{}, fmt.Errorf("%w: invalid Ed25519 private key length", ErrSkillPackSignature)
	}

	out := manifest
	out.SigningKeyID = strings.TrimSpace(keyID)
	out.TrustMode = "signed"

	if err := validateSkillPackManifest(out, ""); err != nil {
		return SkillPackManifest{}, err
	}

	payload, err := canonicalSkillPackBytes(out)
	if err != nil {
		return SkillPackManifest{}, err
	}
	sig := ed25519.Sign(priv, payload)
	out.SignatureBase64 = base64.StdEncoding.EncodeToString(sig)
	return out, nil
}

// VerifySkillPackSignature verifies an inline Ed25519 signature on manifest.
func VerifySkillPackSignature(manifest SkillPackManifest, pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: invalid Ed25519 public key length", ErrSkillPackSignature)
	}
	if strings.TrimSpace(manifest.SigningKeyID) == "" || strings.TrimSpace(manifest.SignatureBase64) == "" {
		return fmt.Errorf("%w: missing signing_key_id or signature_base64", ErrSkillPackSignature)
	}
	sig, err := base64.StdEncoding.DecodeString(manifest.SignatureBase64)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: malformed base64 Ed25519 signature", ErrSkillPackSignature)
	}
	payload, err := canonicalSkillPackBytes(manifest)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrSkillPackSignature, err)
	}
	if !ed25519.Verify(pub, payload, sig) {
		return fmt.Errorf("%w: Ed25519 signature mismatch", ErrSkillPackSignature)
	}
	return nil
}

// LoadSkillPack loads and validates a WALLPHP Declarative Skill Pack from dir.
// Repo-bundled packs with trust_mode="built-in" load without a signature when no signature is attached;
// any pack with trust_mode!="built-in" or attached signature requires Ed25519 verification against trustedKeys.
// For third-party packs, call LoadSkillPackWithOptions with RequireSignature: true.
func LoadSkillPack(dir string, trustedKeys map[string]ed25519.PublicKey) (LoadedSkillPack, error) {
	return LoadSkillPackWithOptions(dir, trustedKeys, LoadOptions{})
}

// LoadSkillPackWithOptions loads and validates a WALLPHP Declarative Skill Pack with explicit policy controls.
func LoadSkillPackWithOptions(dir string, trustedKeys map[string]ed25519.PublicKey, opts LoadOptions) (LoadedSkillPack, error) {
	if strings.TrimSpace(dir) == "" {
		return LoadedSkillPack{}, fmt.Errorf("%w: directory is empty", ErrInvalidSkillPack)
	}
	if strings.ContainsRune(dir, '\x00') {
		return LoadedSkillPack{}, fmt.Errorf("%w: directory contains NUL byte", ErrInvalidSkillPack)
	}

	absDir, err := filepath.Abs(dir)
	if err != nil {
		return LoadedSkillPack{}, fmt.Errorf("%w: resolve dir: %v", ErrInvalidSkillPack, err)
	}
	dirInfo, err := os.Lstat(absDir)
	if err != nil {
		return LoadedSkillPack{}, fmt.Errorf("%w: stat dir: %v", ErrInvalidSkillPack, err)
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return LoadedSkillPack{}, fmt.Errorf("%w: skill pack path must be a regular directory", ErrInvalidSkillPack)
	}
	resolvedDir, err := filepath.EvalSymlinks(absDir)
	if err != nil {
		return LoadedSkillPack{}, fmt.Errorf("%w: resolve symlinks: %v", ErrInvalidSkillPack, err)
	}

	// Refuse symlinks or executable binaries anywhere inside a declarative skill pack directory.
	if err := inspectPackTreeSafety(resolvedDir); err != nil {
		return LoadedSkillPack{}, err
	}

	manifestPath := filepath.Join(resolvedDir, "skill.manifest.json")
	mInfo, err := os.Lstat(manifestPath)
	if err != nil {
		return LoadedSkillPack{}, fmt.Errorf("%w: skill.manifest.json missing: %v", ErrInvalidSkillPack, err)
	}
	if mInfo.Mode()&os.ModeSymlink != 0 || !mInfo.Mode().IsRegular() {
		return LoadedSkillPack{}, fmt.Errorf("%w: skill.manifest.json must be a regular file", ErrInvalidSkillPack)
	}
	rawManifest, err := readBoundedFile(manifestPath, maxSkillManifestBytes)
	if err != nil {
		return LoadedSkillPack{}, fmt.Errorf("%w: read skill.manifest.json: %v", ErrInvalidSkillPack, err)
	}

	var manifest SkillPackManifest
	if err := json.Unmarshal(rawManifest, &manifest); err != nil {
		return LoadedSkillPack{}, fmt.Errorf("%w: parse skill.manifest.json: %v", ErrInvalidSkillPack, err)
	}

	if err := validateSkillPackManifest(manifest, opts.RuntimeHost); err != nil {
		return LoadedSkillPack{}, err
	}

	// Verify pinned files on disk (path safety + SHA-256 digest matching).
	if err := verifyDeclaredPackFiles(resolvedDir, manifest.Files); err != nil {
		return LoadedSkillPack{}, err
	}

	detachedSigPath := filepath.Join(resolvedDir, "skill.manifest.sig")
	_, detachedErr := os.Lstat(detachedSigPath)
	hasDetachedSig := detachedErr == nil
	hasInlineSig := strings.TrimSpace(manifest.SignatureBase64) != ""

	needSignature := opts.RequireSignature || manifest.TrustMode != "built-in" || hasInlineSig || hasDetachedSig

	if needSignature {
		if strings.TrimSpace(manifest.SigningKeyID) == "" {
			return LoadedSkillPack{}, fmt.Errorf("%w: signing_key_id is required for signed verification", ErrSkillPackSignature)
		}
		pub, ok := trustedKeys[manifest.SigningKeyID]
		if !ok || len(pub) != ed25519.PublicKeySize {
			return LoadedSkillPack{}, fmt.Errorf("%w: unknown or invalid trusted key %q", ErrSkillPackSignature, manifest.SigningKeyID)
		}

		if hasDetachedSig {
			if err := verifyDetachedSig(detachedSigPath, rawManifest, pub); err != nil {
				return LoadedSkillPack{}, err
			}
		} else if hasInlineSig {
			if err := VerifySkillPackSignature(manifest, pub); err != nil {
				return LoadedSkillPack{}, err
			}
		} else {
			return LoadedSkillPack{}, fmt.Errorf("%w: signature is required but neither inline signature_base64 nor skill.manifest.sig was provided", ErrSkillPackSignature)
		}

		return LoadedSkillPack{
			Manifest:          manifest,
			Dir:               resolvedDir,
			SignatureVerified: true,
			TrustLevel:        plugins.TrustVerified,
		}, nil
	}

	return LoadedSkillPack{
		Manifest:          manifest,
		Dir:               resolvedDir,
		SignatureVerified: false,
		TrustLevel:        plugins.TrustBuiltIn,
	}, nil
}

// LoadSkillPacksRoot loads all declarative Skill Packs under rootDir (e.g. "skills/").
func LoadSkillPacksRoot(rootDir string, trustedKeys map[string]ed25519.PublicKey, opts LoadOptions) ([]LoadedSkillPack, error) {
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return nil, fmt.Errorf("%w: resolve packs root: %v", ErrInvalidSkillPack, err)
	}
	entries, err := os.ReadDir(absRoot)
	if err != nil {
		return nil, fmt.Errorf("%w: read packs root: %v", ErrInvalidSkillPack, err)
	}

	packs := make([]LoadedSkillPack, 0, len(entries))
	for _, entry := range entries {
		if entry.Type()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: symlink rejected under skills root: %q", ErrInvalidSkillPack, entry.Name())
		}
		if !entry.IsDir() {
			continue
		}
		pack, err := LoadSkillPackWithOptions(filepath.Join(absRoot, entry.Name()), trustedKeys, opts)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", entry.Name(), err)
		}
		packs = append(packs, pack)
	}

	sort.Slice(packs, func(i, j int) bool {
		return packs[i].Manifest.SkillID < packs[j].Manifest.SkillID
	})
	return packs, nil
}

func validateSkillPackManifest(m SkillPackManifest, activeHost string) error {
	if m.SchemaVersion != 1 {
		return fmt.Errorf("%w: unsupported schema_version %d (expected 1)", ErrInvalidSkillPack, m.SchemaVersion)
	}
	if !reSkillPackID.MatchString(m.SkillID) {
		return fmt.Errorf("%w: invalid skill_id %q", ErrInvalidSkillPack, m.SkillID)
	}
	if strings.TrimSpace(m.Name) == "" {
		return fmt.Errorf("%w: name is required", ErrInvalidSkillPack)
	}
	if strings.TrimSpace(m.Version) == "" {
		return fmt.Errorf("%w: version is required", ErrInvalidSkillPack)
	}
	if m.Tier != "declarative-pack" {
		return fmt.Errorf("%w: unsupported tier %q (expected declarative-pack)", ErrInvalidSkillPack, m.Tier)
	}
	switch m.RuntimeHost {
	case "desktop", "owner-api", "both":
	default:
		return fmt.Errorf("%w: invalid runtime_host %q", ErrInvalidSkillPack, m.RuntimeHost)
	}
	if strings.TrimSpace(m.Description) == "" {
		return fmt.Errorf("%w: description is required", ErrInvalidSkillPack)
	}
	if m.TrustMode != "" && m.TrustMode != "built-in" && m.TrustMode != "signed" {
		return fmt.Errorf("%w: invalid trust_mode %q", ErrInvalidSkillPack, m.TrustMode)
	}

	if activeHost != "" && m.RuntimeHost != "both" && m.RuntimeHost != activeHost {
		return fmt.Errorf("%w: skill pack targets runtime_host %q, incompatible with active host %q", ErrSkillPackCapability, m.RuntimeHost, activeHost)
	}

	seen := make(map[plugins.Capability]struct{}, len(m.Capabilities))
	for _, capName := range m.Capabilities {
		if !plugins.IsValidCapability(capName) {
			return fmt.Errorf("%w: unknown capability %q", ErrSkillPackCapability, capName)
		}
		if _, dup := seen[capName]; dup {
			return fmt.Errorf("%w: duplicate capability %q", ErrInvalidSkillPack, capName)
		}
		seen[capName] = struct{}{}

		// Enforce host capability invariant: payment:webhook is unconditionally denied on desktop.
		if capName == plugins.CapPaymentWebhook && (m.RuntimeHost == "desktop" || activeHost == "desktop") {
			return fmt.Errorf("%w: capability %q is forbidden on desktop runtime host", ErrSkillPackCapability, capName)
		}
	}

	seenFiles := make(map[string]struct{}, len(m.Files))
	for _, f := range m.Files {
		if err := validatePackRelPath(f.Path); err != nil {
			return err
		}
		if _, dup := seenFiles[f.Path]; dup {
			return fmt.Errorf("%w: duplicate declared file %q", ErrInvalidSkillPack, f.Path)
		}
		seenFiles[f.Path] = struct{}{}
		if f.SHA256 != "" && !isLowerHex64(f.SHA256) {
			return fmt.Errorf("%w: invalid sha256 digest for %q", ErrInvalidSkillPack, f.Path)
		}
	}

	return nil
}

func inspectPackTreeSafety(resolvedDir string) error {
	return filepath.WalkDir(resolvedDir, func(current string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return fmt.Errorf("%w: walk error: %v", ErrInvalidSkillPack, walkErr)
		}
		if current == resolvedDir {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: symlink rejected inside skill pack: %q", ErrInvalidSkillPack, d.Name())
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("%w: special non-regular file rejected inside skill pack: %q", ErrInvalidSkillPack, d.Name())
		}
		ext := strings.ToLower(filepath.Ext(d.Name()))
		if _, forbidden := disallowedDeclarativeExts[ext]; forbidden {
			return fmt.Errorf("%w: executable or binary extension %q is forbidden in declarative skill pack", ErrInvalidSkillPack, ext)
		}
		return nil
	})
}

func verifyDeclaredPackFiles(resolvedDir string, files []SkillPackFile) error {
	declared := make(map[string]struct{}, len(files))
	for _, f := range files {
		declared[f.Path] = struct{}{}

		full := filepath.Join(resolvedDir, filepath.FromSlash(f.Path))
		rel, err := filepath.Rel(resolvedDir, full)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("%w: declared file escapes pack root: %q", ErrInvalidSkillPack, f.Path)
		}
		info, err := os.Lstat(full)
		if err != nil {
			return fmt.Errorf("%w: declared file missing %q: %v", ErrInvalidSkillPack, f.Path, err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("%w: declared file is not a regular non-symlink file: %q", ErrInvalidSkillPack, f.Path)
		}
		if info.Size() > maxSkillPackFileBytes {
			return fmt.Errorf("%w: declared file %q exceeds size limit", ErrInvalidSkillPack, f.Path)
		}

		if f.SHA256 != "" {
			actualHash, err := hashFileSHA256(full, maxSkillPackFileBytes)
			if err != nil {
				return fmt.Errorf("%w: hash %q: %v", ErrInvalidSkillPack, f.Path, err)
			}
			if actualHash != f.SHA256 {
				return fmt.Errorf("%w: sha256 mismatch for %q (expected %s, got %s)", ErrInvalidSkillPack, f.Path, f.SHA256, actualHash)
			}
		}
	}

	// Fail closed if any undeclared extra file exists anywhere inside the pack directory.
	return filepath.WalkDir(resolvedDir, func(current string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return fmt.Errorf("%w: walk pack files: %v", ErrInvalidSkillPack, walkErr)
		}
		if current == resolvedDir || d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(resolvedDir, current)
		if err != nil {
			return fmt.Errorf("%w: compute relative pack path: %v", ErrInvalidSkillPack, err)
		}
		relSlash := filepath.ToSlash(rel)
		if relSlash == "skill.manifest.json" || relSlash == "skill.manifest.sig" {
			return nil
		}
		if _, ok := declared[relSlash]; !ok {
			return fmt.Errorf("%w: unexpected undeclared file %q in skill pack", ErrInvalidSkillPack, relSlash)
		}
		return nil
	})
}

func verifyDetachedSig(sigPath string, rawManifest []byte, pub ed25519.PublicKey) error {
	rawSig, err := readBoundedFile(sigPath, 1024)
	if err != nil {
		return fmt.Errorf("%w: read skill.manifest.sig: %v", ErrSkillPackSignature, err)
	}
	var sigBytes []byte
	if len(rawSig) == ed25519.SignatureSize {
		sigBytes = rawSig
	} else {
		decoded, decErr := base64.StdEncoding.DecodeString(strings.TrimSpace(string(rawSig)))
		if decErr != nil || len(decoded) != ed25519.SignatureSize {
			return fmt.Errorf("%w: malformed detached skill.manifest.sig", ErrSkillPackSignature)
		}
		sigBytes = decoded
	}
	if !ed25519.Verify(pub, rawManifest, sigBytes) {
		return fmt.Errorf("%w: detached skill.manifest.sig verification failed", ErrSkillPackSignature)
	}
	return nil
}

func canonicalSkillPackBytes(m SkillPackManifest) ([]byte, error) {
	caps := make([]plugins.Capability, len(m.Capabilities))
	copy(caps, m.Capabilities)
	sort.Slice(caps, func(i, j int) bool { return caps[i] < caps[j] })

	files := make([]SkillPackFile, len(m.Files))
	copy(files, m.Files)
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })

	payload := canonicalSkillPackPayload{
		SchemaVersion:     m.SchemaVersion,
		SkillID:           m.SkillID,
		Name:              m.Name,
		Version:           m.Version,
		Tier:              m.Tier,
		RuntimeHost:       m.RuntimeHost,
		MinWallphpVersion: m.MinWallphpVersion,
		Description:       m.Description,
		Capabilities:      caps,
		SigningKeyID:      m.SigningKeyID,
		Files:             files,
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(skillPackDomainPrefix)+len(encoded))
	out = append(out, skillPackDomainPrefix...)
	out = append(out, encoded...)
	return out, nil
}

func validatePackRelPath(rel string) error {
	if rel == "" || strings.ContainsRune(rel, '\x00') || strings.Contains(rel, "\\") {
		return fmt.Errorf("%w: unsafe declared file path %q", ErrInvalidSkillPack, rel)
	}
	if strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, "~") {
		return fmt.Errorf("%w: absolute declared file path rejected: %q", ErrInvalidSkillPack, rel)
	}
	if len(rel) >= 2 && ((rel[0] >= 'A' && rel[0] <= 'Z') || (rel[0] >= 'a' && rel[0] <= 'z')) && rel[1] == ':' {
		return fmt.Errorf("%w: drive-prefixed file path rejected: %q", ErrInvalidSkillPack, rel)
	}
	if path.Clean(rel) != rel {
		return fmt.Errorf("%w: non-canonical declared file path rejected: %q", ErrInvalidSkillPack, rel)
	}
	for _, seg := range strings.Split(rel, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("%w: traversal segment rejected in %q", ErrInvalidSkillPack, rel)
		}
	}
	return nil
}

func hashFileSHA256(filePath string, maxBytes int64) (string, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxBytes+1))
	if err != nil {
		return "", err
	}
	if n > maxBytes {
		return "", errors.New("file exceeds max size")
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}
