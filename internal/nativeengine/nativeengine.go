package nativeengine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/protection"
)

const (
	// FormatName identifies WhalePHP's legacy binary encrypted PHP container.
	FormatName = "WPHP01"
	// FormatBytecodeName identifies WhalePHP's binary Zend AST-bytecode container (WPHPBC02).
	FormatBytecodeName = "WPHP02"
	// FormatArmoredName identifies WhalePHP v1.0.0's default ASCII-armored container
	// (/* WHALEPHP:B64:... WHALEPHP:END */) sealing semantic-stripped WPHPBC03 binary AST-bytecode.
	FormatArmoredName = "WPHP03"
	// MaxSubprocessOutputBytes bounds captured stdout/stderr from native encoder/PHP subprocesses.
	MaxSubprocessOutputBytes = 256 * 1024
)

var (
	// ErrEncoderMissing indicates the first-party Rust wallphp-encoder binary could not be located.
	ErrEncoderMissing = errors.New("nativeengine: wallphp-encoder binary not found (run: make build-native)")
	// ErrLoaderMissing indicates the ABI-matched whalephp Zend extension could not be located.
	ErrLoaderMissing = errors.New("nativeengine: whalephp Zend extension not found (run: make build-native)")
)

// Status describes the local readiness and PHP ABI metadata of WhalePHP's first-party native engine.
type Status struct {
	Ready                bool     `json:"ready"`
	EncoderReady         bool     `json:"encoderReady"`
	EncoderPath          string   `json:"encoderPath"`
	EncoderVersion       string   `json:"encoderVersion"`
	LoaderReady          bool     `json:"loaderReady"`
	LoaderPath           string   `json:"loaderPath"`
	LoaderVersion        string   `json:"loaderVersion"`
	CoreVersion          string   `json:"coreVersion"`
	Format               string   `json:"format"`
	BytecodeSupported    bool     `json:"bytecodeSupported"`
	BytecodeFormat       string   `json:"bytecodeFormat"`
	PHPBinary            string   `json:"phpBinary"`
	PHPVersion           string   `json:"phpVersion"`
	PHPVersionID         int      `json:"phpVersionId"`
	ZendModuleAPINo      int      `json:"zendModuleApiNo"`
	ThreadSafety         string   `json:"threadSafety"`
	SAPI                 string   `json:"sapi"`
	StrictRuntimeDefault bool     `json:"strictRuntimeDefault"`
	UsesUserlandEval     bool     `json:"usesUserlandEval"`
	VerifiedPHPVersions  []string `json:"verifiedPhpVersions"`
	PlannedPHPVersions   []string `json:"plannedPhpVersions"`
	Notes                string   `json:"notes"`
	HonestyNotice        string   `json:"honestyNotice"`
}

type loaderInfoJSON struct {
	Engine                     string `json:"engine"`
	Extension                  string `json:"extension"`
	Format                     string `json:"format"`
	Version                    string `json:"version"`
	Core                       string `json:"core"`
	PHPVersion                 string `json:"php_version"`
	PHPVersionID               int    `json:"php_version_id"`
	ZendModuleAPINo            int    `json:"zend_module_api_no"`
	SAPI                       string `json:"sapi"`
	StrictRuntime              bool   `json:"strict_runtime"`
	BytecodeSupported          bool   `json:"bytecode_supported"`
	SemanticStrippingSupported bool   `json:"semantic_stripping_supported"`
	RevocationSupported        bool   `json:"revocation_supported"`
	BytecodeFormat             string `json:"bytecode_format"`
	ProtectedFilesLoaded       int    `json:"protected_files_loaded"`
	BytecodeFilesLoaded        int    `json:"bytecode_files_loaded"`
	UsesUserlandEval           bool   `json:"uses_userland_eval"`
}

type keygenJSON struct {
	KeyID          string `json:"keyId"`
	MasterKeyHex   string `json:"masterKeyHex"`
	SigningSeedHex string `json:"signingSeedHex"`
	PublicKeyHex   string `json:"publicKeyHex"`
}

// Discover probes local workspace/executable paths for wallphp-encoder and the active PHP ABI's whalephp extension.
func Discover(ctx context.Context, workspaceRoot, phpBinary string) Status {
	st := Status{
		Format:               FormatArmoredName + "/" + FormatBytecodeName + "/" + FormatName + " (Armored WPHPBC03 Anti-AI Bytecode + AES-256-GCM + Ed25519 + HKDF-SHA256)",
		PHPBinary:            resolvePHPBinary(phpBinary),
		UsesUserlandEval:     false,
		StrictRuntimeDefault: true,
		VerifiedPHPVersions:  []string{"8.1", "8.2", "8.3", "8.4", "8.5"},
		PlannedPHPVersions:   []string{"Windows VC16/VC17 php_whalephp.dll (config.w32 ready)", "PIE ext-whalephp source install (composer.json ready)"},
		HonestyNotice:        protection.NativeEngineHonestyNotice,
	}

	if encPath := findEncoderBinary(workspaceRoot); encPath != "" {
		st.EncoderPath = encPath
		if ver, err := probeEncoderVersion(ctx, encPath); err == nil {
			st.EncoderReady = true
			st.EncoderVersion = ver
		}
	}

	phpMinor := probePHPMinor(ctx, st.PHPBinary)
	if loaderPath := findLoaderBinary(workspaceRoot, phpMinor); loaderPath != "" {
		st.LoaderPath = loaderPath
		if st.PHPBinary != "" {
			if info, err := probeLoaderInfo(ctx, st.PHPBinary, loaderPath); err == nil {
				st.LoaderReady = true
				st.LoaderVersion = info.Version
				st.CoreVersion = info.Core
				st.PHPVersion = info.PHPVersion
				st.PHPVersionID = info.PHPVersionID
				st.ZendModuleAPINo = info.ZendModuleAPINo
				st.SAPI = info.SAPI
				st.StrictRuntimeDefault = info.StrictRuntime
				st.UsesUserlandEval = info.UsesUserlandEval
				st.BytecodeSupported = info.BytecodeSupported
				st.BytecodeFormat = info.BytecodeFormat
				st.ThreadSafety = "NTS"
			}
		}
	}

	st.Ready = st.EncoderReady && st.LoaderReady
	switch {
	case st.Ready && st.BytecodeSupported:
		st.Notes = fmt.Sprintf("100%% first-party WhalePHP Native Bytecode Engine ready (WPHP03/%s · ext: whalephp · PHP %s · Zend API %d · zero source/local-vars/filenames · CKL revocation · zero eval).", st.BytecodeFormat, st.PHPVersion, st.ZendModuleAPINo)
	case st.Ready:
		st.Notes = fmt.Sprintf("100%% first-party WhalePHP Native Engine ready (ext: whalephp · PHP %s · Zend API %d · zero userland eval).", st.PHPVersion, st.ZendModuleAPINo)
	case st.EncoderReady && !st.LoaderReady:
		if runtime.GOOS == "windows" {
			st.Notes = "WhalePHP Rust encoder is ready. Native Windows PHP Zend DLL (php_whalephp.dll) requires compiling native/wallphp-zend-ext with the matching Windows PHP SDK; use WhalePHP Portable Envelope on hosts without the compiled DLL."
		} else {
			st.Notes = "WhalePHP Rust encoder is ready, but whalephp.so is not yet built for this PHP ABI. Run: make build-native (requires php-dev)."
		}
	default:
		st.Notes = "WhalePHP Native Engine binaries not yet built locally. Install Rust + php-dev and run: make build-native"
	}
	return st
}

func resolvePHPBinary(explicit string) string {
	trimmed := strings.TrimSpace(explicit)
	if trimmed != "" {
		if info, err := os.Stat(trimmed); err == nil && !info.IsDir() {
			return trimmed
		}
		if p, err := exec.LookPath(trimmed); err == nil {
			return p
		}
	}
	if p, err := exec.LookPath("php"); err == nil {
		return p
	}
	return ""
}

func findEncoderBinary(workspaceRoot string) string {
	exeName := "wallphp-encoder"
	if runtime.GOOS == "windows" {
		exeName = "wallphp-encoder.exe"
	}
	candidates := make([]string, 0, 8)
	if workspaceRoot != "" {
		candidates = append(candidates,
			filepath.Join(workspaceRoot, "bin", "native", exeName),
			filepath.Join(workspaceRoot, "bin", exeName),
			filepath.Join(workspaceRoot, "native", "wallphp-crypto-rs", "target", "release", exeName),
			filepath.Join(workspaceRoot, "native", "wallphp-crypto-rs", "target", "debug", exeName),
		)
	}
	if self, err := os.Executable(); err == nil {
		dir := filepath.Dir(self)
		candidates = append(candidates,
			filepath.Join(dir, "native", exeName),
			filepath.Join(dir, exeName),
		)
	}
	for _, c := range candidates {
		if info, err := os.Stat(c); err == nil && !info.IsDir() {
			if abs, err := filepath.Abs(c); err == nil {
				return abs
			}
			return c
		}
	}
	if p, err := exec.LookPath(exeName); err == nil {
		return p
	}
	return ""
}

func findLoaderBinary(workspaceRoot, phpMinor string) string {
	var names []string
	if runtime.GOOS == "windows" {
		if phpMinor != "" {
			names = append(names, fmt.Sprintf("php_whalephp_%s.dll", phpMinor), fmt.Sprintf("php_wallphp_%s.dll", phpMinor))
		}
		names = append(names, "php_whalephp.dll", "whalephp.dll", "php_wallphp.dll", "wallphp_loader.dll")
	} else {
		if phpMinor != "" {
			names = append(names, fmt.Sprintf("whalephp_php%s.so", phpMinor), fmt.Sprintf("wallphp_loader_php%s.so", phpMinor))
		}
		names = append(names, "whalephp.so", "wallphp_loader.so")
	}

	dirs := make([]string, 0, 4)
	if workspaceRoot != "" {
		dirs = append(dirs,
			filepath.Join(workspaceRoot, "bin", "native"),
			filepath.Join(workspaceRoot, "bin"),
		)
	}
	if self, err := os.Executable(); err == nil {
		dir := filepath.Dir(self)
		dirs = append(dirs, filepath.Join(dir, "native"), dir)
	}
	for _, d := range dirs {
		for _, n := range names {
			c := filepath.Join(d, n)
			if info, err := os.Stat(c); err == nil && !info.IsDir() {
				if abs, err := filepath.Abs(c); err == nil {
					return abs
				}
				return c
			}
		}
	}
	return ""
}

func runBounded(ctx context.Context, timeout time.Duration, dir string, env []string, bin string, args ...string) (string, string, int, error) {
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, bin, args...)
	if dir != "" {
		cmd.Dir = dir
	}
	if env != nil {
		cmd.Env = env
	}
	var stdoutBuf, stderrBuf limitedBuffer
	stdoutBuf.limit = MaxSubprocessOutputBytes
	stderrBuf.limit = MaxSubprocessOutputBytes
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf

	err := cmd.Run()
	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = -1
		}
	}
	return stdoutBuf.String(), stderrBuf.String(), exitCode, err
}

type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	rem := l.limit - l.buf.Len()
	if rem > 0 {
		if len(p) <= rem {
			_, _ = l.buf.Write(p)
		} else {
			_, _ = l.buf.Write(p[:rem])
		}
	}
	return len(p), nil
}

func (l *limitedBuffer) String() string {
	return l.buf.String()
}

func probeEncoderVersion(ctx context.Context, encoderPath string) (string, error) {
	out, stderr, code, err := runBounded(ctx, 5*time.Second, "", cleanEnv(nil), encoderPath, "version")
	if err != nil || code != 0 {
		return "", fmt.Errorf("probe wallphp-encoder failed (code=%d): %s", code, strings.TrimSpace(stderr))
	}
	return strings.TrimSpace(out), nil
}

func probePHPMinor(ctx context.Context, phpBin string) string {
	if phpBin == "" {
		return ""
	}
	out, _, code, err := runBounded(ctx, 5*time.Second, "", cleanEnv(nil), phpBin, "-r", `echo PHP_MAJOR_VERSION.".".PHP_MINOR_VERSION;`)
	if err != nil || code != 0 {
		return ""
	}
	return strings.TrimSpace(out)
}

func probeLoaderInfo(ctx context.Context, phpBin, loaderPath string) (loaderInfoJSON, error) {
	out, stderr, code, err := runBounded(
		ctx,
		6*time.Second,
		"",
		cleanEnv(nil),
		phpBin,
		"-d", "extension="+loaderPath,
		"-r", `echo json_encode(function_exists('whalephp_info') ? whalephp_info() : wallphp_loader_info());`,
	)
	if err != nil || code != 0 {
		return loaderInfoJSON{}, fmt.Errorf("load whalephp failed (code=%d): %s %s", code, strings.TrimSpace(out), strings.TrimSpace(stderr))
	}
	var info loaderInfoJSON
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &info); err != nil {
		return loaderInfoJSON{}, fmt.Errorf("decode whalephp_info JSON: %w", err)
	}
	return info, nil
}

func cleanEnv(extra map[string]string) []string {
	keepKeys := []string{"PATH", "HOME", "USERPROFILE", "SYSTEMROOT", "TEMP", "TMP", "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH"}
	env := make([]string, 0, len(keepKeys)+len(extra))
	for _, k := range keepKeys {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	for k, v := range extra {
		env = append(env, k+"="+v)
	}
	return env
}

// CompileFileToBytecode invokes the allowlisted local PHP binary loaded with whalephp
// to parse srcPath via PHP's native Zend parser and emit binary WPHPBC03 (semantic-stripped:
// zero source, zero docblocks, alpha-renamed local vars) or WPHPBC02 Zend AST-bytecode.
func CompileFileToBytecode(ctx context.Context, phpBin, loaderPath, srcPath, outPath string) error {
	if strings.TrimSpace(phpBin) == "" {
		return errors.New("nativeengine: php binary unavailable for bytecode compilation")
	}
	if strings.TrimSpace(loaderPath) == "" {
		return ErrLoaderMissing
	}
	const compileScript = `if (function_exists('whalephp_compile_bytecode')) { $bc = whalephp_compile_bytecode($argv[1], true, true); } ` +
		`elseif (function_exists('wallphp_loader_compile_bytecode')) { $bc = wallphp_loader_compile_bytecode($argv[1], true); } ` +
		`else { fwrite(STDERR, "whalephp_compile_bytecode missing\n"); exit(2); } ` +
		`$m = is_string($bc) ? substr($bc, 0, 8) : ''; ` +
		`if ($m !== 'WPHPBC03' && $m !== 'WPHPBC02') { fwrite(STDERR, "invalid WPHPBC output\n"); exit(3); } ` +
		`if (file_put_contents($argv[2], $bc) === false) { fwrite(STDERR, "failed writing bytecode file\n"); exit(4); }`

	stdout, stderr, code, err := runBounded(
		ctx,
		15*time.Second,
		"",
		cleanEnv(nil),
		phpBin,
		"-d", "opcache.enable_cli=0",
		"-d", "extension="+loaderPath,
		"-r", compileScript,
		"--",
		srcPath,
		outPath,
	)
	if err != nil || code != 0 {
		detail := strings.TrimSpace(stderr)
		if detail == "" {
			detail = strings.TrimSpace(stdout)
		}
		return fmt.Errorf("compile WPHPBC03 bytecode failed (code=%d): %s", code, detail)
	}
	return nil
}

func containsHaltCompiler(raw []byte) bool {
	return strings.Contains(strings.ToLower(string(raw)), "__halt_compiler")
}

// Adapter implements protection.VendorEncoder using WhalePHP's own first-party Rust wallphp-encoder
// and native whalephp Zend bytecode compiler.
type Adapter struct {
	WorkspaceRoot string
	EncoderPath   string
	PHPBinary     string
	LoaderPath    string
}

var _ protection.VendorEncoder = (*Adapter)(nil)

// NewAdapter constructs a first-party WhalePHP Native Engine adapter.
func NewAdapter(workspaceRoot string) *Adapter {
	return &Adapter{WorkspaceRoot: workspaceRoot}
}

// Engine identifies this adapter as EngineWhalePHPNative (bound to both whalephp-native and wallphp-native).
func (a *Adapter) Engine() protection.EngineID {
	return protection.EngineWhalePHPNative
}

// Encode seals every planned PHP file into WPHP03 (ASCII-armored /* WHALEPHP:B64:... WHALEPHP:END */
// sealing semantic-stripped WPHPBC03 binary Zend AST-bytecode + opaque SHA-256 path binding),
// or WPHP02/WPHP01 when explicitly configured. Secrets are passed strictly via environment variables.
func (a *Adapter) Encode(ctx context.Context, req protection.VendorEncodeRequest) (protection.VendorEncodeResult, error) {
	encPath := strings.TrimSpace(a.EncoderPath)
	if encPath == "" {
		encPath = strings.TrimSpace(req.Options["encoder_binary_path"])
	}
	if encPath == "" {
		encPath = findEncoderBinary(a.WorkspaceRoot)
	}
	if encPath == "" {
		return protection.VendorEncodeResult{Engine: protection.EngineWhalePHPNative}, ErrEncoderMissing
	}

	ver, err := probeEncoderVersion(ctx, encPath)
	if err != nil {
		return protection.VendorEncodeResult{Engine: protection.EngineWhalePHPNative}, err
	}

	masterHex := strings.TrimSpace(req.Options["master_key_hex"])
	seedHex := strings.TrimSpace(req.Options["signing_seed_hex"])
	if masterHex == "" || seedHex == "" {
		return protection.VendorEncodeResult{Engine: protection.EngineWhalePHPNative}, errors.New("nativeengine: missing 32-byte master key or Ed25519 signing seed")
	}

	productID := strings.TrimSpace(req.Options["product_id"])
	if productID == "" {
		productID = "whalephp-app"
	}
	keyID := strings.TrimSpace(req.Options["key_id"])
	if keyID == "" {
		keyID = "whalephp-native-v1"
	}
	allowedDomain := strings.TrimSpace(req.Options["allowed_domain"])
	expiresAt := strings.TrimSpace(req.Options["expires_at_unix"])
	strictRuntime := strings.TrimSpace(req.Options["strict_runtime"]) != "false"
	stripComments := strings.TrimSpace(req.Options["strip_comments"]) != "false"
	armored := strings.TrimSpace(req.Options["armored"]) != "false"
	opaquePathHash := strings.TrimSpace(req.Options["opaque_path_hash"]) != "false"

	// Bytecode mode: "auto" or "" (default) uses WPHPBC03 whenever local whalephp supports it;
	// "true" requires local whalephp fail-closed; "false" explicitly selects WPHP01 cross-minor mode.
	bcOpt := strings.ToLower(strings.TrimSpace(req.Options["bytecode"]))
	wantBytecode := bcOpt != "false"
	requireBytecode := bcOpt == "true"

	phpBin := strings.TrimSpace(req.Options["php_binary"])
	if phpBin == "" {
		phpBin = resolvePHPBinary(a.PHPBinary)
	}
	loaderPath := strings.TrimSpace(req.Options["loader_path"])
	if loaderPath == "" {
		loaderPath = strings.TrimSpace(a.LoaderPath)
	}
	if loaderPath == "" && wantBytecode && phpBin != "" {
		loaderPath = findLoaderBinary(a.WorkspaceRoot, probePHPMinor(ctx, phpBin))
	}

	useBytecode := false
	semanticStripping := false
	if wantBytecode && phpBin != "" && loaderPath != "" {
		if info, probeErr := probeLoaderInfo(ctx, phpBin, loaderPath); probeErr == nil && info.BytecodeSupported {
			useBytecode = true
			semanticStripping = info.SemanticStrippingSupported || info.BytecodeFormat == "WPHPBC03"
		}
	}
	if requireBytecode && !useBytecode {
		return protection.VendorEncodeResult{Engine: protection.EngineWhalePHPNative}, ErrLoaderMissing
	}

	var bcTmpDir string
	if useBytecode {
		tmp, mkErr := os.MkdirTemp("", "whalephp-bc-stage-*")
		if mkErr != nil {
			return protection.VendorEncodeResult{Engine: protection.EngineWhalePHPNative}, fmt.Errorf("create bytecode staging dir: %w", mkErr)
		}
		bcTmpDir = tmp
		defer os.RemoveAll(bcTmpDir)
	}

	encEnv := cleanEnv(map[string]string{
		"WHALEPHP_ENCODER_MASTER_KEY":   masterHex,
		"WHALEPHP_ENCODER_SIGNING_SEED": seedHex,
		"WALLPHP_ENCODER_MASTER_KEY":    masterHex,
		"WALLPHP_ENCODER_SIGNING_SEED":  seedHex,
	})

	encoded := make([]string, 0, len(req.Files))
	bytecodeCount := 0
	for idx, relPath := range req.Files {
		if err := ctx.Err(); err != nil {
			return protection.VendorEncodeResult{Engine: protection.EngineWhalePHPNative}, err
		}
		srcFile := filepath.Join(req.WorkInputDir, filepath.FromSlash(relPath))
		dstFile := filepath.Join(req.WorkOutDir, filepath.FromSlash(relPath))
		if err := os.MkdirAll(filepath.Dir(dstFile), 0o755); err != nil {
			return protection.VendorEncodeResult{Engine: protection.EngineWhalePHPNative}, err
		}

		encInputPath := srcFile
		fileUsesBytecode := false
		if useBytecode {
			rawSrc, readErr := os.ReadFile(srcFile)
			if readErr == nil && !containsHaltCompiler(rawSrc) {
				bcFile := filepath.Join(bcTmpDir, fmt.Sprintf("f%05d.wphpbc", idx))
				if bcErr := CompileFileToBytecode(ctx, phpBin, loaderPath, srcFile, bcFile); bcErr != nil {
					return protection.VendorEncodeResult{Engine: protection.EngineWhalePHPNative}, fmt.Errorf("bytecode compile %q failed: %w", relPath, bcErr)
				}
				encInputPath = bcFile
				fileUsesBytecode = true
				bytecodeCount++
			}
		}

		args := []string{
			"encrypt",
			"--in", encInputPath,
			"--out", dstFile,
			"--rel-path", relPath,
			"--product", productID,
			"--key-id", keyID,
		}
		if allowedDomain != "" {
			args = append(args, "--domain", allowedDomain)
		}
		if expiresAt != "" && expiresAt != "0" {
			args = append(args, "--expires-at", expiresAt)
		}
		if !strictRuntime {
			args = append(args, "--no-strict-runtime")
		}
		if armored {
			args = append(args, "--armored")
		}
		if opaquePathHash {
			args = append(args, "--opaque-path-hash")
		}
		if fileUsesBytecode {
			args = append(args, "--bytecode")
			if semanticStripping {
				args = append(args, "--semantic-stripped")
			}
		} else if stripComments {
			args = append(args, "--strip-comments")
		}

		_, stderr, code, runErr := runBounded(ctx, 15*time.Second, "", encEnv, encPath, args...)
		if fileUsesBytecode {
			_ = os.Remove(encInputPath)
		}
		if runErr != nil || code != 0 {
			return protection.VendorEncodeResult{Engine: protection.EngineWhalePHPNative}, fmt.Errorf("encrypt %q failed (code=%d): %s", relPath, code, strings.TrimSpace(stderr))
		}
		encoded = append(encoded, relPath)
	}

	verBanner := ver
	if bytecodeCount > 0 {
		if armored {
			verBanner = fmt.Sprintf("%s [WPHP03 armored WPHPBC03 bytecode: %d/%d files]", ver, bytecodeCount, len(encoded))
		} else {
			verBanner = fmt.Sprintf("%s [WPHP02 binary bytecode: %d/%d files]", ver, bytecodeCount, len(encoded))
		}
	}

	return protection.VendorEncodeResult{
		Engine:         protection.EngineWhalePHPNative,
		EncoderVersion: verBanner,
		EncodedFiles:   encoded,
	}, nil
}

// NativeSecurityCheck records one fail-closed live security check against wallphp_loader.so.
type NativeSecurityCheck struct {
	Name       string `json:"name"`
	Passed     bool   `json:"passed"`
	ExitCode   int    `json:"exitCode"`
	HTTPStatus int    `json:"httpStatus,omitempty"`
	Detail     string `json:"detail"`
}

// LiveNativeDemoResult holds complete end-to-end live verification evidence of WALLPHP's native engine.
type LiveNativeDemoResult struct {
	Passed                 bool                  `json:"passed"`
	Engine                 string                `json:"engine"`
	Format                 string                `json:"format"`
	BytecodeMode           bool                  `json:"bytecodeMode"`
	BytecodeFormat         string                `json:"bytecodeFormat"`
	EncoderVersion         string                `json:"encoderVersion"`
	LoaderPath             string                `json:"loaderPath"`
	LoaderVersion          string                `json:"loaderVersion"`
	PHPVersion             string                `json:"phpVersion"`
	ZendModuleAPINo        int                   `json:"zendModuleApiNo"`
	ProtectedFilesCount    int                   `json:"protectedFilesCount"`
	SourceUnchanged        bool                  `json:"sourceUnchanged"`
	ZeroPlaintextOnDisk    bool                  `json:"zeroPlaintextOnDisk"`
	UsesUserlandEval       bool                  `json:"usesUserlandEval"`
	CLIDurationMs          int64                 `json:"cliDurationMs"`
	CLIOutput              string                `json:"cliOutput"`
	HTTPStatus             int                   `json:"httpStatus"`
	HTTPDurationMs         int64                 `json:"httpDurationMs"`
	HTTPOutput             string                `json:"httpOutput"`
	OPcacheCompatible      bool                  `json:"opcacheCompatible"`
	SecurityChecks         []NativeSecurityCheck `json:"securityChecks"`
	SecurityChecksPassed   int                   `json:"securityChecksPassed"`
	SecurityChecksTotal    int                   `json:"securityChecksTotal"`
	ProtectedPreviewHeader string                `json:"protectedPreviewHeader"`
	HonestyNotice          string                `json:"honestyNotice"`
}

func isProtectedArtifact(raw []byte) bool {
	return bytes.Contains(raw, []byte("/* WHALEPHP:B64:")) || bytes.Contains(raw, []byte("WPHP01"))
}

// tamperProtectedBytes flips 1 valid base64 character inside the WPHP03 binary frame (or 1 binary
// byte inside legacy WPHP01/WPHP02) so Ed25519 verify-before-decrypt deterministically rejects it.
func tamperProtectedBytes(orig []byte) []byte {
	out := append([]byte(nil), orig...)
	if idx := bytes.Index(out, []byte("/* WHALEPHP:B64:")); idx >= 0 {
		// Advance past JOSE line (line 0) and Claims line (line 1) to Base64 frame line (line 2)
		nl1 := bytes.IndexByte(out[idx:], '\n')
		if nl1 > 0 {
			p1 := idx + nl1 + 1
			nl2 := bytes.IndexByte(out[p1:], '\n')
			if nl2 > 0 {
				p2 := p1 + nl2 + 1
				for p2 < len(out) && (out[p2] == ' ' || out[p2] == '\t' || out[p2] == '\r' || out[p2] == '\n') {
					p2++
				}
				target := p2 + 24
				if target < len(out)-32 {
					if out[target] == 'A' {
						out[target] = 'B'
					} else {
						out[target] = 'A'
					}
					return out
				}
			}
		}
	}
	if len(out) > 80 {
		out[len(out)-80] ^= 0x55
	} else if len(out) > 8 {
		out[len(out)-8] ^= 0x55
	}
	return out
}

// RunLiveNativeDemo compiles a multi-file PHP app into semantic-stripped WPHPBC03 binary bytecode,
// seals it with WhalePHP's Rust wallphp-encoder (--bytecode --armored --opaque-path-hash -> WPHP03),
// runs it live under real PHP CLI, OPcache, and PHP HTTP Server loaded with whalephp.so, and
// executes 7 live fail-closed security vectors (including whalephp.revoked_keys CKL).
func RunLiveNativeDemo(ctx context.Context, workspaceRoot, phpBinary string) (LiveNativeDemoResult, error) {
	status := Discover(ctx, workspaceRoot, phpBinary)
	if !status.EncoderReady {
		return LiveNativeDemoResult{}, ErrEncoderMissing
	}
	if !status.LoaderReady {
		return LiveNativeDemoResult{}, ErrLoaderMissing
	}

	res := LiveNativeDemoResult{
		Engine:           "WhalePHP Native Bytecode Engine (whalephp)",
		Format:           FormatArmoredName,
		BytecodeMode:     status.BytecodeSupported,
		BytecodeFormat:   status.BytecodeFormat,
		EncoderVersion:   status.EncoderVersion,
		LoaderPath:       status.LoaderPath,
		LoaderVersion:    status.LoaderVersion,
		PHPVersion:       status.PHPVersion,
		ZendModuleAPINo:  status.ZendModuleAPINo,
		UsesUserlandEval: false,
		HonestyNotice:    protection.NativeEngineHonestyNotice,
		SecurityChecks:   make([]NativeSecurityCheck, 0, 7),
	}
	if !status.BytecodeSupported {
		res.Format = FormatName
	}

	workDir, err := os.MkdirTemp("", "whalephp-native-demo-*")
	if err != nil {
		return res, err
	}
	defer os.RemoveAll(workDir)

	srcDir := filepath.Join(workDir, "src")
	outDir := filepath.Join(workDir, "out")
	if err := os.MkdirAll(filepath.Join(srcDir, "app"), 0o755); err != nil {
		return res, err
	}
	if err := os.MkdirAll(filepath.Join(outDir, "app"), 0o755); err != nil {
		return res, err
	}

	const secretMarker = "WHALEPHP_PROPRIETARY_NATIVE_ALGO_2026"
	pricingSrc := `<?php
declare(strict_types=1);

namespace Acme\WhalePHP;

/**
 * CONFIDENTIAL_INTERNAL_ALGO_NOTES_NEVER_SHIP_IN_BYTECODE
 */
final class SecretPricingEngine
{
    private const SECRET_RATE_MARKER = '` + secretMarker + `';

    public static function quote(string $tier, int $seats): array
    {
        $secretUnitRate = match ($tier) {
            'enterprise' => 4900,
            'pro' => 2400,
            default => 1200,
        };
        $internalSubtotal = $secretUnitRate * max(1, $seats);
        $confidentialDiscount = $seats >= 5 ? (int) round($internalSubtotal * 0.15) : 0;
        return [
            'tier' => $tier,
            'seats' => $seats,
            'total_cents' => $internalSubtotal - $confidentialDiscount,
            'fingerprint' => substr(hash('sha256', self::SECRET_RATE_MARKER . ':' . $tier . ':' . $seats), 0, 12),
            'real_file' => basename(__FILE__),
            'real_dir' => basename(__DIR__),
        ];
    }
}
`
	indexSrc := `<?php
declare(strict_types=1);

require_once __DIR__ . '/app/SecretPricingEngine.php';
require_once __DIR__ . '/app/SecretPricingEngine.php';

$tier = $_GET['tier'] ?? 'pro';
$seats = (int) ($_GET['seats'] ?? 5);
if (PHP_SAPI !== 'cli') {
    header('Content-Type: application/json');
}
echo json_encode([
    'app' => 'WhalePHP WPHP03 Armored Bytecode Server Demo',
    'sapi' => PHP_SAPI,
    'php_version' => PHP_VERSION,
    'loader' => function_exists('whalephp_info') ? whalephp_info() : null,
    'quote' => \Acme\WhalePHP\SecretPricingEngine::quote($tier, $seats),
]);
`
	pricingPath := filepath.Join(srcDir, "app", "SecretPricingEngine.php")
	indexPath := filepath.Join(srcDir, "index.php")
	if err := os.WriteFile(pricingPath, []byte(pricingSrc), 0o644); err != nil {
		return res, err
	}
	if err := os.WriteFile(indexPath, []byte(indexSrc), 0o644); err != nil {
		return res, err
	}
	preHashPricing := sha256Hex([]byte(pricingSrc))
	preHashIndex := sha256Hex([]byte(indexSrc))

	// Generate fresh ephemeral Ed25519 + AES-256 master key via our Rust encoder
	kgOut, kgErr, kgCode, err := runBounded(ctx, 10*time.Second, "", cleanEnv(nil), status.EncoderPath, "keygen", "--key-id", "demo-whalephp-k1")
	if err != nil || kgCode != 0 {
		return res, fmt.Errorf("wallphp-encoder keygen failed: %s", strings.TrimSpace(kgErr))
	}
	var keys keygenJSON
	if err := json.Unmarshal([]byte(strings.TrimSpace(kgOut)), &keys); err != nil {
		return res, fmt.Errorf("parse keygen JSON: %w", err)
	}

	expiresUnix := strconv.FormatInt(time.Now().UTC().Add(time.Hour).Unix(), 10)
	adapter := &Adapter{
		WorkspaceRoot: workspaceRoot,
		EncoderPath:   status.EncoderPath,
		PHPBinary:     status.PHPBinary,
		LoaderPath:    status.LoaderPath,
	}
	encodeRes, err := adapter.Encode(ctx, protection.VendorEncodeRequest{
		Engine:       protection.EngineWhalePHPNative,
		WorkInputDir: srcDir,
		WorkOutDir:   outDir,
		Files:        []string{"app/SecretPricingEngine.php", "index.php"},
		Options: map[string]string{
			"master_key_hex":   keys.MasterKeyHex,
			"signing_seed_hex": keys.SigningSeedHex,
			"product_id":       "whalephp-native-demo",
			"key_id":           keys.KeyID,
			"allowed_domain":   "localhost,127.0.0.1",
			"expires_at_unix":  expiresUnix,
			"strict_runtime":   "true",
			"bytecode":         "true",
			"armored":          "true",
			"opaque_path_hash": "true",
			"php_binary":       status.PHPBinary,
			"loader_path":      status.LoaderPath,
		},
	})
	if err != nil {
		return res, err
	}
	res.EncoderVersion = encodeRes.EncoderVersion
	res.ProtectedFilesCount = 2

	// Verify 100% source immutability
	afterPricing, _ := os.ReadFile(pricingPath)
	afterIndex, _ := os.ReadFile(indexPath)
	res.SourceUnchanged = sha256Hex(afterPricing) == preHashPricing && sha256Hex(afterIndex) == preHashIndex

	// Verify ZERO plaintext secret, ZERO local var names, ZERO disk filenames & exact WPHP03 armored ASCII format
	encPricingBytes, err := os.ReadFile(filepath.Join(outDir, "app", "SecretPricingEngine.php"))
	if err != nil {
		return res, err
	}
	encIndexBytes, err := os.ReadFile(filepath.Join(outDir, "index.php"))
	if err != nil {
		return res, err
	}
	res.ZeroPlaintextOnDisk = bytes.Contains(encPricingBytes, []byte("/* WHALEPHP:B64:")) &&
		bytes.Contains(encPricingBytes, []byte("WHALEPHP:END */")) &&
		!bytes.Contains(encPricingBytes, []byte(secretMarker)) &&
		!bytes.Contains(encPricingBytes, []byte("final class SecretPricingEngine")) &&
		!bytes.Contains(encPricingBytes, []byte("SECRET_RATE_MARKER")) &&
		!bytes.Contains(encPricingBytes, []byte("CONFIDENTIAL_INTERNAL_ALGO_NOTES")) &&
		!bytes.Contains(encPricingBytes, []byte("secretUnitRate")) &&
		!bytes.Contains(encPricingBytes, []byte("SecretPricingEngine.php")) &&
		!bytes.Contains(encIndexBytes, []byte("WhalePHP WPHP03 Armored Bytecode Server Demo"))
	previewLen := len(encPricingBytes)
	if previewLen > 620 {
		previewLen = 620
	}
	res.ProtectedPreviewHeader = string(encPricingBytes[:previewLen])

	// Live CLI execution with our native whalephp.so
	runtimeEnv := cleanEnv(map[string]string{
		"WHALEPHP_MASTER_KEY":  keys.MasterKeyHex,
		"WHALEPHP_PUBLIC_KEY":  keys.PublicKeyHex,
		"WHALEPHP_SERVER_HOST": "127.0.0.1",
	})
	tCLI := time.Now()
	cliOut, cliErr, cliCode, err := runBounded(
		ctx,
		10*time.Second,
		outDir,
		runtimeEnv,
		status.PHPBinary,
		"-d", "extension="+status.LoaderPath,
		filepath.Join(outDir, "index.php"),
	)
	res.CLIDurationMs = time.Since(tCLI).Milliseconds()
	res.CLIOutput = strings.TrimSpace(cliOut)
	if err != nil || cliCode != 0 {
		return res, fmt.Errorf("native CLI execution failed (code=%d): %s %s", cliCode, cliOut, cliErr)
	}
	if !strings.Contains(cliOut, `"total_cents":10200`) ||
		!strings.Contains(cliOut, `"uses_userland_eval":false`) ||
		!strings.Contains(cliOut, `"disable_core_dumps":true`) ||
		!strings.Contains(cliOut, `"key_rotation_supported":true`) ||
		!strings.Contains(cliOut, `"revocation_supported":true`) ||
		!strings.Contains(cliOut, `"bytecode_supported":true`) ||
		!strings.Contains(cliOut, `"bytecode_files_loaded":2`) ||
		!strings.Contains(cliOut, `"real_file":"SecretPricingEngine.php"`) {
		return res, fmt.Errorf("unexpected native bytecode CLI output: %s", cliOut)
	}

	// OPcache compatibility check
	opOut, _, opCode, opErr := runBounded(
		ctx,
		10*time.Second,
		outDir,
		runtimeEnv,
		status.PHPBinary,
		"-d", "opcache.enable_cli=1",
		"-d", "extension="+status.LoaderPath,
		filepath.Join(outDir, "index.php"),
	)
	res.OPcacheCompatible = opErr == nil && opCode == 0 && strings.Contains(opOut, `"total_cents":10200`)

	// Live PHP HTTP Server execution with our native whalephp.so
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return res, err
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	srvCtx, srvCancel := context.WithTimeout(ctx, 20*time.Second)
	defer srvCancel()
	srvCmd := exec.CommandContext(
		srvCtx,
		status.PHPBinary,
		"-d", "extension="+status.LoaderPath,
		"-S", addr,
		"-t", outDir,
	)
	srvCmd.Env = cleanEnv(map[string]string{
		"WHALEPHP_MASTER_KEY": keys.MasterKeyHex,
		"WHALEPHP_PUBLIC_KEY": keys.PublicKeyHex,
	})
	var srvStderr limitedBuffer
	srvStderr.limit = 64 * 1024
	srvCmd.Stderr = &srvStderr
	if err := srvCmd.Start(); err != nil {
		return res, fmt.Errorf("start native PHP HTTP server: %w", err)
	}
	defer func() {
		srvCancel()
		if srvCmd.Process != nil {
			_ = srvCmd.Process.Kill()
			_, _ = srvCmd.Process.Wait()
		}
	}()

	if err := waitForTCP(srvCtx, addr, 5*time.Second); err != nil {
		return res, fmt.Errorf("native PHP HTTP server did not open %s: %w (%s)", addr, err, srvStderr.String())
	}

	httpClient := &http.Client{Timeout: 5 * time.Second}
	tHTTP := time.Now()
	httpResp, err := httpClient.Get("http://" + addr + "/index.php?tier=enterprise&seats=10")
	res.HTTPDurationMs = time.Since(tHTTP).Milliseconds()
	if err != nil {
		return res, fmt.Errorf("HTTP GET to native PHP server failed: %w", err)
	}
	bodyBytes, _ := io.ReadAll(io.LimitReader(httpResp.Body, 128*1024))
	_ = httpResp.Body.Close()
	res.HTTPStatus = httpResp.StatusCode
	res.HTTPOutput = strings.TrimSpace(string(bodyBytes))
	if httpResp.StatusCode != http.StatusOK || !strings.Contains(res.HTTPOutput, `"total_cents":41650`) || !strings.Contains(res.HTTPOutput, `"sapi":"cli-server"`) {
		return res, fmt.Errorf("native HTTP server returned unexpected status=%d body=%s", httpResp.StatusCode, res.HTTPOutput)
	}

	// 7 Live Fail-Closed Security Checks
	// Check 1: Without whalephp.so
	noLdrOut, noLdrErr, noLdrCode, _ := runBounded(ctx, 8*time.Second, outDir, cleanEnv(nil), status.PHPBinary, filepath.Join(outDir, "index.php"))
	noLdrCombined := strings.TrimSpace(noLdrOut + " " + noLdrErr)
	res.SecurityChecks = append(res.SecurityChecks, NativeSecurityCheck{
		Name:     "no_loader_guard",
		Passed:   noLdrCode != 0 && (strings.Contains(noLdrCombined, "WhalePHP loader extension") || strings.Contains(noLdrCombined, "WALLPHP Native Loader")) && !strings.Contains(noLdrCombined, secretMarker),
		ExitCode: noLdrCode,
		Detail:   noLdrCombined,
	})

	// Check 2: Tampered armored payload character -> Ed25519 verify-before-decrypt fails closed
	tamperDir := filepath.Join(workDir, "tamper")
	_ = os.MkdirAll(filepath.Join(tamperDir, "app"), 0o755)
	tampered := tamperProtectedBytes(encPricingBytes)
	_ = os.WriteFile(filepath.Join(tamperDir, "app", "SecretPricingEngine.php"), tampered, 0o644)
	_ = os.WriteFile(filepath.Join(tamperDir, "index.php"), encIndexBytes, 0o644)
	tOut, tErr, tCode, _ := runBounded(ctx, 8*time.Second, tamperDir, runtimeEnv, status.PHPBinary, "-d", "extension="+status.LoaderPath, filepath.Join(tamperDir, "index.php"))
	tCombined := tOut + tErr
	res.SecurityChecks = append(res.SecurityChecks, NativeSecurityCheck{
		Name:     "tamper_ciphertext_flip",
		Passed:   tCode != 0 && (strings.Contains(tCombined, "Ed25519") || strings.Contains(tCombined, "mismatch") || strings.Contains(tCombined, "invalid")),
		ExitCode: tCode,
		Detail:   strings.TrimSpace(tCombined),
	})

	// Check 3: Wrong decryption key -> AES-256-GCM tag fails closed
	wrongKeyHex := "00" + keys.MasterKeyHex[2:]
	if strings.HasPrefix(keys.MasterKeyHex, "00") {
		wrongKeyHex = "ff" + keys.MasterKeyHex[2:]
	}
	wrongEnv := cleanEnv(map[string]string{
		"WHALEPHP_MASTER_KEY":  wrongKeyHex,
		"WHALEPHP_PUBLIC_KEY":  keys.PublicKeyHex,
		"WHALEPHP_SERVER_HOST": "127.0.0.1",
	})
	wkOut, wkErr, wkCode, _ := runBounded(ctx, 8*time.Second, outDir, wrongEnv, status.PHPBinary, "-d", "extension="+status.LoaderPath, filepath.Join(outDir, "index.php"))
	res.SecurityChecks = append(res.SecurityChecks, NativeSecurityCheck{
		Name:     "wrong_decryption_key",
		Passed:   wkCode != 0 && strings.Contains(wkOut+wkErr, "AES-256-GCM"),
		ExitCode: wkCode,
		Detail:   strings.TrimSpace(wkOut + " " + wkErr),
	})

	// Check 4: Relocated / renamed file -> opaque SHA-256 path binding fails closed
	relocPath := filepath.Join(outDir, "app", "RelocatedProbe.php")
	_ = os.WriteFile(relocPath, encPricingBytes, 0o644)
	rlOut, rlErr, rlCode, _ := runBounded(ctx, 8*time.Second, outDir, runtimeEnv, status.PHPBinary, "-d", "extension="+status.LoaderPath, relocPath)
	res.SecurityChecks = append(res.SecurityChecks, NativeSecurityCheck{
		Name:     "relocated_file_path_binding",
		Passed:   rlCode != 0 && strings.Contains(rlOut+rlErr, "relocated file rejected"),
		ExitCode: rlCode,
		Detail:   strings.TrimSpace(rlOut + " " + rlErr),
	})

	// Check 5: Expired license timestamp -> native loader rejects fail-closed
	expDir := filepath.Join(workDir, "expired")
	_ = os.MkdirAll(expDir, 0o755)
	expiredUnix := strconv.FormatInt(time.Now().UTC().Add(-2*time.Minute).Unix(), 10)
	_, encExpErr := adapter.Encode(ctx, protection.VendorEncodeRequest{
		Engine:       protection.EngineWhalePHPNative,
		WorkInputDir: srcDir,
		WorkOutDir:   expDir,
		Files:        []string{"index.php"},
		Options: map[string]string{
			"master_key_hex":   keys.MasterKeyHex,
			"signing_seed_hex": keys.SigningSeedHex,
			"product_id":       "whalephp-native-demo",
			"key_id":           keys.KeyID,
			"expires_at_unix":  expiredUnix,
		},
	})
	expOut, expErr, expCode := "", "", -1
	if encExpErr == nil {
		expOut, expErr, expCode, _ = runBounded(ctx, 8*time.Second, expDir, runtimeEnv, status.PHPBinary, "-d", "extension="+status.LoaderPath, filepath.Join(expDir, "index.php"))
	}
	res.SecurityChecks = append(res.SecurityChecks, NativeSecurityCheck{
		Name:     "expired_license_reject",
		Passed:   encExpErr == nil && expCode != 0 && strings.Contains(expOut+expErr, "expired"),
		ExitCode: expCode,
		Detail:   strings.TrimSpace(expOut + " " + expErr),
	})

	// Check 6: Unauthorized Host header against live domain-locked HTTP server -> HTTP 500 fail-closed
	badReq, _ := http.NewRequestWithContext(srvCtx, http.MethodGet, "http://"+addr+"/index.php", nil)
	badReq.Host = "evil.attacker.example"
	badResp, badErr := httpClient.Do(badReq)
	badStatus := 0
	badDetail := ""
	if badErr == nil {
		badBody, _ := io.ReadAll(io.LimitReader(badResp.Body, 4096))
		_ = badResp.Body.Close()
		badStatus = badResp.StatusCode
		badDetail = strings.TrimSpace(string(badBody))
	} else {
		badDetail = badErr.Error()
	}
	res.SecurityChecks = append(res.SecurityChecks, NativeSecurityCheck{
		Name:       "unauthorized_domain_http_500",
		Passed:     badErr == nil && badStatus == http.StatusInternalServerError && !strings.Contains(badDetail, secretMarker),
		HTTPStatus: badStatus,
		Detail:     fmt.Sprintf("HTTP %d for Host: evil.attacker.example (expected 500 fail-closed)", badStatus),
	})

	// Check 7: Revoked key_id via whalephp.revoked_keys CKL -> fails closed BEFORE decryption
	revOut, revErr, revCode, _ := runBounded(
		ctx,
		8*time.Second,
		outDir,
		runtimeEnv,
		status.PHPBinary,
		"-d", "extension="+status.LoaderPath,
		"-d", "whalephp.revoked_keys="+keys.KeyID,
		filepath.Join(outDir, "index.php"),
	)
	res.SecurityChecks = append(res.SecurityChecks, NativeSecurityCheck{
		Name:     "revoked_key_ckl_reject",
		Passed:   revCode != 0 && strings.Contains(revOut+revErr, "has been revoked"),
		ExitCode: revCode,
		Detail:   strings.TrimSpace(revOut + " " + revErr),
	})

	passedChecks := 0
	for _, sc := range res.SecurityChecks {
		if sc.Passed {
			passedChecks++
		}
	}
	res.SecurityChecksPassed = passedChecks
	res.SecurityChecksTotal = len(res.SecurityChecks)
	res.Passed = res.SourceUnchanged &&
		res.ZeroPlaintextOnDisk &&
		!res.UsesUserlandEval &&
		res.HTTPStatus == http.StatusOK &&
		res.OPcacheCompatible &&
		passedChecks == len(res.SecurityChecks)

	return res, nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func waitForTCP(ctx context.Context, addr string, maxWait time.Duration) error {
	deadline := time.Now().Add(maxWait)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		conn, err := net.DialTimeout("tcp", addr, 150*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("timeout waiting for %s", addr)
}

// LiveNativeValidationRequest configures live PHP verification of a user-encrypted WPHP03 output directory.
type LiveNativeValidationRequest struct {
	WorkspaceRoot     string
	PHPBinary         string
	OutputDir         string
	EntryRelPath      string
	ProtectedRelPaths []string
	MasterKeyHex      string
	PublicKeyHex      string
	AllowedHost       string
	TestHTTP          bool
}

// LiveNativeValidationReport captures real CLI, HTTP, and fail-closed security evidence for a WPHP03 build.
type LiveNativeValidationReport struct {
	Executed       bool                  `json:"executed"`
	SkippedReason  string                `json:"skippedReason,omitempty"`
	PHPVersion     string                `json:"phpVersion"`
	ThreadSafety   string                `json:"threadSafety"`
	LoaderPath     string                `json:"loaderPath"`
	LoaderVersion  string                `json:"loaderVersion"`
	CLISuccess     bool                  `json:"cliSuccess"`
	CLIExitCode    int                   `json:"cliExitCode"`
	CLIOutput      string                `json:"cliOutput"`
	CLIDurationMs  int64                 `json:"cliDurationMs"`
	HTTPTested     bool                  `json:"httpTested"`
	HTTPSuccess    bool                  `json:"httpSuccess"`
	HTTPStatus     int                   `json:"httpStatus"`
	HTTPOutput     string                `json:"httpOutput"`
	HTTPDurationMs int64                 `json:"httpDurationMs"`
	SecurityChecks []NativeSecurityCheck `json:"securityChecks"`
	AllPassed      bool                  `json:"allPassed"`
}

// ValidateLiveNativeBuild executes an encrypted WPHP03/WPHP02/WPHP01 output tree using WhalePHP's
// compiled whalephp Zend extension and proves 4 fail-closed native security checks without mutating OutputDir.
func ValidateLiveNativeBuild(ctx context.Context, req LiveNativeValidationRequest) (LiveNativeValidationReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	rep := LiveNativeValidationReport{
		SecurityChecks: make([]NativeSecurityCheck, 0, 4),
	}

	status := Discover(ctx, req.WorkspaceRoot, req.PHPBinary)
	rep.PHPVersion = status.PHPVersion
	rep.ThreadSafety = status.ThreadSafety
	rep.LoaderPath = status.LoaderPath
	rep.LoaderVersion = status.LoaderVersion

	if status.PHPBinary == "" {
		rep.SkippedReason = "PHP CLI binary not found on this host; install PHP via Runtime & Engines Auto-Bootstrapper to run live native verification."
		return rep, nil
	}
	if !status.LoaderReady {
		rep.SkippedReason = fmt.Sprintf("Native whalephp extension for host PHP %s is not installed locally (%s). Build artifacts are still valid WPHP03 files for Linux PHP 8.1–8.5 servers with whalephp.so.", status.PHPVersion, status.Notes)
		return rep, nil
	}

	entryRel := strings.TrimSpace(filepath.ToSlash(req.EntryRelPath))
	if entryRel == "" {
		rep.SkippedReason = "No runnable PHP entrypoint detected for live native verification."
		return rep, nil
	}
	entryAbs := filepath.Join(req.OutputDir, filepath.FromSlash(entryRel))
	if _, err := os.Stat(entryAbs); err != nil {
		rep.SkippedReason = fmt.Sprintf("Entrypoint %q not found in output directory.", entryRel)
		return rep, nil
	}

	allowedHost := strings.TrimSpace(req.AllowedHost)
	if allowedHost == "" {
		allowedHost = "127.0.0.1"
	} else if idx := strings.Index(allowedHost, ","); idx >= 0 {
		allowedHost = strings.TrimSpace(allowedHost[:idx])
	}
	allowedHost = strings.TrimPrefix(allowedHost, "*.")
	if allowedHost == "" {
		allowedHost = "127.0.0.1"
	}

	runtimeEnv := cleanEnv(map[string]string{
		"WHALEPHP_MASTER_KEY":  req.MasterKeyHex,
		"WHALEPHP_PUBLIC_KEY":  req.PublicKeyHex,
		"WHALEPHP_SERVER_HOST": allowedHost,
	})

	rep.Executed = true

	// 1. Live CLI execution via whalephp
	tCLI := time.Now()
	cliOut, cliErr, cliCode, _ := runBounded(ctx, 12*time.Second, req.OutputDir, runtimeEnv, status.PHPBinary, "-d", "extension="+status.LoaderPath, entryAbs)
	rep.CLIDurationMs = time.Since(tCLI).Milliseconds()
	rep.CLIExitCode = cliCode
	rep.CLISuccess = cliCode == 0
	if strings.TrimSpace(cliOut) != "" {
		rep.CLIOutput = strings.TrimSpace(cliOut)
	} else {
		rep.CLIOutput = strings.TrimSpace(cliErr)
	}

	// 2. Optional Live HTTP Server (php -S 127.0.0.1:<ephemeral>)
	if req.TestHTTP {
		rep.HTTPTested = true
		ln, lnErr := net.Listen("tcp", "127.0.0.1:0")
		if lnErr == nil {
			addr := ln.Addr().String()
			_ = ln.Close()

			docRoot := req.OutputDir
			reqPath := "/" + strings.TrimPrefix(entryRel, "/")
			if strings.HasPrefix(entryRel, "public/") {
				docRoot = filepath.Join(req.OutputDir, "public")
				reqPath = "/" + strings.TrimPrefix(entryRel, "public/")
			}

			srvCtx, srvCancel := context.WithTimeout(ctx, 15*time.Second)
			srvCmd := exec.CommandContext(srvCtx, status.PHPBinary, "-d", "extension="+status.LoaderPath, "-S", addr, "-t", docRoot)
			srvCmd.Dir = req.OutputDir
			srvCmd.Env = runtimeEnv
			var srvStderr bytes.Buffer
			srvCmd.Stderr = &srvStderr
			if startErr := srvCmd.Start(); startErr == nil {
				if waitForTCP(srvCtx, addr, 5*time.Second) == nil {
					httpClient := &http.Client{Timeout: 5 * time.Second}
					tHTTP := time.Now()
					httpReq, reqErr := http.NewRequestWithContext(srvCtx, http.MethodGet, "http://"+addr+reqPath, nil)
					var httpResp *http.Response
					var httpErr error
					if reqErr == nil {
						if strings.TrimSpace(req.AllowedHost) != "" {
							httpReq.Host = allowedHost
						}
						httpResp, httpErr = httpClient.Do(httpReq)
					} else {
						httpErr = reqErr
					}
					rep.HTTPDurationMs = time.Since(tHTTP).Milliseconds()
					if httpErr == nil {
						bodyBytes, _ := io.ReadAll(io.LimitReader(httpResp.Body, 128*1024))
						_ = httpResp.Body.Close()
						rep.HTTPStatus = httpResp.StatusCode
						rep.HTTPOutput = strings.TrimSpace(string(bodyBytes))
						rep.HTTPSuccess = httpResp.StatusCode >= 200 && httpResp.StatusCode < 400
					}
				}
				srvCancel()
				if srvCmd.Process != nil {
					_ = srvCmd.Process.Kill()
					_, _ = srvCmd.Process.Wait()
				}
			} else {
				srvCancel()
			}
		}
	}

	// Select a real protected WPHP03/WPHP02/WPHP01 target file for isolated scratch tamper tests
	probeRel := entryRel
	if len(req.ProtectedRelPaths) > 0 {
		for _, p := range req.ProtectedRelPaths {
			if filepath.ToSlash(p) == entryRel {
				probeRel = entryRel
				break
			}
		}
		if probeBytes, err := os.ReadFile(filepath.Join(req.OutputDir, filepath.FromSlash(probeRel))); err != nil || !isProtectedArtifact(probeBytes) {
			probeRel = filepath.ToSlash(req.ProtectedRelPaths[0])
		}
	}
	probeAbs := filepath.Join(req.OutputDir, filepath.FromSlash(probeRel))
	probeBytes, probeErr := os.ReadFile(probeAbs)
	if probeErr == nil && isProtectedArtifact(probeBytes) {
		scratchDir, mkErr := os.MkdirTemp("", "whalephp-native-verify-*")
		if mkErr == nil {
			defer os.RemoveAll(scratchDir)

			// Check 1: Without whalephp.so -> guard fails closed
			noOut, noErr, noCode, _ := runBounded(ctx, 8*time.Second, req.OutputDir, cleanEnv(nil), status.PHPBinary, probeAbs)
			noCombined := strings.TrimSpace(noOut + " " + noErr)
			rep.SecurityChecks = append(rep.SecurityChecks, NativeSecurityCheck{
				Name:     "no_loader_guard",
				Passed:   noCode != 0 && (strings.Contains(noCombined, "WhalePHP loader extension") || strings.Contains(noCombined, "WALLPHP Native Loader")),
				ExitCode: noCode,
				Detail:   noCombined,
			})

			// Check 2: 1-char/1-bit payload flip -> Ed25519 verify-before-decrypt rejects
			tamperTarget := filepath.Join(scratchDir, filepath.FromSlash(probeRel))
			_ = os.MkdirAll(filepath.Dir(tamperTarget), 0o755)
			tampered := tamperProtectedBytes(probeBytes)
			_ = os.WriteFile(tamperTarget, tampered, 0o600)
			tOut, tErr, tCode, _ := runBounded(ctx, 8*time.Second, scratchDir, runtimeEnv, status.PHPBinary, "-d", "extension="+status.LoaderPath, tamperTarget)
			tCombined := tOut + tErr
			rep.SecurityChecks = append(rep.SecurityChecks, NativeSecurityCheck{
				Name:     "tamper_ciphertext_flip",
				Passed:   tCode != 0 && (strings.Contains(tCombined, "Ed25519") || strings.Contains(tCombined, "mismatch") || strings.Contains(tCombined, "invalid")),
				ExitCode: tCode,
				Detail:   strings.TrimSpace(tCombined),
			})

			// Check 3: Wrong master decryption key -> AES-256-GCM rejects
			wrongKey := req.MasterKeyHex
			if len(wrongKey) >= 2 {
				if strings.HasPrefix(wrongKey, "00") {
					wrongKey = "ff" + wrongKey[2:]
				} else {
					wrongKey = "00" + wrongKey[2:]
				}
			}
			wrongEnv := cleanEnv(map[string]string{
				"WHALEPHP_MASTER_KEY":  wrongKey,
				"WHALEPHP_PUBLIC_KEY":  req.PublicKeyHex,
				"WHALEPHP_SERVER_HOST": allowedHost,
			})
			wkOut, wkErr, wkCode, _ := runBounded(ctx, 8*time.Second, req.OutputDir, wrongEnv, status.PHPBinary, "-d", "extension="+status.LoaderPath, probeAbs)
			rep.SecurityChecks = append(rep.SecurityChecks, NativeSecurityCheck{
				Name:     "wrong_decryption_key",
				Passed:   wkCode != 0 && strings.Contains(wkOut+wkErr, "AES-256-GCM"),
				ExitCode: wkCode,
				Detail:   strings.TrimSpace(wkOut + " " + wkErr),
			})

			// Check 4: Relocated filename -> opaque SHA-256 / signed rel_path binding rejects
			relocTarget := filepath.Join(scratchDir, "_whalephp_relocated_probe.php")
			_ = os.WriteFile(relocTarget, probeBytes, 0o600)
			rlOut, rlErr, rlCode, _ := runBounded(ctx, 8*time.Second, scratchDir, runtimeEnv, status.PHPBinary, "-d", "extension="+status.LoaderPath, relocTarget)
			rep.SecurityChecks = append(rep.SecurityChecks, NativeSecurityCheck{
				Name:     "relocated_file_path_binding",
				Passed:   rlCode != 0 && strings.Contains(rlOut+rlErr, "relocated file rejected"),
				ExitCode: rlCode,
				Detail:   strings.TrimSpace(rlOut + " " + rlErr),
			})
		}
	}

	allTamperPass := len(rep.SecurityChecks) > 0
	for _, sc := range rep.SecurityChecks {
		if !sc.Passed {
			allTamperPass = false
		}
	}
	rep.AllPassed = rep.CLISuccess && (!rep.HTTPTested || rep.HTTPSuccess) && allTamperPass
	return rep, nil
}
