package vendoradapter

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

type fakeProbe struct {
	output string
	err    error
	called bool
	args   []string
}

func (f *fakeProbe) ProbeVersion(ctx context.Context, binaryPath string, args []string) (string, error) {
	if ctx != nil && ctx.Err() != nil {
		return "", ctx.Err()
	}
	f.called = true
	f.args = append([]string(nil), args...)
	if f.err != nil {
		return "", f.err
	}
	return f.output, nil
}

type fakeCommandRunner struct {
	calls []CommandRequest
	fn    func(ctx context.Context, req CommandRequest) (CommandOutput, error)
}

func (f *fakeCommandRunner) Run(ctx context.Context, req CommandRequest) (CommandOutput, error) {
	reqCopy := req
	reqCopy.Args = append([]string(nil), req.Args...)
	f.calls = append(f.calls, reqCopy)
	if f.fn != nil {
		return f.fn(ctx, reqCopy)
	}
	return CommandOutput{ExitCode: 0, DurationMS: 12}, nil
}

func createDummyBinary(t *testing.T, name string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte("placeholder"), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func createDummyBinaryInDir(t *testing.T, dir, name string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func createDummyPHPBinary(t *testing.T) string {
	t.Helper()
	name := "php8.3"
	if runtime.GOOS == "windows" {
		name = "php8.3.exe"
	}
	return createDummyBinary(t, name)
}

func createSampleWorkspace(t *testing.T) string {
	t.Helper()
	ws := filepath.Join(t.TempDir(), "workspace")
	files := map[string]string{
		"public/index.php":               "<?php require __DIR__ . '/../app/Services/PricingEngine.php';\n",
		"app/Services/PricingEngine.php": "<?php namespace App\\Services; final class PricingEngine { public function price(): int { return 19800; } }\n",
		"app/Domain/LicensePolicy.php":   "<?php namespace App\\Domain; final class LicensePolicy { public function valid(): bool { return true; } }\n",
		"vendor/autoload.php":            "<?php // third-party vendor autoload\n",
		"storage/logs/laravel.log":       "log line\n",
	}
	for rel, content := range files {
		full := filepath.Join(ws, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return ws
}

func hashTreeSHA256(t *testing.T, root string) map[string]string {
	t.Helper()
	out := make(map[string]string)
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		data, rErr := os.ReadFile(path)
		if rErr != nil {
			return rErr
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			return relErr
		}
		sum := sha256.Sum256(data)
		out[filepath.ToSlash(rel)] = hex.EncodeToString(sum[:])
		return nil
	})
	if err != nil {
		t.Fatalf("hashTreeSHA256(%s): %v", root, err)
	}
	return out
}

func TestCanonicalCompatibilityStatusVocabulary(t *testing.T) {
	canonical := []CompatibilityStatus{
		StatusVerified,
		StatusVendorStated,
		StatusPlanned,
		StatusBlocked,
		StatusUnsupported,
		StatusUnknown,
	}
	for _, s := range canonical {
		if !IsValidStatus(s) {
			t.Errorf("expected %q to be valid status", s)
		}
	}
	if IsValidStatus(CompatibilityStatus("Guaranteed")) {
		t.Error("non-canonical status must be rejected")
	}
}

func TestPHPcubePreflightAdapterCapabilitiesAndReadOnlyBehavior(t *testing.T) {
	var adapter Adapter = NewPHPcubePreflightAdapter("")
	if adapter.Name() != "phpcube" {
		t.Fatalf("unexpected adapter name: %q", adapter.Name())
	}

	caps := adapter.GetCapabilities()
	if !caps.ReadOnlyPhase1 {
		t.Fatal("Phase 1 adapter must report ReadOnlyPhase1=true")
	}
	for _, claim := range caps.Claims {
		if claim.Status == StatusVerified {
			t.Fatalf("PHPcube Phase 1 capabilities must NEVER claim StatusVerified: %+v", claim)
		}
	}

	// Unconfigured binary -> Unknown / Blocked, never Verified.
	inst, err := adapter.DetectInstallation(context.Background())
	if err != nil {
		t.Fatalf("DetectInstallation unconfigured: %v", err)
	}
	if inst.Installed || inst.Status != StatusUnknown {
		t.Fatalf("expected not installed / Unknown, got %+v", inst)
	}

	// Preflight without binary on empty target -> Unknown.
	repEmpty, err := adapter.Preflight(context.Background(), TargetEnvironment{})
	if err != nil {
		t.Fatalf("Preflight empty target: %v", err)
	}
	if !repEmpty.ReadOnly || (repEmpty.OverallStatus != StatusUnknown && repEmpty.OverallStatus != StatusBlocked) {
		t.Fatalf("expected Unknown/Blocked for unconfigured binary, got %+v", repEmpty)
	}

	// Preflight for Windows x64 must be Unsupported even if binary exists.
	binPath := createDummyBinary(t, "phpcube")
	probe := &fakeProbe{output: "phpcube 2.1.0"}
	pc := &PHPcubePreflightAdapter{BinaryPath: binPath, Probe: probe}

	repWin, err := pc.Preflight(context.Background(), TargetEnvironment{
		OS:         "windows",
		Arch:       "x86_64",
		PHPVersion: "8.4",
		SAPI:       "fpm",
	})
	if err != nil {
		t.Fatalf("Preflight windows: %v", err)
	}
	if repWin.OverallStatus != StatusUnsupported {
		t.Fatalf("expected StatusUnsupported for PHPcube on Windows, got %q", repWin.OverallStatus)
	}
	if !probe.called || len(probe.args) != 1 || probe.args[0] != "--version" {
		t.Fatalf("expected read-only --version probe call, got called=%v args=%v", probe.called, probe.args)
	}

	// Preflight for Linux x86_64 PHP 8.4 with installed binary -> Vendor-stated (NEVER Verified!).
	repLinux, err := pc.Preflight(context.Background(), TargetEnvironment{
		OS:         "linux",
		Arch:       "x86_64",
		Libc:       "glibc",
		PHPVersion: "8.4.2",
		SAPI:       "fpm",
	})
	if err != nil {
		t.Fatalf("Preflight linux: %v", err)
	}
	if repLinux.OverallStatus != StatusVendorStated {
		t.Fatalf("expected StatusVendorStated (not Verified) for PHPcube Linux x86_64 PHP 8.4, got %q", repLinux.OverallStatus)
	}

	// Shared hosting without loader permission -> Blocked.
	repShared, err := pc.Preflight(context.Background(), TargetEnvironment{
		OS:               "linux",
		Arch:             "x86_64",
		PHPVersion:       "8.3",
		SAPI:             "fpm",
		SharedHosting:    true,
		CanInstallLoader: false,
	})
	if err != nil {
		t.Fatalf("Preflight shared hosting: %v", err)
	}
	if repShared.OverallStatus != StatusBlocked {
		t.Fatalf("expected StatusBlocked on shared hosting without loader install rights, got %q", repShared.OverallStatus)
	}
}

func TestIonCubePreflightAdapterCapabilitiesAndNegativeCases(t *testing.T) {
	var adapter Adapter = NewIonCubePreflightAdapter("")
	if adapter.Name() != "ioncube" {
		t.Fatalf("unexpected adapter name: %q", adapter.Name())
	}

	caps := adapter.GetCapabilities()
	if !caps.ReadOnlyPhase1 {
		t.Fatal("Phase 1 adapter must report ReadOnlyPhase1=true")
	}
	foundDynamicKeys := false
	foundLoader1551 := false
	for _, claim := range caps.Claims {
		if claim.Status == StatusVerified {
			t.Fatalf("ionCube Phase 1 capabilities must NEVER claim StatusVerified: %+v", claim)
		}
		if strings.Contains(claim.Feature, "Dynamic Keys") {
			foundDynamicKeys = true
		}
		if strings.Contains(claim.Description, "15.5.1") {
			foundLoader1551 = true
		}
	}
	if !foundDynamicKeys {
		t.Fatal("expected ionCube Dynamic Keys claim")
	}
	if !foundLoader1551 {
		t.Fatal("expected ionCube Loader v15.5.1 (2026-09-18) capability description")
	}

	// Unconfigured binary + target -> Blocked.
	repNoBin, err := adapter.Preflight(context.Background(), TargetEnvironment{
		OS:         "linux",
		Arch:       "x86_64",
		Libc:       "glibc",
		PHPVersion: "8.4",
		SAPI:       "fpm",
	})
	if err != nil {
		t.Fatalf("Preflight unconfigured: %v", err)
	}
	if repNoBin.OverallStatus != StatusBlocked {
		t.Fatalf("expected StatusBlocked when ionCube binary missing, got %q", repNoBin.OverallStatus)
	}

	// Installed binary + Linux x86_64 glibc PHP 8.5 runtime -> Vendor-stated + syntax warning.
	binPath := createDummyBinary(t, "ioncube_encoder15")
	probe := &fakeProbe{output: "ionCube PHP Encoder 15.0"}
	ic := &IonCubePreflightAdapter{BinaryPath: binPath, Probe: probe}

	rep85, err := ic.Preflight(context.Background(), TargetEnvironment{
		OS:         "linux",
		Arch:       "x86_64",
		Libc:       "glibc",
		PHPVersion: "8.5.0",
		SAPI:       "fpm",
	})
	if err != nil {
		t.Fatalf("Preflight PHP 8.5: %v", err)
	}
	if rep85.OverallStatus != StatusVendorStated {
		t.Fatalf("expected StatusVendorStated for ionCube PHP 8.5 runtime, got %q", rep85.OverallStatus)
	}
	if len(rep85.Warnings) == 0 {
		t.Error("expected warning about PHP 8.4 syntax vs 8.5 runtime")
	}

	// Windows without MSVC/NTS-ZTS -> Unknown.
	repWinIncomplete, err := ic.Preflight(context.Background(), TargetEnvironment{
		OS:         "windows",
		Arch:       "x64",
		PHPVersion: "8.4",
		SAPI:       "fpm",
	})
	if err != nil {
		t.Fatalf("Preflight windows incomplete: %v", err)
	}
	if repWinIncomplete.OverallStatus != StatusUnknown {
		t.Fatalf("expected StatusUnknown when Windows MSVC/NTS-ZTS omitted, got %q", repWinIncomplete.OverallStatus)
	}

	// Debug PHP build -> Blocked.
	repDebug, err := ic.Preflight(context.Background(), TargetEnvironment{
		OS:         "linux",
		Arch:       "x86_64",
		Libc:       "glibc",
		PHPVersion: "8.4",
		DebugBuild: true,
		SAPI:       "fpm",
	})
	if err != nil {
		t.Fatalf("Preflight debug build: %v", err)
	}
	if repDebug.OverallStatus != StatusBlocked {
		t.Fatalf("expected StatusBlocked for PHP debug build, got %q", repDebug.OverallStatus)
	}
}

func TestVendorBinaryAllowlistAndCancellationSecurity(t *testing.T) {
	// Reject unallowlisted executable (e.g. /bin/sh or shell injection attempt).
	for _, badPath := range []string{"/bin/sh", "/usr/bin/phpcube;rm -rf /", "../phpcube", "/tmp/bad\x00phpcube"} {
		a := NewPHPcubePreflightAdapter(badPath)
		if _, err := a.DetectInstallation(context.Background()); !errors.Is(err, ErrInvalidBinaryPath) {
			t.Errorf("PHPcube DetectInstallation(%q) expected ErrInvalidBinaryPath, got %v", badPath, err)
		}
		b := NewIonCubePreflightAdapter(badPath)
		if _, err := b.DetectInstallation(context.Background()); !errors.Is(err, ErrInvalidBinaryPath) {
			t.Errorf("ionCube DetectInstallation(%q) expected ErrInvalidBinaryPath, got %v", badPath, err)
		}
	}

	// Reject symlinked binary path.
	realBin := createDummyBinary(t, "phpcube")
	symBin := filepath.Join(t.TempDir(), "phpcube")
	if err := os.Symlink(realBin, symBin); err != nil {
		t.Fatal(err)
	}
	if _, err := NewPHPcubePreflightAdapter(symBin).DetectInstallation(context.Background()); !errors.Is(err, ErrInvalidBinaryPath) {
		t.Fatalf("expected ErrInvalidBinaryPath for symlinked binary, got %v", err)
	}

	// Respect cancelled context.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := NewPHPcubePreflightAdapter("").DetectInstallation(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	// Probe failure returns StatusBlocked and error.
	binPath := createDummyBinary(t, "phpcube")
	failAdapter := &PHPcubePreflightAdapter{
		BinaryPath: binPath,
		Probe:      &fakeProbe{err: ErrProbeFailed},
	}
	inst, err := failAdapter.DetectInstallation(context.Background())
	if !errors.Is(err, ErrProbeFailed) || inst.Installed || inst.Status != StatusBlocked {
		t.Fatalf("expected StatusBlocked and ErrProbeFailed on probe error, got inst=%+v err=%v", inst, err)
	}
}

func TestSafeExecProbeTimeoutExitAndTruncation(t *testing.T) {
	probe := SafeExecProbe{
		Timeout:  2 * time.Second,
		MaxBytes: 16,
	}

	// Cancelled context returns immediately.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := probe.ProbeVersion(cctx, "/bin/true", nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	if runtime.GOOS != "windows" {
		// Non-zero exit code returns ErrProbeFailed.
		if falsePath, err := exec.LookPath("false"); err == nil {
			if _, pErr := probe.ProbeVersion(context.Background(), falsePath, nil); !errors.Is(pErr, ErrProbeFailed) {
				t.Fatalf("expected ErrProbeFailed on non-zero exit, got %v", pErr)
			}
		}

		// Timeout enforced cleanly.
		if sleepPath, err := exec.LookPath("sleep"); err == nil {
			shortProbe := SafeExecProbe{Timeout: 50 * time.Millisecond, MaxBytes: 64}
			if _, pErr := shortProbe.ProbeVersion(context.Background(), sleepPath, []string{"5"}); !errors.Is(pErr, ErrProbeFailed) {
				t.Fatalf("expected ErrProbeFailed on timeout, got %v", pErr)
			}
		}

		// Bounded output truncation enforced.
		if printfPath, err := exec.LookPath("printf"); err == nil {
			out, pErr := probe.ProbeVersion(context.Background(), printfPath, []string{"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"})
			if pErr != nil {
				t.Fatalf("ProbeVersion printf failed: %v", pErr)
			}
			if len(out) > 16 || out != "ABCDEFGHIJKLMNOP" {
				t.Fatalf("expected output truncated to 16 bytes, got %q (len=%d)", out, len(out))
			}
		}
	} else if goPath, err := exec.LookPath("go"); err == nil {
		// Native statically-linked Windows probe avoids MSYS2/Cygwin DLL path dependencies under minimal env.
		out, pErr := probe.ProbeVersion(context.Background(), goPath, []string{"version"})
		if pErr != nil {
			t.Fatalf("ProbeVersion go version failed on Windows: %v", pErr)
		}
		if len(out) == 0 || len(out) > 16 || !strings.HasPrefix(out, "go version") {
			t.Fatalf("expected truncated go version output (<=16 bytes), got %q (len=%d)", out, len(out))
		}
	}
}

func TestPHPcubeBuildArgumentsAndSecurityValidation(t *testing.T) {
	ws := createSampleWorkspace(t)
	outDir := filepath.Join(t.TempDir(), "isolated-out")
	installDir := t.TempDir()
	cliBin := createDummyBinaryInDir(t, installDir, "phpcube-cli")
	licFile := filepath.Join(installDir, "license.lic")
	if err := os.WriteFile(licFile, []byte("LICENSE-DATA-CUSTOMER-MANAGED"), 0o600); err != nil {
		t.Fatal(err)
	}

	var adapter EncoderAdapter = NewPHPcubeAdapter(cliBin)

	// 1. Standalone phpcube-cli with sibling license.lic (no --key needed).
	exe, args, redactedCmd, err := adapter.BuildArguments(EncodeRequest{
		WorkspaceDir:      ws,
		OutputDir:         outDir,
		PHPTarget:         "8.4",
		ProtectedRelPaths: []string{"app/Services/PricingEngine.php"},
	})
	if err != nil {
		t.Fatalf("BuildArguments phpcube-cli: %v", err)
	}
	if exe != cliBin {
		t.Fatalf("expected exe %q, got %q", cliBin, exe)
	}
	wantTarget := filepath.Join(outDir, "app", "Services", "PricingEngine.php")
	if len(args) != 3 || args[0] != "encrypt" || args[1] != wantTarget || args[2] != "--in-place" {
		t.Fatalf("unexpected phpcube-cli args: %v", args)
	}
	if !strings.Contains(redactedCmd, "encrypt") || !strings.Contains(redactedCmd, "--in-place") {
		t.Fatalf("unexpected redactedCmd: %q", redactedCmd)
	}

	// 2. Standalone phpcube-cli with user-supplied --key (must be redacted in redactedCmd!).
	const secretKey = "TopSecretPHPcubeCustomerKey999!"
	_, keyArgs, keyRedactedCmd, err := adapter.BuildArguments(EncodeRequest{
		WorkspaceDir:      ws,
		OutputDir:         outDir,
		PHPTarget:         "8.3",
		ProtectedRelPaths: []string{"app/Services/PricingEngine.php"},
		EncryptionKey:     secretKey,
	})
	if err != nil {
		t.Fatalf("BuildArguments with key: %v", err)
	}
	if len(keyArgs) != 4 || keyArgs[3] != "--key="+secretKey {
		t.Fatalf("expected raw args to carry --key flag, got %v", keyArgs)
	}
	if strings.Contains(keyRedactedCmd, secretKey) {
		t.Fatalf("redactedCmd MUST NEVER leak raw encryption key: %q", keyRedactedCmd)
	}
	if !strings.Contains(keyRedactedCmd, "--key=[REDACTED]") {
		t.Fatalf("expected --key=[REDACTED] in redactedCmd, got %q", keyRedactedCmd)
	}

	// 3. Space-separated --key in ExtraAllowlistedFlags must also be redacted.
	_, _, spaceKeyCmd, err := adapter.BuildArguments(EncodeRequest{
		WorkspaceDir:          ws,
		OutputDir:             outDir,
		ProtectedRelPaths:     []string{"app/Services/PricingEngine.php"},
		ExtraAllowlistedFlags: []string{"--key", secretKey, "--strict"},
	})
	if err != nil {
		t.Fatalf("BuildArguments with extra --key: %v", err)
	}
	if strings.Contains(spaceKeyCmd, secretKey) || !strings.Contains(spaceKeyCmd, "--key=[REDACTED]") {
		t.Fatalf("space-separated --key must be redacted, got %q", spaceKeyCmd)
	}

	// 4. PHP CLI script mode (tools/encrypt.php + protected_files.txt).
	toolsDir := filepath.Join(installDir, "tools")
	encryptScript := createDummyBinaryInDir(t, toolsDir, "encrypt.php")
	phpBin := createDummyPHPBinary(t)
	scriptExe, scriptArgs, scriptCmd, err := NewPHPcubeAdapter("").BuildArguments(EncodeRequest{
		WorkspaceDir:      ws,
		OutputDir:         outDir,
		PHPTarget:         "8.5",
		PHPRuntimePath:    phpBin,
		EncryptScriptPath: encryptScript,
		ProtectedRelPaths: []string{"app/Services/PricingEngine.php", "app/Domain/LicensePolicy.php"},
	})
	if err != nil {
		t.Fatalf("BuildArguments encrypt.php: %v", err)
	}
	if !strings.HasPrefix(strings.ToLower(filepath.Base(scriptExe)), "php") {
		t.Fatalf("expected php runtime executable, got %q", scriptExe)
	}
	wantListFlag := "--list=" + filepath.Join(outDir, "protected_files.txt")
	if len(scriptArgs) != 3 || scriptArgs[0] != encryptScript || scriptArgs[1] != wantListFlag || scriptArgs[2] != "--in-place" {
		t.Fatalf("unexpected encrypt.php args: %v", scriptArgs)
	}
	if strings.Contains(scriptCmd, "--exclude") {
		t.Fatalf("PHPcube must never emit --exclude flag: %q", scriptCmd)
	}

	// 5. Reject --exclude in ExtraAllowlistedFlags (PHPcube has NO --exclude flag).
	if _, _, _, err := adapter.BuildArguments(EncodeRequest{
		WorkspaceDir:          ws,
		OutputDir:             outDir,
		ProtectedRelPaths:     []string{"app/Services/PricingEngine.php"},
		ExtraAllowlistedFlags: []string{"--exclude=vendor/"},
	}); !errors.Is(err, ErrUnsupportedFlag) {
		t.Fatalf("expected ErrUnsupportedFlag for --exclude on PHPcube, got %v", err)
	}

	// 6. Missing license.lic when no key supplied -> fail closed with ErrMissingLicense.
	noLicBin := createDummyBinary(t, "phpcube-cli")
	if _, _, _, err := NewPHPcubeAdapter(noLicBin).BuildArguments(EncodeRequest{
		WorkspaceDir:      ws,
		OutputDir:         outDir,
		ProtectedRelPaths: []string{"app/Services/PricingEngine.php"},
	}); !errors.Is(err, ErrMissingLicense) {
		t.Fatalf("expected ErrMissingLicense when license.lic and key both absent, got %v", err)
	}

	// 7. Missing binary -> ErrMissingPrerequisite.
	if _, _, _, err := NewPHPcubeAdapter("").BuildArguments(EncodeRequest{
		WorkspaceDir:      ws,
		OutputDir:         outDir,
		ProtectedRelPaths: []string{"app/Services/PricingEngine.php"},
	}); !errors.Is(err, ErrMissingPrerequisite) {
		t.Fatalf("expected ErrMissingPrerequisite when binary unset, got %v", err)
	}
	if _, _, _, err := NewPHPcubeAdapter(filepath.Join(t.TempDir(), "phpcube-cli")).BuildArguments(EncodeRequest{
		WorkspaceDir:      ws,
		OutputDir:         outDir,
		ProtectedRelPaths: []string{"app/Services/PricingEngine.php"},
	}); !errors.Is(err, ErrMissingPrerequisite) {
		t.Fatalf("expected ErrMissingPrerequisite when binary missing on disk, got %v", err)
	}

	// 8. Unsafe OutputDir (equal to or inside WorkspaceDir or SourceDir) -> ErrUnsafeOutputPath.
	srcDir := filepath.Join(t.TempDir(), "customer-src")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, badOut := range []string{ws, filepath.Join(ws, "nested-out"), srcDir, filepath.Join(srcDir, "sub"), filepath.Dir(ws)} {
		if _, _, _, err := adapter.BuildArguments(EncodeRequest{
			WorkspaceDir:      ws,
			SourceDir:         srcDir,
			OutputDir:         badOut,
			ProtectedRelPaths: []string{"app/Services/PricingEngine.php"},
		}); !errors.Is(err, ErrUnsafeOutputPath) {
			t.Errorf("BuildArguments with unsafe outputDir %q expected ErrUnsafeOutputPath, got %v", badOut, err)
		}
	}

	// 9. Traversal / invalid ProtectedRelPaths / NUL / unsupported PHP target.
	for _, badRel := range []string{"../escape.php", "app/../../etc/passwd", "/etc/passwd", `C:\Windows\win.ini`, "-flag.php", "bad\x00file.php"} {
		if _, _, _, err := adapter.BuildArguments(EncodeRequest{
			WorkspaceDir:      ws,
			OutputDir:         outDir,
			ProtectedRelPaths: []string{badRel},
		}); !errors.Is(err, ErrInvalidEncodeRequest) {
			t.Errorf("ProtectedRelPaths=%q expected ErrInvalidEncodeRequest, got %v", badRel, err)
		}
	}
	if _, _, _, err := adapter.BuildArguments(EncodeRequest{
		WorkspaceDir:      ws,
		OutputDir:         outDir,
		PHPTarget:         "7.4",
		ProtectedRelPaths: []string{"app/Services/PricingEngine.php"},
	}); !errors.Is(err, ErrInvalidEncodeRequest) {
		t.Fatalf("expected ErrInvalidEncodeRequest for PHP 7.4 on PHPcube, got %v", err)
	}
}

func TestPHPcubeEncodeEndToEndWithFakeRunner(t *testing.T) {
	ws := createSampleWorkspace(t)
	origHashes := hashTreeSHA256(t, ws)
	outDir := filepath.Join(t.TempDir(), "phpcube-out")

	cliBin := createDummyBinary(t, "phpcube-cli")
	const secretKey = "SuperSecretPHPcubeKey42"
	runner := &fakeCommandRunner{
		fn: func(ctx context.Context, req CommandRequest) (CommandOutput, error) {
			if req.WorkingDir != outDir {
				return CommandOutput{}, fmt.Errorf("expected WorkingDir=%q, got %q", outDir, req.WorkingDir)
			}
			// Simulate in-place mutation ONLY inside isolated OutputDir.
			targetFile := req.Args[1]
			if err := os.WriteFile(targetFile, []byte("PHPCUBE_FAKE_TEST_MARKER"), 0o644); err != nil {
				return CommandOutput{}, err
			}
			return CommandOutput{
				Stdout:     []byte("Encoded ok with --key=" + secretKey + " and raw " + secretKey + "\n"),
				Stderr:     []byte("debug Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\n-----BEGIN PRIVATE KEY-----\nMIIEvQIBADAN\n-----END PRIVATE KEY-----\n"),
				ExitCode:   0,
				DurationMS: 18,
			}, nil
		},
	}

	adapter := &PHPcubePreflightAdapter{
		BinaryPath: cliBin,
		Runner:     runner,
	}

	res, err := adapter.Encode(context.Background(), EncodeRequest{
		WorkspaceDir:      ws,
		OutputDir:         outDir,
		PHPTarget:         "8.3",
		ProtectedRelPaths: []string{"app/Services/PricingEngine.php", "app/Domain/LicensePolicy.php"},
		ExcludeDirs:       []string{"vendor/", "storage/"},
		EncryptionKey:     secretKey,
	})
	if err != nil {
		t.Fatalf("PHPcube Encode failed: %v", err)
	}
	if res.Engine != "phpcube" || res.Status != StatusVendorStated || res.ExitCode != 0 || res.ProtectedCount != 2 {
		t.Fatalf("unexpected EncodeResult: %+v", res)
	}
	if len(runner.calls) != 2 {
		t.Fatalf("expected 2 per-file phpcube-cli calls, got %d", len(runner.calls))
	}

	// Verify original WorkspaceDir was NEVER mutated!
	afterHashes := hashTreeSHA256(t, ws)
	if len(afterHashes) != len(origHashes) {
		t.Fatalf("workspace file count changed: before=%d after=%d", len(origHashes), len(afterHashes))
	}
	for k, h := range origHashes {
		if afterHashes[k] != h {
			t.Fatalf("workspace file %q was modified during PHPcube --in-place encode!", k)
		}
	}

	// Verify vendor/ was excluded from isolated copy.
	if _, statErr := os.Stat(filepath.Join(outDir, "vendor", "autoload.php")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected vendor/ to be excluded from isolated output copy, statErr=%v", statErr)
	}

	// Verify strict secret redaction across ALL fields of EncodeResult.
	for fieldName, val := range map[string]string{
		"CommandSummary": res.CommandSummary,
		"Args":           strings.Join(res.Args, " "),
		"StdoutRedacted": res.StdoutRedacted,
		"StderrRedacted": res.StderrRedacted,
	} {
		if strings.Contains(val, secretKey) {
			t.Errorf("%s leaked secret key: %q", fieldName, val)
		}
		if strings.Contains(val, "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9") {
			t.Errorf("%s leaked Bearer token: %q", fieldName, val)
		}
		if strings.Contains(val, "MIIEvQIBADAN") {
			t.Errorf("%s leaked PEM private key: %q", fieldName, val)
		}
	}

	// Now test tools/encrypt.php list mode end-to-end with protected_files.txt verification!
	scriptOutDir := filepath.Join(t.TempDir(), "phpcube-script-out")
	installDir := t.TempDir()
	encryptScript := createDummyBinaryInDir(t, filepath.Join(installDir, "tools"), "encrypt.php")
	if err := os.WriteFile(filepath.Join(installDir, "license.lic"), []byte("VALID-PHPCUBE-LIC"), 0o600); err != nil {
		t.Fatal(err)
	}
	phpBin := createDummyPHPBinary(t)

	var observedListContent string
	scriptRunner := &fakeCommandRunner{
		fn: func(ctx context.Context, req CommandRequest) (CommandOutput, error) {
			// Extract --list=<path> and read the file while the subprocess is running.
			var listPath string
			for _, a := range req.Args {
				if strings.HasPrefix(a, "--list=") {
					listPath = strings.TrimPrefix(a, "--list=")
				}
			}
			if listPath == "" {
				return CommandOutput{}, errors.New("missing --list flag")
			}
			raw, rErr := os.ReadFile(listPath)
			if rErr != nil {
				return CommandOutput{}, rErr
			}
			observedListContent = string(raw)
			return CommandOutput{Stdout: []byte("Batch encrypted 2 files\n"), ExitCode: 0, DurationMS: 25}, nil
		},
	}

	scriptAdapter := &PHPcubePreflightAdapter{
		PHPRuntimePath:    phpBin,
		EncryptScriptPath: encryptScript,
		Runner:            scriptRunner,
	}
	sRes, err := scriptAdapter.Encode(context.Background(), EncodeRequest{
		WorkspaceDir:      ws,
		OutputDir:         scriptOutDir,
		PHPTarget:         "8.4",
		ProtectedRelPaths: []string{"app/Services/PricingEngine.php", "app/Domain/LicensePolicy.php"},
	})
	if err != nil {
		t.Fatalf("PHPcube encrypt.php Encode failed: %v", err)
	}
	if sRes.Status != StatusVendorStated || sRes.ProtectedCount != 2 {
		t.Fatalf("unexpected script EncodeResult: %+v", sRes)
	}
	wantList := "app/Services/PricingEngine.php\napp/Domain/LicensePolicy.php\n"
	if observedListContent != wantList {
		t.Fatalf("protected_files.txt mismatch:\ngot:  %q\nwant: %q", observedListContent, wantList)
	}
	// Verify temporary protected_files.txt was cleaned up after run.
	if _, statErr := os.Stat(filepath.Join(scriptOutDir, "protected_files.txt")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected temporary protected_files.txt to be removed after encode, statErr=%v", statErr)
	}
}

func TestIonCubeBuildArgumentsAndSecurityInvariants(t *testing.T) {
	ws := createSampleWorkspace(t)
	srcDir := filepath.Join(t.TempDir(), "orig-source")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(t.TempDir(), "ioncube-out")
	binPath := createDummyBinary(t, "ioncube_encoder15")
	licPath := filepath.Join(t.TempDir(), "customer.lic")
	if err := os.WriteFile(licPath, []byte("IONCUBE-CUSTOMER-LICENSE"), 0o600); err != nil {
		t.Fatal(err)
	}

	var adapter EncoderAdapter = NewIonCubeAdapter(binPath)
	const secretPass = "UltraSecretIonCubePass123!"

	exe, args, redactedCmd, err := adapter.BuildArguments(EncodeRequest{
		WorkspaceDir:          ws,
		SourceDir:             srcDir,
		OutputDir:             outDir,
		PHPTarget:             "8.4",
		ExcludeDirs:           []string{"vendor/", ".git/", "node_modules/", "storage/"},
		IgnorePatterns:        []string{"*.map", "tests/*"},
		EncodePatterns:        []string{"app/Domain/*.php"},
		ProtectedRelPaths:     []string{"app/Services/PricingEngine.php"},
		LicenseFilePath:       licPath,
		IgnoreStrictWarnings:  true,
		ExtraAllowlistedFlags: []string{"--passphrase=" + secretPass, "--optimize=max"},
	})
	if err != nil {
		t.Fatalf("ionCube BuildArguments failed: %v", err)
	}
	if exe != binPath {
		t.Fatalf("expected exe %q, got %q", binPath, exe)
	}

	// Verify exact official CLI flag structure and final positional workspace argument.
	expectedPrefix := []string{
		"--into", outDir,
		"--create-target",
		"--skip", "vendor/",
		"--skip", ".git/",
		"--skip", "node_modules/",
		"--skip", "storage/",
		"--ignore", "*.map",
		"--ignore", "tests/*",
		"--encode", "app/Domain/*.php",
		"--encode", "app/Services/PricingEngine.php",
		"--with-license", licPath,
		"--ignore-strict-warnings",
		"--passphrase=" + secretPass,
		"--optimize=max",
		ws,
	}
	if len(args) != len(expectedPrefix) {
		t.Fatalf("args length mismatch:\ngot (%d):  %v\nwant (%d): %v", len(args), args, len(expectedPrefix), expectedPrefix)
	}
	for i := range expectedPrefix {
		if args[i] != expectedPrefix[i] {
			t.Errorf("arg[%d] mismatch: got %q, want %q", i, args[i], expectedPrefix[i])
		}
	}
	if strings.Contains(redactedCmd, secretPass) {
		t.Fatalf("ionCube redactedCmd leaked passphrase: %q", redactedCmd)
	}
	if !strings.Contains(redactedCmd, "--passphrase=[REDACTED]") {
		t.Fatalf("expected --passphrase=[REDACTED] in redactedCmd, got %q", redactedCmd)
	}
	if strings.Contains(redactedCmd, "--allow-encoding-into-source") {
		t.Fatalf("ionCube must NEVER emit --allow-encoding-into-source: %q", redactedCmd)
	}

	// Reject --allow-encoding-into-source explicitly.
	if _, _, _, err := adapter.BuildArguments(EncodeRequest{
		WorkspaceDir:          ws,
		OutputDir:             outDir,
		ExtraAllowlistedFlags: []string{"--allow-encoding-into-source"},
	}); !errors.Is(err, ErrUnsupportedFlag) {
		t.Fatalf("expected ErrUnsupportedFlag for --allow-encoding-into-source, got %v", err)
	}

	// Reject OutputDir equal to or inside WorkspaceDir or SourceDir.
	for _, badOut := range []string{ws, filepath.Join(ws, "out"), srcDir, filepath.Join(srcDir, "out"), filepath.Dir(ws)} {
		if _, _, _, err := adapter.BuildArguments(EncodeRequest{
			WorkspaceDir: ws,
			SourceDir:    srcDir,
			OutputDir:    badOut,
		}); !errors.Is(err, ErrUnsafeOutputPath) {
			t.Errorf("ionCube unsafe OutputDir %q expected ErrUnsafeOutputPath, got %v", badOut, err)
		}
	}

	// Reject empty/whitespace/missing --with-license path.
	if _, _, _, err := adapter.BuildArguments(EncodeRequest{
		WorkspaceDir:    ws,
		OutputDir:       outDir,
		LicenseFilePath: "   ",
	}); !errors.Is(err, ErrMissingLicense) {
		t.Fatalf("expected ErrMissingLicense for whitespace LicenseFilePath, got %v", err)
	}
	for _, badFlag := range [][]string{{"--with-license"}, {"--with-license="}, {"--with-license", "   "}, {"--with-license", filepath.Join(t.TempDir(), "missing.lic")}} {
		if _, _, _, err := adapter.BuildArguments(EncodeRequest{
			WorkspaceDir:          ws,
			OutputDir:             outDir,
			ExtraAllowlistedFlags: badFlag,
		}); !errors.Is(err, ErrMissingLicense) {
			t.Errorf("ionCube ExtraAllowlistedFlags=%v expected ErrMissingLicense, got %v", badFlag, err)
		}
	}

	// Reject unallowlisted flags, missing binary, traversal, and unsupported PHP versions.
	if _, _, _, err := adapter.BuildArguments(EncodeRequest{
		WorkspaceDir:          ws,
		OutputDir:             outDir,
		ExtraAllowlistedFlags: []string{"--exec-shell=id"},
	}); !errors.Is(err, ErrUnsupportedFlag) {
		t.Fatalf("expected ErrUnsupportedFlag for unknown flag, got %v", err)
	}
	if _, _, _, err := NewIonCubeAdapter("").BuildArguments(EncodeRequest{
		WorkspaceDir: ws,
		OutputDir:    outDir,
	}); !errors.Is(err, ErrMissingPrerequisite) {
		t.Fatalf("expected ErrMissingPrerequisite when binary unset, got %v", err)
	}
	if _, _, _, err := adapter.BuildArguments(EncodeRequest{
		WorkspaceDir:      ws,
		OutputDir:         outDir,
		ProtectedRelPaths: []string{"../escape.php"},
	}); !errors.Is(err, ErrInvalidEncodeRequest) {
		t.Fatalf("expected ErrInvalidEncodeRequest for traversal in ProtectedRelPaths, got %v", err)
	}
	if _, _, _, err := adapter.BuildArguments(EncodeRequest{
		WorkspaceDir: ws,
		OutputDir:    outDir,
		PHPTarget:    "7.4",
	}); !errors.Is(err, ErrInvalidEncodeRequest) {
		t.Fatalf("expected ErrInvalidEncodeRequest for PHP 7.4 on ionCube 15, got %v", err)
	}
}

func TestIonCubeAndPHPcubeEncodeFailureModesTruncationTimeoutAndCancel(t *testing.T) {
	ws := createSampleWorkspace(t)
	outDir := filepath.Join(t.TempDir(), "ioncube-out")
	icBin := createDummyBinary(t, "ioncube_encoder15")

	// 1. ionCube success + 300 KiB stdout/stderr truncation + secret redaction + PHP 8.5 warning.
	oversizedOut := append([]byte("secret "+"sk_live_"+"1234567890abcdef WALLPHP-AAAA-BBBB-CCCC "), bytes.Repeat([]byte("A"), 300*1024)...)
	oversizedErr := append([]byte("warn --passphrase=DontLeakMe99 "), bytes.Repeat([]byte("E"), 300*1024)...)
	icRunner := &fakeCommandRunner{
		fn: func(ctx context.Context, req CommandRequest) (CommandOutput, error) {
			return CommandOutput{
				Stdout:     oversizedOut,
				Stderr:     oversizedErr,
				ExitCode:   0,
				DurationMS: 42,
			}, nil
		},
	}
	icAdapter := &IonCubePreflightAdapter{BinaryPath: icBin, Runner: icRunner}
	res, err := icAdapter.Encode(context.Background(), EncodeRequest{
		WorkspaceDir:          ws,
		OutputDir:             outDir,
		PHPTarget:             "8.5",
		ProtectedRelPaths:     []string{"app/Services/PricingEngine.php"},
		ExtraAllowlistedFlags: []string{"--passphrase=DontLeakMe99"},
	})
	if err != nil {
		t.Fatalf("ionCube Encode failed: %v", err)
	}
	if res.Status != StatusVendorStated || res.ProtectedCount != 1 || res.DurationMS != 42 {
		t.Fatalf("unexpected ionCube EncodeResult: %+v", res)
	}
	if len(res.StdoutRedacted) > defaultMaxOutputBytes || len(res.StderrRedacted) > defaultMaxOutputBytes {
		t.Fatalf("redacted output exceeded 256 KiB cap: stdout=%d stderr=%d", len(res.StdoutRedacted), len(res.StderrRedacted))
	}
	if strings.Contains(res.StdoutRedacted, "sk_live_"+"1234567890abcdef") || strings.Contains(res.StdoutRedacted, "WALLPHP-AAAA-BBBB-CCCC") {
		t.Fatalf("stdout leaked secret: %q", res.StdoutRedacted[:120])
	}
	if strings.Contains(res.StderrRedacted, "DontLeakMe99") {
		t.Fatalf("stderr leaked passphrase: %q", res.StderrRedacted[:120])
	}
	if len(res.Warnings) < 3 {
		t.Fatalf("expected PHP 8.5 + stdout/stderr truncation warnings, got %v", res.Warnings)
	}

	// 2. ionCube non-zero exit code -> ErrVendorExecutionFailed + StatusBlocked.
	icFail := &IonCubePreflightAdapter{
		BinaryPath: icBin,
		Runner: &fakeCommandRunner{
			fn: func(ctx context.Context, req CommandRequest) (CommandOutput, error) {
				return CommandOutput{Stderr: []byte("license expired --passphrase=SecretFail1"), ExitCode: 2, DurationMS: 9}, nil
			},
		},
	}
	failRes, err := icFail.Encode(context.Background(), EncodeRequest{
		WorkspaceDir: ws,
		OutputDir:    filepath.Join(t.TempDir(), "ic-fail-out"),
	})
	if !errors.Is(err, ErrVendorExecutionFailed) || failRes.Status != StatusBlocked || failRes.ExitCode != 2 || failRes.ProtectedCount != 0 {
		t.Fatalf("expected ErrVendorExecutionFailed/StatusBlocked/exit 2, got res=%+v err=%v", failRes, err)
	}
	if strings.Contains(failRes.StderrRedacted, "SecretFail1") {
		t.Fatalf("failure stderr leaked secret: %q", failRes.StderrRedacted)
	}

	// 3. ionCube timeout -> ErrExecutionTimeout + context.DeadlineExceeded.
	icTimeout := &IonCubePreflightAdapter{
		BinaryPath: icBin,
		Runner: &fakeCommandRunner{
			fn: func(ctx context.Context, req CommandRequest) (CommandOutput, error) {
				return CommandOutput{ExitCode: -1, DurationMS: 50}, fmt.Errorf("%w: %w", ErrExecutionTimeout, context.DeadlineExceeded)
			},
		},
	}
	tRes, err := icTimeout.Encode(context.Background(), EncodeRequest{
		WorkspaceDir: ws,
		OutputDir:    filepath.Join(t.TempDir(), "ic-timeout-out"),
		Timeout:      50 * time.Millisecond,
	})
	if !errors.Is(err, ErrExecutionTimeout) || !errors.Is(err, context.DeadlineExceeded) || tRes.Status != StatusBlocked {
		t.Fatalf("expected ErrExecutionTimeout/DeadlineExceeded, got res=%+v err=%v", tRes, err)
	}

	// 4. Context cancellation before execution -> context.Canceled.
	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := icAdapter.Encode(cancelCtx, EncodeRequest{WorkspaceDir: ws, OutputDir: outDir}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled for ionCube, got %v", err)
	}

	// 5. PHPcube multi-file partial failure stops immediately on file 2/2 with exit code 3.
	pcBin := createDummyBinary(t, "phpcube-cli")
	callNum := 0
	pcFail := &PHPcubePreflightAdapter{
		BinaryPath: pcBin,
		Runner: &fakeCommandRunner{
			fn: func(ctx context.Context, req CommandRequest) (CommandOutput, error) {
				callNum++
				if callNum == 2 {
					return CommandOutput{Stderr: []byte("failed --key=FailKey123"), ExitCode: 3, DurationMS: 7}, nil
				}
				return CommandOutput{Stdout: []byte("ok\n"), ExitCode: 0, DurationMS: 5}, nil
			},
		},
	}
	pcRes, err := pcFail.Encode(context.Background(), EncodeRequest{
		WorkspaceDir:      ws,
		OutputDir:         filepath.Join(t.TempDir(), "pc-fail-out"),
		ProtectedRelPaths: []string{"app/Services/PricingEngine.php", "app/Domain/LicensePolicy.php"},
		EncryptionKey:     "FailKey123",
	})
	if !errors.Is(err, ErrVendorExecutionFailed) || pcRes.Status != StatusBlocked || pcRes.ExitCode != 3 || pcRes.ProtectedCount != 1 {
		t.Fatalf("expected partial failure on 2nd file, got res=%+v err=%v", pcRes, err)
	}
	if strings.Contains(pcRes.StderrRedacted, "FailKey123") || strings.Contains(pcRes.CommandSummary, "FailKey123") {
		t.Fatalf("PHPcube failure result leaked key: %+v", pcRes)
	}
	if _, err := pcFail.Encode(cancelCtx, EncodeRequest{
		WorkspaceDir:      ws,
		OutputDir:         filepath.Join(t.TempDir(), "pc-cancel-out"),
		ProtectedRelPaths: []string{"app/Services/PricingEngine.php"},
		EncryptionKey:     "FailKey123",
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled for PHPcube, got %v", err)
	}
}

func TestSafeCommandRunnerRealProcessControls(t *testing.T) {
	runner := SafeCommandRunner{
		DefaultTimeout: 2 * time.Second,
		MaxOutputBytes: 32,
	}

	// Reject NUL bytes in args and shell metacharacters in executable.
	if _, err := runner.Run(context.Background(), CommandRequest{Executable: "/bin/echo;id"}); !errors.Is(err, ErrInvalidBinaryPath) {
		t.Fatalf("expected ErrInvalidBinaryPath for shell metacharacters, got %v", err)
	}
	if _, err := runner.Run(context.Background(), CommandRequest{Executable: "/bin/true", Args: []string{"ok\x00bad"}}); !errors.Is(err, ErrInvalidEncodeRequest) {
		t.Fatalf("expected ErrInvalidEncodeRequest for NUL arg, got %v", err)
	}

	// Cancelled context returns immediately.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := runner.Run(cctx, CommandRequest{Executable: "/bin/true"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	if runtime.GOOS != "windows" {
		// Non-zero exit code captured without error.
		if falsePath, err := exec.LookPath("false"); err == nil {
			out, rErr := runner.Run(context.Background(), CommandRequest{Executable: falsePath})
			if rErr != nil || out.ExitCode == 0 {
				t.Fatalf("expected non-zero exit code with nil runner error, got out=%+v err=%v", out, rErr)
			}
		}

		// Timeout returns ErrExecutionTimeout & context.DeadlineExceeded.
		if sleepPath, err := exec.LookPath("sleep"); err == nil {
			_, rErr := runner.Run(context.Background(), CommandRequest{
				Executable: sleepPath,
				Args:       []string{"5"},
				Timeout:    50 * time.Millisecond,
			})
			if !errors.Is(rErr, ErrExecutionTimeout) || !errors.Is(rErr, context.DeadlineExceeded) {
				t.Fatalf("expected ErrExecutionTimeout + DeadlineExceeded, got %v", rErr)
			}
		}

		// Bounded output truncation enforced cleanly without blocking child.
		if printfPath, err := exec.LookPath("printf"); err == nil {
			payload := strings.Repeat("Z", 128)
			out, rErr := runner.Run(context.Background(), CommandRequest{
				Executable:     printfPath,
				Args:           []string{"%s", payload},
				MaxOutputBytes: 32,
			})
			if rErr != nil {
				t.Fatalf("printf Run failed: %v", rErr)
			}
			if !out.StdoutTruncated || len(out.Stdout) != 32 {
				t.Fatalf("expected truncated 32-byte stdout, got truncated=%v len=%d", out.StdoutTruncated, len(out.Stdout))
			}
		}

		// Minimal clean environment does NOT inherit ambient parent secrets.
		if envPath, err := exec.LookPath("env"); err == nil {
			t.Setenv("WALLPHP_TEST_AMBIENT_SECRET", "SHOULD_NOT_LEAK_INTO_CHILD")
			out, rErr := runner.Run(context.Background(), CommandRequest{
				Executable:     envPath,
				MaxOutputBytes: 4096,
			})
			if rErr != nil {
				t.Fatalf("env Run failed: %v", rErr)
			}
			if strings.Contains(string(out.Stdout), "SHOULD_NOT_LEAK_INTO_CHILD") {
				t.Fatalf("minimal process env leaked ambient parent variable: %s", string(out.Stdout))
			}
		}
	} else if goPath, err := exec.LookPath("go"); err == nil {
		// Native statically-linked Windows binary avoids MSYS2/Cygwin DLL dependency when PATH is stripped.
		out, rErr := runner.Run(context.Background(), CommandRequest{
			Executable:     goPath,
			Args:           []string{"version"},
			MaxOutputBytes: 8,
		})
		if rErr != nil {
			t.Fatalf("go version Run failed on Windows: %v", rErr)
		}
		if !out.StdoutTruncated || len(out.Stdout) != 8 {
			t.Fatalf("expected truncated 8-byte stdout on Windows, got truncated=%v len=%d", out.StdoutTruncated, len(out.Stdout))
		}
		t.Setenv("WALLPHP_TEST_AMBIENT_SECRET", "SHOULD_NOT_LEAK_INTO_CHILD")
		envOut, envErr := runner.Run(context.Background(), CommandRequest{
			Executable:     goPath,
			Args:           []string{"env"},
			MaxOutputBytes: 4096,
		})
		if envErr != nil {
			t.Fatalf("go env Run failed on Windows: %v", envErr)
		}
		if strings.Contains(string(envOut.Stdout), "SHOULD_NOT_LEAK_INTO_CHILD") {
			t.Fatalf("minimal process env leaked ambient parent variable on Windows: %s", string(envOut.Stdout))
		}
	}
}

func TestRedactArgsAndOutputComprehensive(t *testing.T) {
	args := []string{
		"encrypt",
		"app/Services/PricingEngine.php",
		"--key=MyInlineKey123",
		"--passphrase", "MySpacePass456",
		"--external-key=ExtKey789",
		"--dynamic-key", "DynKey000",
	}
	redacted := RedactArgs(args)
	joined := strings.Join(redacted, " ")
	for _, secret := range []string{"MyInlineKey123", "MySpacePass456", "ExtKey789", "DynKey000"} {
		if strings.Contains(joined, secret) {
			t.Errorf("RedactArgs leaked %q: %v", secret, redacted)
		}
	}
	if redacted[2] != "--key=[REDACTED]" || redacted[4] != "[REDACTED]" || redacted[5] != "--external-key=[REDACTED]" || redacted[7] != "[REDACTED]" {
		t.Fatalf("unexpected redacted args: %v", redacted)
	}

	fakeStripe := "sk_live_" + "abcdefgh123456"
	rawLog := "PHPCUBE_KEY=EnvSecret111 --key=FlagSecret222 --passphrase Secret333 Bearer eyJhbGciOiJIUzI1NiJ9 " + fakeStripe + " CustomRawToken999"
	scrubbed := RedactCommandOutput(rawLog, "CustomRawToken999")
	for _, secret := range []string{"EnvSecret111", "FlagSecret222", "Secret333", "eyJhbGciOiJIUzI1NiJ9", fakeStripe, "CustomRawToken999"} {
		if strings.Contains(scrubbed, secret) {
			t.Errorf("RedactCommandOutput leaked %q in %q", secret, scrubbed)
		}
	}
}

func TestSymlinkEscapeAndAdditionalEdgeCases(t *testing.T) {
	ws := createSampleWorkspace(t)
	icBin := createDummyBinary(t, "ioncube_encoder15")
	pcBin := createDummyBinary(t, "phpcube-cli")

	// 1. Symlink escape: OutputDir nested under a symlink pointing inside WorkspaceDir -> ErrUnsafeOutputPath.
	symLinkParent := filepath.Join(t.TempDir(), "escape-link")
	if err := os.Symlink(ws, symLinkParent); err == nil {
		nestedBehindSymlink := filepath.Join(symLinkParent, "nested-out")
		if _, _, _, err := NewIonCubeAdapter(icBin).BuildArguments(EncodeRequest{
			WorkspaceDir: ws,
			OutputDir:    nestedBehindSymlink,
		}); !errors.Is(err, ErrUnsafeOutputPath) {
			t.Fatalf("expected ErrUnsafeOutputPath for OutputDir nested behind symlink into workspace, got %v", err)
		}
		if _, _, _, err := NewPHPcubeAdapter(pcBin).BuildArguments(EncodeRequest{
			WorkspaceDir:      ws,
			OutputDir:         nestedBehindSymlink,
			ProtectedRelPaths: []string{"app/Services/PricingEngine.php"},
			EncryptionKey:     "Key123",
		}); !errors.Is(err, ErrUnsafeOutputPath) {
			t.Fatalf("expected ErrUnsafeOutputPath for PHPcube OutputDir nested behind symlink into workspace, got %v", err)
		}
	} else if runtime.GOOS != "windows" {
		t.Fatal(err)
	}

	// 2. Symlinked protected file in workspace -> fail closed; non-protected symlink -> skipped with warning.
	outsideFile := filepath.Join(t.TempDir(), "outside.php")
	if err := os.WriteFile(outsideFile, []byte("<?php echo 'outside';\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	symInWS := filepath.Join(ws, "app", "linked.php")
	if err := os.Symlink(outsideFile, symInWS); err == nil {
		pcAdapter := &PHPcubePreflightAdapter{
			BinaryPath: pcBin,
			Runner:     &fakeCommandRunner{},
		}
		if _, err := pcAdapter.Encode(context.Background(), EncodeRequest{
			WorkspaceDir:      ws,
			OutputDir:         filepath.Join(t.TempDir(), "sym-protected-out"),
			ProtectedRelPaths: []string{"app/linked.php"},
			EncryptionKey:     "Key123",
		}); !errors.Is(err, ErrInvalidEncodeRequest) {
			t.Fatalf("expected ErrInvalidEncodeRequest for symlinked protected file, got %v", err)
		}
		// Non-protected symlink should be skipped safely with a warning.
		res, err := pcAdapter.Encode(context.Background(), EncodeRequest{
			WorkspaceDir:      ws,
			OutputDir:         filepath.Join(t.TempDir(), "sym-skip-out"),
			ProtectedRelPaths: []string{"app/Services/PricingEngine.php"},
			EncryptionKey:     "Key123",
		})
		if err != nil {
			t.Fatalf("expected non-protected symlink to be skipped cleanly, got %v", err)
		}
		foundSkipWarn := false
		for _, w := range res.Warnings {
			if strings.Contains(w, "skipped symlink") {
				foundSkipWarn = true
			}
		}
		if !foundSkipWarn {
			t.Fatalf("expected skipped symlink warning, got %v", res.Warnings)
		}
	} else if runtime.GOOS != "windows" {
		t.Fatal(err)
	}

	// 3. Protected file shadowed by ExcludeDirs -> fail closed.
	if _, err := (&PHPcubePreflightAdapter{BinaryPath: pcBin, Runner: &fakeCommandRunner{}}).Encode(context.Background(), EncodeRequest{
		WorkspaceDir:      ws,
		OutputDir:         filepath.Join(t.TempDir(), "excluded-protected-out"),
		ProtectedRelPaths: []string{"vendor/autoload.php"},
		ExcludeDirs:       []string{"vendor/"},
		EncryptionKey:     "Key123",
	}); !errors.Is(err, ErrInvalidEncodeRequest) {
		t.Fatalf("expected ErrInvalidEncodeRequest when protected file is inside ExcludeDirs, got %v", err)
	}

	// 4. PHPcube script mode via EncoderBinaryPath pointing directly to tools/encrypt.php + non-zero exit & redaction.
	installDir := t.TempDir()
	encryptScript := createDummyBinaryInDir(t, filepath.Join(installDir, "tools"), "encrypt.php")
	phpBin := createDummyPHPBinary(t)
	scriptFail := &PHPcubePreflightAdapter{
		Runner: &fakeCommandRunner{
			fn: func(ctx context.Context, req CommandRequest) (CommandOutput, error) {
				return CommandOutput{
					Stderr:     []byte("encrypt.php error --key=ScriptSecret777"),
					ExitCode:   4,
					DurationMS: 11,
				}, nil
			},
		},
	}
	sRes, err := scriptFail.Encode(context.Background(), EncodeRequest{
		WorkspaceDir:      ws,
		OutputDir:         filepath.Join(t.TempDir(), "script-fail-out"),
		EncoderBinaryPath: encryptScript,
		PHPRuntimePath:    phpBin,
		ProtectedRelPaths: []string{"app/Services/PricingEngine.php"},
		EncryptionKey:     "ScriptSecret777",
	})
	if !errors.Is(err, ErrVendorExecutionFailed) || sRes.Status != StatusBlocked || sRes.ExitCode != 4 {
		t.Fatalf("expected ErrVendorExecutionFailed/StatusBlocked/exit 4, got res=%+v err=%v", sRes, err)
	}
	if strings.Contains(sRes.StderrRedacted, "ScriptSecret777") || strings.Contains(sRes.CommandSummary, "ScriptSecret777") {
		t.Fatalf("script failure result leaked key: %+v", sRes)
	}

	// 5. ionCube --with-license=<path> via ExtraAllowlistedFlags + duplicate rejection + space-separated secret redaction.
	licFile := filepath.Join(t.TempDir(), "ioncube.lic")
	if err := os.WriteFile(licFile, []byte("IONCUBE-LIC"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, args, redCmd, err := NewIonCubeAdapter(icBin).BuildArguments(EncodeRequest{
		WorkspaceDir:          ws,
		OutputDir:             filepath.Join(t.TempDir(), "ic-extra-out"),
		ExtraAllowlistedFlags: []string{"--with-license=" + licFile, "--dynamic-key", "DynSecret888", "--external-key", "ExtSecret999"},
	})
	if err != nil {
		t.Fatalf("ionCube extra flags failed: %v", err)
	}
	if strings.Contains(redCmd, "DynSecret888") || strings.Contains(redCmd, "ExtSecret999") {
		t.Fatalf("ionCube redactedCmd leaked dynamic/external key: %q", redCmd)
	}
	if len(args) == 0 || args[len(args)-1] != ws {
		t.Fatalf("expected workspace as final positional arg, got %v", args)
	}
	if _, _, _, err := NewIonCubeAdapter(icBin).BuildArguments(EncodeRequest{
		WorkspaceDir:          ws,
		OutputDir:             filepath.Join(t.TempDir(), "ic-dup-lic-out"),
		LicenseFilePath:       licFile,
		ExtraAllowlistedFlags: []string{"--with-license=" + licFile},
	}); !errors.Is(err, ErrInvalidEncodeRequest) {
		t.Fatalf("expected ErrInvalidEncodeRequest for duplicate --with-license, got %v", err)
	}
}
