package vendoradapter

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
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

func createDummyBinary(t *testing.T, name string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte("placeholder"), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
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
	for _, claim := range caps.Claims {
		if claim.Status == StatusVerified {
			t.Fatalf("ionCube Phase 1 capabilities must NEVER claim StatusVerified: %+v", claim)
		}
		if strings.Contains(claim.Feature, "Dynamic Keys") {
			foundDynamicKeys = true
		}
	}
	if !foundDynamicKeys {
		t.Fatal("expected ionCube Dynamic Keys claim")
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
}
