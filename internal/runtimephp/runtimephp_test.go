package runtimephp_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/clock"
	"github.com/fastunlocker2016/whalephp/internal/runtimephp"
)

type fakeRunner struct {
	fn func(ctx context.Context, binary string, args []string, maxBytes int) (runtimephp.ExecResult, error)
}

func (f fakeRunner) Run(ctx context.Context, binary string, args []string, maxBytes int) (runtimephp.ExecResult, error) {
	return f.fn(ctx, binary, args, maxBytes)
}

func noopValidator(p string) (string, error) { return p, nil }

func TestInspectRealLocalPHP(t *testing.T) {
	t.Parallel()
	phpBin, err := exec.LookPath("php")
	if err != nil {
		t.Skip("php binary not installed in environment")
	}

	fixed := time.Date(2026, 12, 5, 15, 0, 0, 0, time.UTC)
	ins := runtimephp.NewInspector(runtimephp.WithClock(clock.FixedClock{Current: fixed}))

	fp, err := ins.Inspect(context.Background(), phpBin)
	if err != nil {
		t.Fatalf("Inspect(%s) failed: %v", phpBin, err)
	}

	if fp.CLI.Version == "" || fp.CLI.VersionID < 80000 {
		t.Fatalf("expected PHP 8.x version, got %+v", fp.CLI)
	}
	if fp.CLI.SAPI != "cli" {
		t.Fatalf("expected cli SAPI, got %q", fp.CLI.SAPI)
	}
	if fp.CLI.ThreadSafety != "NTS" && fp.CLI.ThreadSafety != "ZTS" {
		t.Fatalf("expected NTS or ZTS thread safety, got %q", fp.CLI.ThreadSafety)
	}
	if !slices.Contains(fp.CLI.LoadedModules, "Core") || !slices.Contains(fp.CLI.LoadedModules, "json") {
		t.Fatalf("expected Core and json modules in %+v", fp.CLI.LoadedModules)
	}
	if fp.WebSAPI.Status != runtimephp.WebSAPIUnknownStatus {
		t.Fatalf("WebSAPI.Status must always be Unknown, got %q", fp.WebSAPI.Status)
	}
	if fp.WebSAPI.Note != runtimephp.WebSAPIUnknownNote {
		t.Fatalf("unexpected WebSAPI.Note: %q", fp.WebSAPI.Note)
	}
}

func TestInspectMockedZTSDebugAndTruncation(t *testing.T) {
	t.Parallel()
	runner := fakeRunner{
		fn: func(ctx context.Context, binary string, args []string, maxBytes int) (runtimephp.ExecResult, error) {
			if len(args) != 1 {
				t.Fatalf("unexpected args: %v", args)
			}
			switch args[0] {
			case "-v":
				return runtimephp.ExecResult{
					Stdout: []byte("PHP 8.4.2 (cli) (built: Nov 10 2026 12:00:00) (ZTS DEBUG) (x64)\nCopyright (c) The PHP Group\nZend Engine v4.4.2, Copyright (c) Zend Technologies\n"),
				}, nil
			case "-m":
				return runtimephp.ExecResult{
					Stdout:          []byte("[PHP Modules]\nCore\nopenssl\nsodium\n\n[Zend Modules]\nZend OPcache\n"),
					StdoutTruncated: true,
				}, nil
			case "--ini":
				return runtimephp.ExecResult{
					Stdout: []byte("Configuration File (php.ini) Path: /etc/php/8.4/cli\nLoaded Configuration File:         (none)\nScan for additional .ini files in: (none)\nAdditional .ini files parsed:      (none)\n"),
				}, nil
			default:
				t.Fatalf("disallowed flag invoked: %v", args)
				return runtimephp.ExecResult{}, nil
			}
		},
	}

	ins := runtimephp.NewInspector(
		runtimephp.WithRunner(runner),
		runtimephp.WithBinaryValidator(noopValidator),
	)
	fp, err := ins.Inspect(context.Background(), "/usr/bin/php8.4")
	if err != nil {
		t.Fatalf("Inspect failed: %v", err)
	}
	if fp.CLI.Version != "8.4.2" || fp.CLI.VersionID != 80402 || fp.CLI.MajorMinor != "8.4" {
		t.Fatalf("unexpected version parsed: %+v", fp.CLI)
	}
	if fp.CLI.ThreadSafety != "ZTS" || fp.CLI.DebugMode != "Enabled" {
		t.Fatalf("expected ZTS + Enabled debug mode, got %+v", fp.CLI)
	}
	if !fp.CLI.OPcacheEnabled || !fp.CLI.RawTruncated || len(fp.Warnings) == 0 {
		t.Fatalf("expected opcache=true, truncated=true, and warning: %+v", fp)
	}
	if fp.CLI.LoadedIniFile != "(none)" || len(fp.CLI.AdditionalInis) != 0 {
		t.Fatalf("expected (none) ini state: %+v", fp.CLI)
	}
	if fp.WebSAPI.Status != "Unknown" {
		t.Fatalf("WebSAPI must remain Unknown")
	}
}

func TestInspectErrorPaths(t *testing.T) {
	t.Parallel()

	t.Run("malformed -v output", func(t *testing.T) {
		ins := runtimephp.NewInspector(
			runtimephp.WithBinaryValidator(noopValidator),
			runtimephp.WithRunner(fakeRunner{
				fn: func(ctx context.Context, _ string, _ []string, _ int) (runtimephp.ExecResult, error) {
					return runtimephp.ExecResult{Stdout: []byte("not php at all\n")}, nil
				},
			}),
		)
		_, err := ins.Inspect(context.Background(), "/usr/bin/php")
		if !errors.Is(err, runtimephp.ErrMalformedOutput) {
			t.Fatalf("expected ErrMalformedOutput, got %v", err)
		}
	})

	t.Run("non-zero exit code", func(t *testing.T) {
		ins := runtimephp.NewInspector(
			runtimephp.WithBinaryValidator(noopValidator),
			runtimephp.WithRunner(fakeRunner{
				fn: func(ctx context.Context, _ string, _ []string, _ int) (runtimephp.ExecResult, error) {
					return runtimephp.ExecResult{ExitCode: 127, Stderr: []byte("shared library missing")}, nil
				},
			}),
		)
		_, err := ins.Inspect(context.Background(), "/usr/bin/php")
		if !errors.Is(err, runtimephp.ErrCommandFailed) || !strings.Contains(err.Error(), "code 127") {
			t.Fatalf("expected ErrCommandFailed with code 127, got %v", err)
		}
	})

	t.Run("timeout", func(t *testing.T) {
		ins := runtimephp.NewInspector(
			runtimephp.WithBinaryValidator(noopValidator),
			runtimephp.WithTimeout(30*time.Millisecond),
			runtimephp.WithRunner(fakeRunner{
				fn: func(ctx context.Context, _ string, _ []string, _ int) (runtimephp.ExecResult, error) {
					<-ctx.Done()
					return runtimephp.ExecResult{}, ctx.Err()
				},
			}),
		)
		_, err := ins.Inspect(context.Background(), "/usr/bin/php")
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded, got %v", err)
		}
	})

	t.Run("context cancellation", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		ins := runtimephp.NewInspector(
			runtimephp.WithBinaryValidator(noopValidator),
			runtimephp.WithRunner(fakeRunner{
				fn: func(ctx context.Context, _ string, _ []string, _ int) (runtimephp.ExecResult, error) {
					return runtimephp.ExecResult{}, ctx.Err()
				},
			}),
		)
		_, err := ins.Inspect(ctx, "/usr/bin/php")
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	})
}

func TestValidateBinaryAllowlistAndSecurity(t *testing.T) {
	t.Parallel()

	badInputs := []struct {
		name string
		path string
		want error
	}{
		{"empty", "", runtimephp.ErrInvalidBinary},
		{"nul byte", "/usr/bin/php\x00", runtimephp.ErrInvalidBinary},
		{"shell metachar", "php; id", runtimephp.ErrDisallowedBinary},
		{"sh disallowed", "/bin/sh", runtimephp.ErrDisallowedBinary},
		{"bash disallowed", "bash", runtimephp.ErrDisallowedBinary},
		{"missing php", filepath.Join(t.TempDir(), "php"), runtimephp.ErrInvalidBinary},
	}
	for _, tc := range badInputs {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := runtimephp.ValidateBinary(tc.path); !errors.Is(err, tc.want) {
				t.Fatalf("ValidateBinary(%q) got err=%v, want %v", tc.path, err, tc.want)
			}
		})
	}

	t.Run("directory named php rejected", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "php")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := runtimephp.ValidateBinary(dir); !errors.Is(err, runtimephp.ErrInvalidBinary) {
			t.Fatalf("expected ErrInvalidBinary for directory named php, got %v", err)
		}
	})

	t.Run("non-executable php file rejected", func(t *testing.T) {
		f := filepath.Join(t.TempDir(), "php")
		if err := os.WriteFile(f, []byte("not exec"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := runtimephp.ValidateBinary(f); !errors.Is(err, runtimephp.ErrInvalidBinary) {
			t.Fatalf("expected ErrInvalidBinary for non-executable php, got %v", err)
		}
	})

	t.Run("symlink named php pointing to /bin/sh rejected", func(t *testing.T) {
		if _, err := os.Stat("/bin/sh"); err != nil {
			t.Skip("/bin/sh unavailable")
		}
		link := filepath.Join(t.TempDir(), "php")
		if err := os.Symlink("/bin/sh", link); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		if _, err := runtimephp.ValidateBinary(link); !errors.Is(err, runtimephp.ErrDisallowedBinary) {
			t.Fatalf("expected ErrDisallowedBinary for symlink to /bin/sh, got %v", err)
		}
	})
}

func TestOSCommandRunnerTimeoutAndTruncation(t *testing.T) {
	t.Parallel()
	runner := runtimephp.OSCommandRunner{}

	if sleepBin, err := exec.LookPath("sleep"); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		_, err := runner.Run(ctx, sleepBin, []string{"5"}, 1024)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded from OSCommandRunner, got %v", err)
		}
	}

	if ddBin, err := exec.LookPath("dd"); err == nil {
		res, err := runner.Run(context.Background(), ddBin, []string{"if=/dev/zero", "bs=1024", "count=16", "status=none"}, 128)
		if err != nil {
			t.Fatalf("dd truncation test failed: %v", err)
		}
		if len(res.Stdout) != 128 || !res.StdoutTruncated {
			t.Fatalf("expected stdout capped at 128 bytes with truncated=true; got len=%d truncated=%v", len(res.Stdout), res.StdoutTruncated)
		}
	}
}

func TestIntrospectionModuleWarnings(t *testing.T) {
	t.Parallel()

	if clean := runtimephp.DetectIntrospectionModules([]string{"Core", "PDO", "json", "mbstring"}, []string{"Zend OPcache"}); len(clean) != 0 {
		t.Fatalf("expected zero introspection warnings for clean modules, got %v", clean)
	}

	risky := runtimephp.DetectIntrospectionModules([]string{"Core", "vld", "uopz", "runkit7"}, []string{"Zend OPcache", "Xdebug"})
	if len(risky) != 4 {
		t.Fatalf("expected 4 risky modules (Xdebug, runkit7, uopz, vld), got %v", risky)
	}

	ins := runtimephp.NewInspector(
		runtimephp.WithBinaryValidator(func(p string) (string, error) { return p, nil }),
		runtimephp.WithRunner(fakeRunner{
			fn: func(_ context.Context, _ string, args []string, _ int) (runtimephp.ExecResult, error) {
				switch args[0] {
				case "-v":
					return runtimephp.ExecResult{Stdout: []byte("PHP 8.3.6 (cli) (built: Oct 19 2026 15:16:58) (NTS)\nZend Engine v4.3.6\n")}, nil
				case "-m":
					return runtimephp.ExecResult{Stdout: []byte("[PHP Modules]\nCore\nvld\nuopz\n\n[Zend Modules]\nXdebug\nZend OPcache\n")}, nil
				case "--ini":
					return runtimephp.ExecResult{Stdout: []byte("Configuration File (php.ini) Path: /etc/php/8.3/cli\nLoaded Configuration File:         /etc/php/8.3/cli/php.ini\n")}, nil
				default:
					return runtimephp.ExecResult{}, nil
				}
			},
		}),
	)

	fp, err := ins.Inspect(context.Background(), "/usr/bin/php")
	if err != nil {
		t.Fatalf("Inspect failed: %v", err)
	}
	foundWarning := false
	for _, w := range fp.Warnings {
		if strings.Contains(w, "runtime-introspection risk") && strings.Contains(w, "Xdebug") && strings.Contains(w, "vld") && strings.Contains(w, "uopz") {
			foundWarning = true
		}
	}
	if !foundWarning {
		t.Fatalf("expected reverse-engineering/runtime-introspection warning in %+v", fp.Warnings)
	}
}
