package nativeengine

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

	"github.com/fastunlocker2016/whalephp/internal/protection"
)

func repoRootForTest(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	return filepath.Clean(filepath.Join(wd, "..", ".."))
}

func TestDiscoverAndNegativeMissingEncoder(t *testing.T) {
	ctx := context.Background()
	st := Discover(ctx, t.TempDir(), "")
	if st.Format == "" || st.UsesUserlandEval {
		t.Fatalf("unexpected default status: %+v", st)
	}

	adapter := &Adapter{EncoderPath: filepath.Join(t.TempDir(), "does-not-exist-encoder")}
	_, err := adapter.Encode(ctx, protection.VendorEncodeRequest{
		Engine:       protection.EngineWALLPHPNative,
		WorkInputDir: t.TempDir(),
		WorkOutDir:   t.TempDir(),
		Files:        []string{"index.php"},
		Options: map[string]string{
			"master_key_hex":   "0000000000000000000000000000000000000000000000000000000000000000",
			"signing_seed_hex": "1111111111111111111111111111111111111111111111111111111111111111",
		},
	})
	if err == nil {
		t.Fatal("expected error for missing encoder binary")
	}
}

func TestLiveNativeServerDemoAndPipelineIntegration(t *testing.T) {
	ctx := context.Background()
	root := repoRootForTest(t)
	st := Discover(ctx, root, "")
	if !st.Ready {
		t.Skipf("native binaries not built in this runner (%s); skipping live Zend loader execution", st.Notes)
	}

	demo, err := RunLiveNativeDemo(ctx, root, "")
	if err != nil {
		t.Fatalf("RunLiveNativeDemo failed: %v", err)
	}
	if !demo.Passed {
		t.Fatalf("expected live native demo Passed=true, got: %+v", demo)
	}
	if !demo.SourceUnchanged || !demo.ZeroPlaintextOnDisk || demo.UsesUserlandEval {
		t.Fatalf("native invariants failed: sourceUnchanged=%v zeroPlain=%v eval=%v", demo.SourceUnchanged, demo.ZeroPlaintextOnDisk, demo.UsesUserlandEval)
	}
	if demo.HTTPStatus != 200 || !demo.OPcacheCompatible {
		t.Fatalf("HTTP=%d OPcache=%v", demo.HTTPStatus, demo.OPcacheCompatible)
	}
	if demo.SecurityChecksPassed != 6 || demo.SecurityChecksTotal != 6 {
		t.Fatalf("expected 6/6 security checks passed, got %d/%d: %+v", demo.SecurityChecksPassed, demo.SecurityChecksTotal, demo.SecurityChecks)
	}

	// Also prove full protection.Pipeline integration with EngineWALLPHPNative + Ed25519 manifest + AN-001..AN-006
	srcDir := t.TempDir()
	outDir := filepath.Join(t.TempDir(), "protected-out")
	if err := os.WriteFile(filepath.Join(srcDir, "index.php"), []byte("<?php\ndeclare(strict_types=1);\necho 'pipeline-native-ok';\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	aesKey := make([]byte, 32)
	_, _ = rand.Read(aesKey)

	pipe := protection.NewPipeline(protection.WithVendorEncoder(NewAdapter(root)))
	res, err := pipe.Execute(ctx, protection.BuildRequest{
		SourcePath:          srcDir,
		OutputDir:           outDir,
		InputMode:           protection.InputModeDirectory,
		Engine:              protection.EngineWALLPHPNative,
		ProductID:           "wallphp-native-pipeline-test",
		KeyID:               "native-k1",
		EnvelopeKey:         aesKey,
		SigningPrivateKey:   priv,
		IncludeAIDirectives: true,
		VendorOptions: map[string]string{
			"allowed_domain": "localhost,127.0.0.1",
			"strict_runtime": "true",
		},
	})
	if err != nil {
		t.Fatalf("protection.Pipeline with EngineWALLPHPNative failed: %v", err)
	}
	if !res.SourceUnchanged || !res.IntegrityReport.Valid || len(res.AntiNullingFindings) != 0 {
		t.Fatalf("pipeline invariants failed: sourceUnchanged=%v manifest=%v antiNullFindings=%d", res.SourceUnchanged, res.IntegrityReport.Valid, len(res.AntiNullingFindings))
	}
}
