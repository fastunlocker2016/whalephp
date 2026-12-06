package aipolicy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAuditRegulationsPassAndFailClosed(t *testing.T) {
	// 1. Clean WPHP03 armored release directory passes all 12 REG checks.
	cleanDir := t.TempDir()
	armoredPHP := "<?php\n// WhalePHP Protected File - WPHP03 Native Binary Bytecode\nif (!extension_loaded('whalephp')) { exit(1); }\n/* WHALEPHP:B64:eyJhbGciOiJFZDI1NTE5In0\n   eyJraWQiOiJrMSJ9\n   V1BIUDAx\n   WHALEPHP:END */\n"
	if err := os.MkdirAll(filepath.Join(cleanDir, "app"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cleanDir, "app", "Billing.php"), []byte(armoredPHP), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cleanDir, "manifest.sig.json"), []byte(`{"version":"1.0"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cleanDir, "robots.txt"), []byte("User-agent: *\nContent-Usage: ai=n\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	rep, err := AuditRegulations(cleanDir)
	if err != nil {
		t.Fatalf("AuditRegulations clean dir failed: %v", err)
	}
	if !rep.Passed || rep.PassedCount != 12 || rep.TotalCount != 12 || rep.WPHP03Armored != 1 {
		t.Fatalf("expected 12/12 REG pass, got passed=%v %d/%d checks=%+v", rep.Passed, rep.PassedCount, rep.TotalCount, rep.Checks)
	}

	// 2. Dirty release directory with leaked .env, source map, and plaintext path fails closed.
	dirtyDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dirtyDir, "app.js.map"), []byte(`{"version":3}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirtyDir, ".env"), []byte("WHALEPHP_MASTER_KEY=deadbeef\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirtyDir, "index.php"), []byte("<?php echo 'unprotected';"), 0o644); err != nil {
		t.Fatal(err)
	}

	dirtyRep, err := AuditRegulations(dirtyDir)
	if err != nil {
		t.Fatalf("AuditRegulations dirty dir failed: %v", err)
	}
	if dirtyRep.Passed {
		t.Fatalf("expected dirty release directory to fail REG audit, got passed=true: %+v", dirtyRep.Checks)
	}
	failedIDs := map[string]bool{}
	for _, c := range dirtyRep.Checks {
		if !c.Passed {
			failedIDs[c.ID] = true
		}
	}
	for _, mustFail := range []string{"REG-01", "REG-03", "REG-04", "REG-05"} {
		if !failedIDs[mustFail] {
			t.Errorf("expected %s to fail on dirty release directory", mustFail)
		}
	}
}
