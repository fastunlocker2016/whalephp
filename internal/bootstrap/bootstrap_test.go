package bootstrap

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func buildTestZIP(t *testing.T, files map[string][]byte) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("create zip entry %q: %v", name, err)
		}
		if _, err := w.Write(content); err != nil {
			t.Fatalf("write zip entry %q: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	raw := buf.Bytes()
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:])
}

type tarSpec struct {
	Name     string
	Body     []byte
	Typeflag byte
	Linkname string
	Mode     int64
}

func buildTestTarGz(t *testing.T, specs []tarSpec) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)
	for _, s := range specs {
		tf := s.Typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		mode := s.Mode
		if mode == 0 {
			mode = 0o644
		}
		hdr := &tar.Header{
			Name:     s.Name,
			Mode:     mode,
			Size:     int64(len(s.Body)),
			Typeflag: tf,
			Linkname: s.Linkname,
		}
		if tf != tar.TypeReg {
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("write tar header %q: %v", s.Name, err)
		}
		if tf == tar.TypeReg && len(s.Body) > 0 {
			if _, err := tw.Write(s.Body); err != nil {
				t.Fatalf("write tar body %q: %v", s.Name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	if err := gzw.Close(); err != nil {
		t.Fatalf("close gzip: %v", err)
	}
	raw := buf.Bytes()
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:])
}

func TestValidateDownloadURLSecurity(t *testing.T) {
	allowed := []string{
		"https://downloads.php.net/~windows/releases/releases.json",
		"https://windows.php.net/downloads/releases/sha256sum.txt",
		"https://getcomposer.org/download/2.11.3/composer.phar",
		"https://go.dev/dl/go1.26.4.windows-amd64.zip",
		"https://dl.google.com/go/go1.26.4.linux-amd64.tar.gz",
		"https://nodejs.org/dist/v22.23.5/SHASUMS256.txt",
	}
	for _, u := range allowed {
		if _, err := ValidateDownloadURL(u, false); err != nil {
			t.Errorf("expected allowlisted official URL %q to pass, got: %v", u, err)
		}
	}

	rejected := []string{
		"",
		"http://downloads.php.net/~windows/releases/releases.json", // plain HTTP
		"file:///etc/passwd",                           // local file scheme
		"https://user:pass@downloads.php.net/file.zip", // userinfo prohibited
		"https://evil.example.com/php.zip",             // non-allowlisted host
		"https://downloads.php.net.evil.com/php.zip",   // suffix spoofing
		"https://api.openai.com/v1/chat/completions",   // AI host blocked
		"https://127.0.0.1/php.zip",                    // loopback rejected when allowTestLoopback=false
		"https://169.254.169.254/latest/meta-data/",    // cloud metadata SSRF rejected
	}
	for _, u := range rejected {
		if _, err := ValidateDownloadURL(u, false); err == nil {
			t.Errorf("expected disallowed URL %q to be rejected fail-closed", u)
		}
	}
}

func TestParseSHA256FromChecksumText(t *testing.T) {
	digest := strings.Repeat("a1", 32)
	multi := "# comment\n" +
		strings.Repeat("00", 32) + "  other-file.zip\n" +
		strings.ToUpper(digest) + " *node-v22.23.5-win-x64.zip\n"

	got, err := ParseSHA256FromChecksumText(multi, "node-v22.23.5-win-x64.zip")
	if err != nil {
		t.Fatalf("ParseSHA256FromChecksumText failed: %v", err)
	}
	if got != digest {
		t.Fatalf("expected %s, got %s", digest, got)
	}

	// Single bare SHA-256 (Composer .sha256sum variant).
	gotBare, err := ParseSHA256FromChecksumText(digest+"\n", "composer.phar")
	if err != nil || gotBare != digest {
		t.Fatalf("expected bare digest %s, got %q err=%v", digest, gotBare, err)
	}

	// Missing filename or invalid hash must fail closed.
	if _, err := ParseSHA256FromChecksumText("not-a-hash  file.zip\n", "file.zip"); err == nil {
		t.Fatal("expected malformed hash to fail")
	}
}

func TestSafeExtractTarGzSecurityAndSymlinks(t *testing.T) {
	ctx := context.Background()

	t.Run("extracts valid tarball with contained relative symlink", func(t *testing.T) {
		raw, _ := buildTestTarGz(t, []tarSpec{
			{Name: "node-v22.23.5-linux-x64/bin/node", Body: []byte("#!/bin/sh\necho v22.23.5\n"), Mode: 0o755},
			{Name: "node-v22.23.5-linux-x64/lib/node_modules/npm/bin/npm-cli.js", Body: []byte("// npm"), Mode: 0o644},
			{Name: "node-v22.23.5-linux-x64/bin/npm", Typeflag: tar.TypeSymlink, Linkname: "../lib/node_modules/npm/bin/npm-cli.js"},
		})
		tarPath := filepath.Join(t.TempDir(), "node.tar.gz")
		if err := os.WriteFile(tarPath, raw, 0o640); err != nil {
			t.Fatal(err)
		}
		dest := filepath.Join(t.TempDir(), "out")
		count, total, err := SafeExtractTarGz(ctx, tarPath, dest, DefaultToolchainTarLimits())
		if err != nil {
			if strings.Contains(err.Error(), "privilege is not held") {
				t.Skipf("Windows non-elevated host does not permit os.Symlink: %v", err)
			}
			t.Fatalf("SafeExtractTarGz valid tarball failed: %v", err)
		}
		if count != 3 || total == 0 {
			t.Fatalf("unexpected count=%d total=%d", count, total)
		}
	})

	malicious := []struct {
		name  string
		specs []tarSpec
	}{
		{"traversal dotdot", []tarSpec{{Name: "../../etc/evil", Body: []byte("x")}}},
		{"absolute path", []tarSpec{{Name: "/etc/evil", Body: []byte("x")}}},
		{"windows drive", []tarSpec{{Name: "C:/Windows/evil.dll", Body: []byte("x")}}},
		{"windows reserved device", []tarSpec{{Name: "dir/CON.txt", Body: []byte("x")}}},
		{"escaping symlink", []tarSpec{{Name: "bin/escape", Typeflag: tar.TypeSymlink, Linkname: "../../../etc/passwd"}}},
		{"absolute symlink", []tarSpec{{Name: "bin/abs", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"}}},
		{"hardlink rejected", []tarSpec{{Name: "bin/a", Body: []byte("1")}, {Name: "bin/b", Typeflag: tar.TypeLink, Linkname: "bin/a"}}},
		{"case-colliding duplicate", []tarSpec{{Name: "bin/File.txt", Body: []byte("1")}, {Name: "bin/file.txt", Body: []byte("2")}}},
	}
	for _, tc := range malicious {
		t.Run("rejects "+tc.name, func(t *testing.T) {
			raw, _ := buildTestTarGz(t, tc.specs)
			tarPath := filepath.Join(t.TempDir(), "evil.tar.gz")
			if err := os.WriteFile(tarPath, raw, 0o640); err != nil {
				t.Fatal(err)
			}
			dest := filepath.Join(t.TempDir(), "out")
			if _, _, err := SafeExtractTarGz(ctx, tarPath, dest, DefaultToolchainTarLimits()); err == nil {
				t.Fatalf("expected SafeExtractTarGz to reject %s", tc.name)
			}
		})
	}

	t.Run("rejects decompression byte cap overflow", func(t *testing.T) {
		raw, _ := buildTestTarGz(t, []tarSpec{
			{Name: "big.bin", Body: bytes.Repeat([]byte("A"), 4096)},
		})
		tarPath := filepath.Join(t.TempDir(), "big.tar.gz")
		if err := os.WriteFile(tarPath, raw, 0o640); err != nil {
			t.Fatal(err)
		}
		limits := DefaultToolchainTarLimits()
		limits.MaxSingleFileBytes = 1024
		if _, _, err := SafeExtractTarGz(ctx, tarPath, filepath.Join(t.TempDir(), "out"), limits); err == nil {
			t.Fatal("expected single-file byte cap error")
		}
	})
}

func TestEndToEndBootstrapVerifyTamperAndCleanup(t *testing.T) {
	ctx := context.Background()

	// Build deterministic mock official archives for PHP Windows ZIP, Composer PHAR, Go tar.gz, Node tar.gz.
	phpZipBytes, phpZipSHA := buildTestZIP(t, map[string][]byte{
		"php.exe":                []byte("MZ-mock-php-8.4.27-binary"),
		"ext/php_openssl.dll":    []byte("dll"),
		"ext/php_sodium.dll":     []byte("dll"),
		"ext/php_pdo_sqlite.dll": []byte("dll"),
		"ext/php_mbstring.dll":   []byte("dll"),
	})
	composerPharBytes := []byte("#!/usr/bin/env php\n<?php echo 'Composer version 2.11.3'; __HALT_COMPILER(); ?>")
	composerSum := sha256.Sum256(composerPharBytes)
	composerSHA := hex.EncodeToString(composerSum[:])

	goTarBytes, goTarSHA := buildTestTarGz(t, []tarSpec{
		{Name: "go/bin/go", Body: []byte("#!/bin/sh\necho 'go version go1.26.4 linux/amd64'\n"), Mode: 0o755},
	})
	nodeTarBytes, nodeTarSHA := buildTestTarGz(t, []tarSpec{
		{Name: "node-v22.23.5-linux-x64/bin/node", Body: []byte("#!/bin/sh\necho 'v22.23.5'\n"), Mode: 0o755},
		{Name: "node-v22.23.5-linux-x64/lib/node_modules/npm/bin/npm-cli.js", Body: []byte("// npm"), Mode: 0o644},
		{Name: "node-v22.23.5-linux-x64/bin/npm", Typeflag: tar.TypeSymlink, Linkname: "../lib/node_modules/npm/bin/npm-cli.js"},
	})

	tamperArchive := false
	redirectToEvil := false

	mux := http.NewServeMux()
	mux.HandleFunc("/php/releases.json", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"8.4": map[string]any{
				"version": "8.4.27",
				"nts-vs17-x64": map[string]any{
					"zip": map[string]any{
						"path":   "php-8.4.27-nts-Win32-vs17-x64.zip",
						"sha256": phpZipSHA,
					},
				},
			},
		})
	})
	mux.HandleFunc("/php/php-8.4.27-nts-Win32-vs17-x64.zip", func(w http.ResponseWriter, r *http.Request) {
		if redirectToEvil {
			http.Redirect(w, r, "https://evil.example.com/pwn.zip", http.StatusFound)
			return
		}
		payload := append([]byte(nil), phpZipBytes...)
		if tamperArchive {
			payload[len(payload)-1] ^= 0x01
		}
		_, _ = w.Write(payload)
	})
	mux.HandleFunc("/composer/versions", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"stable": []map[string]any{
				{"path": "/download/2.11.3/composer.phar", "version": "2.11.3"},
			},
		})
	})
	mux.HandleFunc("/composer/download/2.11.3/composer.phar.sha256sum", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(composerSHA + "  composer.phar\n"))
	})
	mux.HandleFunc("/composer/download/2.11.3/composer.phar", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(composerPharBytes)
	})
	mux.HandleFunc("/go/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("mode") == "json" {
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{
					"version": "go1.26.4",
					"stable":  true,
					"files": []map[string]any{
						{
							"filename": "go1.26.4.linux-amd64.tar.gz",
							"os":       "linux",
							"arch":     "amd64",
							"sha256":   goTarSHA,
							"size":     len(goTarBytes),
							"kind":     "archive",
						},
					},
				},
			})
			return
		}
		if strings.HasSuffix(r.URL.Path, "go1.26.4.linux-amd64.tar.gz") {
			_, _ = w.Write(goTarBytes)
			return
		}
		http.NotFound(w, r)
	})
	mux.HandleFunc("/node/index.json", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"version": "v22.23.5", "lts": "Jod"},
			{"version": "v20.19.0", "lts": "Iron"},
		})
	})
	mux.HandleFunc("/node/v22.23.5/SHASUMS256.txt", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(nodeTarSHA + "  node-v22.23.5-linux-x64.tar.gz\n"))
	})
	mux.HandleFunc("/node/v22.23.5/node-v22.23.5-linux-x64.tar.gz", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(nodeTarBytes)
	})

	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	// Use a space-containing directory ("admin pc") to prove Windows/Unix path-space safety!
	tcDir := filepath.Join(t.TempDir(), "admin pc", "Desktop", "whalephp", ".wallphp", "toolchains")
	client := NewHardenedHTTPClient(30*time.Second, true, srv.Client().Transport)
	endpoints := CatalogEndpoints{
		PHPWindowsBaseURL: srv.URL + "/php",
		ComposerBaseURL:   srv.URL + "/composer",
		GoBaseURL:         srv.URL + "/go",
		NodeBaseURL:       srv.URL + "/node",
	}

	// 1. Windows target manager: test PHP ZIP + php.ini + Composer PHAR + consent/offline/tamper/SSRF guards.
	winMgr := NewManager(Options{
		ToolchainsDir:     tcDir,
		TargetOS:          "windows",
		TargetArch:        "amd64",
		Endpoints:         endpoints,
		HTTPClient:        client,
		AllowTestLoopback: true,
		SkipSmokeExec:     true,
	})

	// Negative: offline mode blocks download fail-closed.
	if _, err := winMgr.Bootstrap(ctx, BootstrapRequest{
		Components:      []string{ComponentPHP},
		ExplicitConsent: true,
		OfflineMode:     true,
	}); !errors.Is(err, ErrOfflineBlocked) {
		t.Fatalf("expected ErrOfflineBlocked, got %v", err)
	}

	// Negative: missing explicit consent blocks download fail-closed.
	if _, err := winMgr.Bootstrap(ctx, BootstrapRequest{
		Components:      []string{ComponentPHP},
		ExplicitConsent: false,
	}); !errors.Is(err, ErrConsentRequired) {
		t.Fatalf("expected ErrConsentRequired, got %v", err)
	}

	// Negative: tampered archive rejected by SHA-256 check with zero leftover staging dirs.
	tamperArchive = true
	if _, err := winMgr.Bootstrap(ctx, BootstrapRequest{
		Components:      []string{ComponentPHP},
		ForceReinstall:  true,
		ExplicitConsent: true,
	}); err == nil {
		t.Fatal("expected tampered PHP archive to fail SHA-256 verification")
	}
	tamperArchive = false
	entries, _ := os.ReadDir(tcDir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".staging-") {
			t.Fatalf("leftover staging dir not cleaned up after checksum mismatch: %s", e.Name())
		}
	}

	// Negative: redirect to non-allowlisted host rejected fail-closed (SSRF guard).
	redirectToEvil = true
	if _, err := winMgr.Bootstrap(ctx, BootstrapRequest{
		Components:      []string{ComponentPHP},
		ForceReinstall:  true,
		ExplicitConsent: true,
	}); err == nil {
		t.Fatal("expected redirect to evil.example.com to be rejected fail-closed")
	}
	redirectToEvil = false

	// Positive: PHP Windows ZIP + Composer PHAR + vendor boundary guard.
	bootRes, err := winMgr.Bootstrap(ctx, BootstrapRequest{
		Components:      []string{ComponentPHP, ComponentComposer, ComponentPHPcube, ComponentIonCube},
		ForceReinstall:  true,
		ExplicitConsent: true,
	})
	if err != nil || !bootRes.Success {
		t.Fatalf("expected Windows PHP + Composer bootstrap to succeed, err=%v res=%+v", err, bootRes)
	}

	// Verify portable php.ini was generated with exact matching extensions!
	iniPath := filepath.Join(tcDir, "php", "8.4.27", "php.ini")
	iniRaw, err := os.ReadFile(iniPath)
	if err != nil {
		t.Fatalf("expected portable php.ini at %s: %v", iniPath, err)
	}
	for _, want := range []string{"extension=openssl", "extension=sodium", "extension=pdo_sqlite", "extension=mbstring", "expose_php = Off"} {
		if !strings.Contains(string(iniRaw), want) {
			t.Errorf("portable php.ini missing %q:\n%s", want, string(iniRaw))
		}
	}

	// Verify commercial vendor encoders were explicitly blocked from auto-download.
	vendorBlockedCount := 0
	for _, r := range bootRes.Results {
		if r.ComponentID == ComponentPHPcube || r.ComponentID == ComponentIonCube {
			if r.Status != "vendor_blocked" {
				t.Fatalf("expected %s to have status vendor_blocked, got %q", r.ComponentID, r.Status)
			}
			vendorBlockedCount++
		}
	}
	if vendorBlockedCount != 2 {
		t.Fatalf("expected 2 vendor_blocked results, got %d", vendorBlockedCount)
	}

	// Verify managed binary SHA-256 passes before tamper and fails after 1-byte mutation!
	verifyOK := winMgr.VerifyManaged(ctx)
	if !verifyOK.AllPassed || verifyOK.TotalCount != 2 {
		t.Fatalf("expected 2/2 VerifyManaged pass, got %+v", verifyOK)
	}
	phpBin := filepath.Join(tcDir, "php", "8.4.27", "php.exe")
	if err := os.WriteFile(phpBin, []byte("TAMPERED-BINARY"), 0o640); err != nil {
		t.Fatal(err)
	}
	verifyTampered := winMgr.VerifyManaged(ctx)
	if verifyTampered.AllPassed {
		t.Fatal("expected VerifyManaged to detect tampered php.exe fail-closed")
	}

	// Verify CleanManaged removes php and rejects unsafe/unknown component IDs.
	if err := winMgr.CleanManaged("../etc"); err == nil {
		t.Fatal("expected traversal component ID to be rejected")
	}
	if err := winMgr.CleanManaged(ComponentPHP); err != nil {
		t.Fatalf("CleanManaged(php) failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(tcDir, "php")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected php dir removed, stat err=%v", err)
	}

	// 2. Linux target manager: test Go + Node .tar.gz verified install + real smoke execution on Linux!
	linuxMgr := NewManager(Options{
		ToolchainsDir:     tcDir,
		TargetOS:          "linux",
		TargetArch:        "amd64",
		Endpoints:         endpoints,
		HTTPClient:        client,
		AllowTestLoopback: true,
		SkipSmokeExec:     false, // Actually executes our mock #!/bin/sh binaries on Linux!
	})
	linuxRes, err := linuxMgr.Bootstrap(ctx, BootstrapRequest{
		Components:      []string{ComponentGo, ComponentNode},
		ForceReinstall:  true,
		ExplicitConsent: true,
	})
	if err != nil || !linuxRes.Success {
		t.Fatalf("expected Linux Go + Node tar.gz bootstrap to succeed, err=%v res=%+v", err, linuxRes)
	}
	verifyLinux := linuxMgr.VerifyManaged(ctx)
	if !verifyLinux.AllPassed || verifyLinux.TotalCount != 3 { // composer + go + node
		t.Fatalf("expected 3/3 verified managed toolchains, got %+v", verifyLinux)
	}
}

func TestDownloadSizeCapFailClosed(t *testing.T) {
	payload := bytes.Repeat([]byte("Z"), 8192)
	sum := sha256.Sum256(payload)
	sha := hex.EncodeToString(sum[:])

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/versions":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"stable": []map[string]any{{"path": "/download/2.11.3/composer.phar", "version": "2.11.3"}},
			})
		case "/download/2.11.3/composer.phar.sha256sum":
			_, _ = w.Write([]byte(sha + "  composer.phar\n"))
		case "/download/2.11.3/composer.phar":
			_, _ = w.Write(payload)
		}
	}))
	defer srv.Close()

	mgr := NewManager(Options{
		ToolchainsDir:     t.TempDir(),
		Endpoints:         CatalogEndpoints{ComposerBaseURL: srv.URL},
		HTTPClient:        NewHardenedHTTPClient(10*time.Second, true, srv.Client().Transport),
		AllowTestLoopback: true,
		SkipSmokeExec:     true,
		MaxDownloadBytes:  1024, // smaller than 8192 payload
	})

	_, err := mgr.Bootstrap(context.Background(), BootstrapRequest{
		Components:      []string{ComponentComposer},
		ForceReinstall:  true,
		ExplicitConsent: true,
	})
	if err == nil {
		t.Fatal("expected oversized download to be rejected by MaxDownloadBytes cap")
	}
}

func FuzzParseSHA256FromChecksumText(f *testing.F) {
	f.Add(strings.Repeat("ab", 32)+"  composer.phar\n", "composer.phar")
	f.Add("# comment\n"+strings.Repeat("cd", 32)+" *node-v22.23.5-win-x64.zip", "node-v22.23.5-win-x64.zip")
	f.Add("invalid", "composer.phar")
	f.Fuzz(func(t *testing.T, content, filename string) {
		got, err := ParseSHA256FromChecksumText(content, filename)
		if err == nil && len(got) != 64 {
			t.Fatalf("returned non-64-hex SHA256: %q", got)
		}
	})
}

func FuzzSafeExtractTarGz(f *testing.F) {
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)
	body := []byte("hello")
	_ = tw.WriteHeader(&tar.Header{Name: "dir/file.txt", Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
	_, _ = tw.Write(body)
	_ = tw.Close()
	_ = gzw.Close()
	f.Add(buf.Bytes())
	f.Add([]byte("not-a-gzip"))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64*1024 {
			return
		}
		tmp := t.TempDir()
		p := filepath.Join(tmp, "fuzz.tar.gz")
		if err := os.WriteFile(p, data, 0o640); err != nil {
			return
		}
		dest := filepath.Join(tmp, "out")
		limits := TarLimits{
			MaxEntries:           64,
			MaxSingleFileBytes:   64 * 1024,
			MaxTotalUncompressed: 128 * 1024,
			MaxPathDepth:         12,
			MaxPathLength:        256,
		}
		_, _, _ = SafeExtractTarGz(context.Background(), p, dest, limits)
	})
}
