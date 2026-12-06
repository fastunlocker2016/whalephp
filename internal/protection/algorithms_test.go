package protection

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/runtimephp"
)

type parsedEnvelopeFrame struct {
	keyIDLen   int
	aadLen     int
	cipherLen  int
	headerLen  int
	nonceOff   int
	tagOff     int
	sigOff     int
	cipherOff  int
	keyID      []byte
	aad        []byte
	nonce      []byte
	tag        []byte
	sig        []byte
	ciphertext []byte
}

func parseRawEnvelopeFrameForTest(t *testing.T, raw []byte) parsedEnvelopeFrame {
	t.Helper()
	minLen := envelopeFixedHdrSize + EnvelopeNonceSize + EnvelopeTagSize + ed25519.SignatureSize
	if len(raw) < minLen {
		t.Fatalf("raw envelope too short: %d < %d", len(raw), minLen)
	}
	keyIDLen := int(binary.BigEndian.Uint16(raw[6:8]))
	aadLen := int(binary.BigEndian.Uint16(raw[8:10]))
	cipherLen := int(binary.BigEndian.Uint32(raw[10:14]))
	headerLen := envelopeFixedHdrSize + keyIDLen
	nonceOff := headerLen + aadLen
	tagOff := nonceOff + EnvelopeNonceSize
	sigOff := tagOff + EnvelopeTagSize
	cipherOff := sigOff + ed25519.SignatureSize
	expectedTotal := cipherOff + cipherLen
	if len(raw) != expectedTotal {
		t.Fatalf("raw envelope length mismatch: got %d, want %d", len(raw), expectedTotal)
	}
	return parsedEnvelopeFrame{
		keyIDLen:   keyIDLen,
		aadLen:     aadLen,
		cipherLen:  cipherLen,
		headerLen:  headerLen,
		nonceOff:   nonceOff,
		tagOff:     tagOff,
		sigOff:     sigOff,
		cipherOff:  cipherOff,
		keyID:      raw[envelopeFixedHdrSize:headerLen],
		aad:        raw[headerLen:nonceOff],
		nonce:      raw[nonceOff:tagOff],
		tag:        raw[tagOff:sigOff],
		sig:        raw[sigOff:cipherOff],
		ciphertext: raw[cipherOff : cipherOff+cipherLen],
	}
}

func TestEnvelopeNonceUniquenessAlgo(t *testing.T) {
	const iterations = 500

	aesKey, err := GenerateEnvelopeKey()
	if err != nil {
		t.Fatalf("GenerateEnvelopeKey: %v", err)
	}
	pubKey, privKey, err := GenerateSigningKeyPair()
	if err != nil {
		t.Fatalf("GenerateSigningKeyPair: %v", err)
	}

	phpSource := []byte("<?php\ndeclare(strict_types=1);\nreturn ['engine' => 'wallphp', 'ok' => true];\n")
	wantPlaintext := PreparePHPPlaintext(phpSource)

	seenNonces := make(map[string]int, iterations)
	seenCiphertexts := make(map[string]int, iterations)
	seenTags := make(map[string]int, iterations)
	seenPayloads := make(map[string]int, iterations)

	var firstPayload, lastPayload string
	for i := 0; i < iterations; i++ {
		env, err := SealEnvelope("app/Services/BillingEngine.php", "wallphp-nonce-qa", "kid-nonce-1", phpSource, aesKey, privKey)
		if err != nil {
			t.Fatalf("SealEnvelope iteration %d: %v", i, err)
		}
		frame := parseRawEnvelopeFrameForTest(t, env.RawBytes)
		if len(frame.nonce) != EnvelopeNonceSize {
			t.Fatalf("iteration %d: nonce length = %d, want %d", i, len(frame.nonce), EnvelopeNonceSize)
		}
		if len(frame.ciphertext) == 0 {
			t.Fatalf("iteration %d: empty ciphertext", i)
		}

		nonceKey := string(frame.nonce)
		if prev, dup := seenNonces[nonceKey]; dup {
			t.Fatalf("CRITICAL AES-256-GCM nonce collision between iterations %d and %d", prev, i)
		}
		seenNonces[nonceKey] = i

		ctKey := string(frame.ciphertext)
		if prev, dup := seenCiphertexts[ctKey]; dup {
			t.Fatalf("ciphertext collision between iterations %d and %d", prev, i)
		}
		seenCiphertexts[ctKey] = i

		tagKey := string(frame.tag)
		if prev, dup := seenTags[tagKey]; dup {
			t.Fatalf("GCM tag collision between iterations %d and %d", prev, i)
		}
		seenTags[tagKey] = i

		if prev, dup := seenPayloads[env.PayloadBase64]; dup {
			t.Fatalf("payload collision between iterations %d and %d", prev, i)
		}
		seenPayloads[env.PayloadBase64] = i

		if i == 0 {
			firstPayload = env.PayloadBase64
		}
		if i == iterations-1 {
			lastPayload = env.PayloadBase64
		}
	}

	if len(seenNonces) != iterations || len(seenCiphertexts) != iterations {
		t.Fatalf("expected %d unique nonces and ciphertexts, got nonces=%d ciphertexts=%d",
			iterations, len(seenNonces), len(seenCiphertexts))
	}

	for idx, payload := range []string{firstPayload, lastPayload} {
		plain, err := VerifyAndDecryptEnvelope(payload, "app/Services/BillingEngine.php", "wallphp-nonce-qa", "kid-nonce-1", aesKey, pubKey)
		if err != nil {
			t.Fatalf("sample %d VerifyAndDecryptEnvelope failed: %v", idx, err)
		}
		if !bytes.Equal(plain, wantPlaintext) {
			t.Fatalf("sample %d plaintext mismatch: got %q, want %q", idx, string(plain), string(wantPlaintext))
		}
	}
}

func TestEnvelopeBinaryFrameBitFlipAvalanche(t *testing.T) {
	aesKey, err := GenerateEnvelopeKey()
	if err != nil {
		t.Fatalf("GenerateEnvelopeKey: %v", err)
	}
	pubKey, privKey, err := GenerateSigningKeyPair()
	if err != nil {
		t.Fatalf("GenerateSigningKeyPair: %v", err)
	}

	const (
		relPath   = "app/Services/PricingEngine.php"
		productID = "wallphp-avalanche-qa"
		keyID     = "kid-avalanche-01"
	)
	phpSource := []byte("<?php\ndeclare(strict_types=1);\nnamespace App\\Services;\nreturn ['total_cents' => 19800];\n")

	env, err := SealEnvelope(relPath, productID, keyID, phpSource, aesKey, privKey)
	if err != nil {
		t.Fatalf("SealEnvelope: %v", err)
	}

	raw, err := base64.StdEncoding.DecodeString(env.PayloadBase64)
	if err != nil {
		t.Fatalf("DecodeString(PayloadBase64): %v", err)
	}
	if !bytes.Equal(raw, env.RawBytes) {
		t.Fatal("base64 decoded payload does not match SealedEnvelope.RawBytes")
	}

	// Baseline: unmutated frame must verify and decrypt cleanly.
	if _, err := VerifyAndDecryptEnvelope(env.PayloadBase64, relPath, productID, keyID, aesKey, pubKey); err != nil {
		t.Fatalf("baseline VerifyAndDecryptEnvelope failed: %v", err)
	}

	frame := parseRawEnvelopeFrameForTest(t, raw)

	assertFailsClosed := func(t *testing.T, mutated []byte, expectedKID string) {
		t.Helper()
		b64 := base64.StdEncoding.EncodeToString(mutated)
		plain, verifyErr := VerifyAndDecryptEnvelope(b64, relPath, productID, expectedKID, aesKey, pubKey)
		if !errors.Is(verifyErr, ErrEnvelopeIntegrity) {
			t.Fatalf("expected ErrEnvelopeIntegrity, got err=%v (plaintext_len=%d)", verifyErr, len(plain))
		}
		if len(plain) != 0 {
			t.Fatalf("expected zero plaintext on fail-closed error, got %d bytes", len(plain))
		}
	}

	flipBit := func(src []byte, offset int, mask byte) []byte {
		cp := make([]byte, len(src))
		copy(cp, src)
		cp[offset] ^= mask
		return cp
	}

	regionCases := []struct {
		name        string
		offsets     []int
		expectedKID string
	}{
		{"magic_0..4", []int{0, 1, 2, 3, 4}, keyID},
		{"version_5", []int{5}, keyID},
		{"keyLen_6..7", []int{6, 7}, keyID},
		{"aadLen_8..9", []int{8, 9}, keyID},
		{"cipherLen_10..13", []int{10, 11, 12, 13}, keyID},
		{"key_id", []int{envelopeFixedHdrSize, envelopeFixedHdrSize + frame.keyIDLen/2, frame.headerLen - 1}, keyID},
		{"key_id_without_expected_kid", []int{envelopeFixedHdrSize, frame.headerLen - 1}, ""},
		{"aad", []int{frame.headerLen, frame.headerLen + frame.aadLen/2, frame.nonceOff - 1}, keyID},
		{"gcm_nonce_12B", []int{frame.nonceOff, frame.nonceOff + EnvelopeNonceSize/2, frame.tagOff - 1}, keyID},
		{"gcm_tag_16B", []int{frame.tagOff, frame.tagOff + EnvelopeTagSize/2, frame.sigOff - 1}, keyID},
		{"ed25519_signature_64B", []int{frame.sigOff, frame.sigOff + ed25519.SignatureSize/2, frame.cipherOff - 1}, keyID},
		{"ciphertext", []int{frame.cipherOff, frame.cipherOff + frame.cipherLen/2, len(raw) - 1}, keyID},
	}

	for _, tc := range regionCases {
		t.Run(tc.name, func(t *testing.T) {
			for _, off := range tc.offsets {
				assertFailsClosed(t, flipBit(raw, off, 0x01), tc.expectedKID)
			}
		})
	}

	t.Run("truncated_frames", func(t *testing.T) {
		truncations := [][]byte{
			{},
			raw[:envelopeFixedHdrSize-1],
			raw[:frame.nonceOff],
			raw[:frame.sigOff],
			raw[:len(raw)-1],
		}
		for _, trunc := range truncations {
			assertFailsClosed(t, trunc, keyID)
		}
	})

	t.Run("trailing_garbage_byte", func(t *testing.T) {
		for _, extra := range []byte{0x00, 0x01, 0xFF} {
			mutated := make([]byte, len(raw)+1)
			copy(mutated, raw)
			mutated[len(raw)] = extra
			assertFailsClosed(t, mutated, keyID)
		}
	})

	t.Run("invalid_base64", func(t *testing.T) {
		if _, err := VerifyAndDecryptEnvelope("!!!not-valid-base64!!!", relPath, productID, keyID, aesKey, pubKey); !errors.Is(err, ErrEnvelopeIntegrity) {
			t.Fatalf("expected ErrEnvelopeIntegrity for malformed base64, got %v", err)
		}
	})

	t.Run("exhaustive_every_byte_in_frame", func(t *testing.T) {
		for pos := 0; pos < len(raw); pos++ {
			assertFailsClosed(t, flipBit(raw, pos, 0x80), keyID)
		}
	})
}

func TestEnvelopeEd25519VerifyBeforeDecryptAlgo(t *testing.T) {
	aesKey, err := GenerateEnvelopeKey()
	if err != nil {
		t.Fatalf("GenerateEnvelopeKey: %v", err)
	}
	wrongAESKey, err := GenerateEnvelopeKey()
	if err != nil {
		t.Fatalf("GenerateEnvelopeKey(wrong): %v", err)
	}
	pubKey, privKey, err := GenerateSigningKeyPair()
	if err != nil {
		t.Fatalf("GenerateSigningKeyPair: %v", err)
	}
	wrongPubKey, _, err := GenerateSigningKeyPair()
	if err != nil {
		t.Fatalf("GenerateSigningKeyPair(wrong): %v", err)
	}

	const (
		relPath   = "app/Domain/LicensePolicy.php"
		productID = "wallphp-verify-order"
		keyID     = "kid-order-1"
	)
	env, err := SealEnvelope(relPath, productID, keyID, []byte("<?php\nreturn true;\n"), aesKey, privKey)
	if err != nil {
		t.Fatalf("SealEnvelope: %v", err)
	}
	frame := parseRawEnvelopeFrameForTest(t, env.RawBytes)

	t.Run("tampered_signature_with_wrong_aes_key_fails_on_signature_first", func(t *testing.T) {
		mutated := make([]byte, len(env.RawBytes))
		copy(mutated, env.RawBytes)
		mutated[frame.sigOff] ^= 0x01

		_, err := VerifyAndDecryptEnvelope(
			base64.StdEncoding.EncodeToString(mutated),
			"app/Domain/WrongPath.php", // even with wrong path and wrong AES key
			productID,
			keyID,
			wrongAESKey,
			pubKey,
		)
		if !errors.Is(err, ErrEnvelopeIntegrity) {
			t.Fatalf("expected ErrEnvelopeIntegrity, got %v", err)
		}
		if !strings.Contains(err.Error(), "Ed25519 signature verification failed") {
			t.Fatalf("expected Ed25519 signature error BEFORE AAD/decryption, got: %v", err)
		}
		if strings.Contains(err.Error(), "AES-256-GCM") || strings.Contains(err.Error(), "AAD") {
			t.Fatalf("decryption or AAD error should not appear before signature verification: %v", err)
		}
	})

	t.Run("tampered_ciphertext_with_wrong_aes_key_fails_on_signature_first", func(t *testing.T) {
		mutated := make([]byte, len(env.RawBytes))
		copy(mutated, env.RawBytes)
		mutated[frame.cipherOff] ^= 0x01

		_, err := VerifyAndDecryptEnvelope(
			base64.StdEncoding.EncodeToString(mutated),
			relPath,
			productID,
			keyID,
			wrongAESKey,
			pubKey,
		)
		if !errors.Is(err, ErrEnvelopeIntegrity) {
			t.Fatalf("expected ErrEnvelopeIntegrity, got %v", err)
		}
		if !strings.Contains(err.Error(), "Ed25519 signature verification failed") {
			t.Fatalf("expected Ed25519 signature verification error before GCM decrypt, got: %v", err)
		}
	})

	t.Run("wrong_public_key_with_wrong_aes_key_fails_on_signature_first", func(t *testing.T) {
		_, err := VerifyAndDecryptEnvelope(env.PayloadBase64, relPath, productID, keyID, wrongAESKey, wrongPubKey)
		if !errors.Is(err, ErrEnvelopeIntegrity) {
			t.Fatalf("expected ErrEnvelopeIntegrity, got %v", err)
		}
		if !strings.Contains(err.Error(), "Ed25519 signature verification failed") {
			t.Fatalf("expected Ed25519 signature verification error, got: %v", err)
		}
	})

	t.Run("valid_signature_wrong_aad_with_wrong_aes_key_fails_on_aad_before_decrypt", func(t *testing.T) {
		_, err := VerifyAndDecryptEnvelope(env.PayloadBase64, "app/Domain/Other.php", productID, keyID, wrongAESKey, pubKey)
		if !errors.Is(err, ErrEnvelopeIntegrity) {
			t.Fatalf("expected ErrEnvelopeIntegrity, got %v", err)
		}
		if !strings.Contains(err.Error(), "AAD") {
			t.Fatalf("expected AAD mismatch error before AES-GCM decryption, got: %v", err)
		}
	})

	t.Run("valid_signature_and_aad_with_wrong_aes_key_fails_on_gcm_auth", func(t *testing.T) {
		_, err := VerifyAndDecryptEnvelope(env.PayloadBase64, relPath, productID, keyID, wrongAESKey, pubKey)
		if !errors.Is(err, ErrEnvelopeIntegrity) {
			t.Fatalf("expected ErrEnvelopeIntegrity, got %v", err)
		}
		if !strings.Contains(err.Error(), "AES-256-GCM authentication failed") {
			t.Fatalf("expected AES-256-GCM authentication error, got: %v", err)
		}
	})
}

func TestPreparePHPPlaintextEdgeCasesAndLiveExecution(t *testing.T) {
	utf8BOM := []byte{0xEF, 0xBB, 0xBF}

	cases := []struct {
		name string
		src  []byte
		want string
	}{
		{
			name: "utf8_bom_and_php_open_tag",
			src:  append(append([]byte(nil), utf8BOM...), []byte("<?php\ndeclare(strict_types=1);\nreturn 42;\n")...),
			want: "declare(strict_types=1);\nreturn 42;\n",
		},
		{
			name: "crlf_after_php_open_tag",
			src:  []byte("<?php\r\ndeclare(strict_types=1);\r\nreturn 'crlf';\r\n"),
			want: "declare(strict_types=1);\r\nreturn 'crlf';\r\n",
		},
		{
			name: "posix_shebang_lf_before_php_and_strict_types",
			src:  []byte("#!/usr/bin/env php\n<?php\ndeclare(strict_types=1);\necho 'ok';\n"),
			want: "declare(strict_types=1);\necho 'ok';\n",
		},
		{
			name: "posix_shebang_crlf_before_php_and_strict_types",
			src:  []byte("#!/usr/bin/env php\r\n<?php\r\ndeclare(strict_types=1);\r\nreturn 7;\r\n"),
			want: "declare(strict_types=1);\r\nreturn 7;\r\n",
		},
		{
			name: "utf8_bom_plus_shebang_plus_blank_line_plus_php_plus_trailing_close_tag",
			src:  append(append([]byte(nil), utf8BOM...), []byte("#!/usr/bin/env php\n\n<?php\ndeclare(strict_types=1);\nreturn 99;\n?>   \r\n")...),
			want: "declare(strict_types=1);\nreturn 99;\n",
		},
		{
			name: "mixed_html_and_php",
			src:  []byte("<div>Hello <?= 'WALLPHP' ?></div>"),
			want: "?><div>Hello <?= 'WALLPHP' ?></div>",
		},
		{
			name: "shebang_with_mixed_html_php_does_not_leak_shebang",
			src:  []byte("#!/usr/bin/env php\nHello <?= 'CLI' ?>"),
			want: "?>Hello <?= 'CLI' ?>",
		},
		{
			name: "shebang_only_without_newline_does_not_leak",
			src:  []byte("#!/usr/bin/env php"),
			want: "?>",
		},
		{
			name: "trailing_close_tag_with_spaces",
			src:  []byte("<?php\n$x = 1;\nreturn $x;\n?>\n\n"),
			want: "$x = 1;\nreturn $x;\n",
		},
		{
			name: "case_insensitive_open_tag_and_interior_hash_comment",
			src:  []byte("<?PHP\n# interior comment stays intact\n#[Attr]\nreturn 1;\n"),
			want: "# interior comment stays intact\n#[Attr]\nreturn 1;\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			origCopy := append([]byte(nil), tc.src...)
			got := string(PreparePHPPlaintext(tc.src))
			if got != tc.want {
				t.Fatalf("PreparePHPPlaintext(%q) = %q, want %q", string(tc.src), got, tc.want)
			}
			// Verify caller input slice was never mutated.
			if !bytes.Equal(tc.src, origCopy) {
				t.Fatal("PreparePHPPlaintext mutated caller source slice")
			}
		})
	}

	t.Run("live_php_shebang_bom_strict_types_sealed_execution", func(t *testing.T) {
		phpBin, fp := requireLivePHPWithCrypto(t)
		strictVal := "1"
		if len(runtimephp.DetectIntrospectionModules(fp.CLI.LoadedModules, fp.CLI.ZendModules)) > 0 {
			strictVal = "0"
		}

		aesKey, err := GenerateEnvelopeKey()
		if err != nil {
			t.Fatalf("GenerateEnvelopeKey: %v", err)
		}
		hexKey, err := EncodeEnvelopeKeyHex(aesKey)
		if err != nil {
			t.Fatalf("EncodeEnvelopeKeyHex: %v", err)
		}
		pubKey, privKey, err := GenerateSigningKeyPair()
		if err != nil {
			t.Fatalf("GenerateSigningKeyPair: %v", err)
		}

		const (
			productID = "wallphp-shebang-live"
			keyID     = "kid-shebang-live-1"
			relScript = "bin/cli_worker.php"
		)

		rawScript := append(append([]byte(nil), utf8BOM...), []byte(
			"#!/usr/bin/env php\n"+
				"<?php\n"+
				"declare(strict_types=1);\n\n"+
				"function wallphp_strict_add(int $a, int $b): int {\n"+
				"    return $a + $b;\n"+
				"}\n\n"+
				"$strictEnforced = false;\n"+
				"try {\n"+
				"    /** @phpstan-ignore argument.type */\n"+
				"    wallphp_strict_add('19', 23);\n"+
				"} catch (\\TypeError $e) {\n"+
				"    $strictEnforced = true;\n"+
				"}\n\n"+
				"echo json_encode([\n"+
				"    'status' => 'ok',\n"+
				"    'sum' => wallphp_strict_add(19, 23),\n"+
				"    'strict_enforced' => $strictEnforced,\n"+
				"], JSON_THROW_ON_ERROR);\n"+
				"?>\n",
		)...)

		bootstrap, err := GenerateRuntimeBootstrap(productID, keyID, pubKey)
		if err != nil {
			t.Fatalf("GenerateRuntimeBootstrap: %v", err)
		}
		stub, err := SealPHPFile(relScript, productID, keyID, rawScript, aesKey, privKey)
		if err != nil {
			t.Fatalf("SealPHPFile: %v", err)
		}
		if bytes.Contains(stub, []byte("#!/usr/bin/env php")) || bytes.Contains(stub, []byte("wallphp_strict_add")) {
			t.Fatal("sealed PHP stub leaked plaintext source or shebang")
		}

		workDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(workDir, RuntimeBootstrapFilename), bootstrap, 0o644); err != nil {
			t.Fatalf("write bootstrap: %v", err)
		}
		scriptPath := filepath.Join(workDir, filepath.FromSlash(relScript))
		if err := os.MkdirAll(filepath.Dir(scriptPath), 0o755); err != nil {
			t.Fatalf("mkdir script dir: %v", err)
		}
		if err := os.WriteFile(scriptPath, stub, 0o755); err != nil {
			t.Fatalf("write sealed script: %v", err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		cmd := exec.CommandContext(ctx, phpBin, scriptPath)
		cmd.Dir = workDir
		cmd.Env = append(os.Environ(),
			EnvEnvelopeKey+"="+hexKey,
			EnvStrictRuntime+"="+strictVal,
		)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("live PHP execution of sealed shebang+BOM+strict_types script failed: %v\nstdout: %q\nstderr: %q",
				err, stdout.String(), stderr.String())
		}
		if stderr.Len() != 0 {
			t.Fatalf("unexpected stderr output: %q", stderr.String())
		}
		if bytes.HasPrefix(stdout.Bytes(), utf8BOM) || strings.Contains(stdout.String(), "#!") {
			t.Fatalf("BOM or shebang leaked into stdout: %q", stdout.String())
		}

		var res struct {
			Status         string `json:"status"`
			Sum            int    `json:"sum"`
			StrictEnforced bool   `json:"strict_enforced"`
		}
		if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
			t.Fatalf("stdout is not clean JSON (got %q): %v", stdout.String(), err)
		}
		if res.Status != "ok" || res.Sum != 42 || !res.StrictEnforced {
			t.Fatalf("unexpected live PHP execution result: %+v", res)
		}
	})
}

func TestMatchPatternDPAndReDoSStress(t *testing.T) {
	t.Run("normalizePattern_slash_and_prefix_cleanup", func(t *testing.T) {
		cases := []struct {
			raw  string
			want string
		}{
			{"app//Services/*.php", "app/Services/*.php"},
			{"app///Services///*.php", "app/Services/*.php"},
			{`app\Services\*.php`, "app/Services/*.php"},
			{`app\\Services\\*.php`, "app/Services/*.php"},
			{"./app//Services/*.php", "app/Services/*.php"},
			{"/app//Services/*.php", "app/Services/*.php"},
			{"///././app//Services///", "app/Services"},
			{"routes/", "routes"},
			{"routes///", "routes"},
			{"routes/**/", "routes/**"},
			{"/", ""},
			{"///", ""},
			{"./", ""},
			{"   ", ""},
			{".env.example", ".env.example"},
			{"*.blade.php", "*.blade.php"},
		}
		for _, tc := range cases {
			if got := normalizePattern(tc.raw); got != tc.want {
				t.Errorf("normalizePattern(%q) = %q, want %q", tc.raw, got, tc.want)
			}
		}
	})

	t.Run("MatchPattern_dp_semantics_and_edge_cases", func(t *testing.T) {
		cases := []struct {
			pattern string
			relPath string
			want    bool
		}{
			// Zero-segment, single-segment, and deep **
			{"app/**/*.php", "app/Kernel.php", true},
			{"app/**/*.php", "app/Services/Pricing.php", true},
			{"app/**/*.php", "app/A/B/C/D/E/Deep.php", true},
			{"app/**/*.php", "app/Kernel.txt", false},
			{"app/**/*.php", "other/Kernel.php", false},
			{"**/*.php", "index.php", true},
			{"**/*.php", "a/b/c/index.php", true},
			{"**/Services/**/v?/*.php", "Services/v1/App.php", true},
			{"**/Services/**/v?/*.php", "app/Services/Billing/v2/Invoice.php", true},
			{"**/Services/**/v?/*.php", "app/Services/Billing/v12/Invoice.php", false},

			// Single-segment ? and *
			{"app/v?/Order.php", "app/v1/Order.php", true},
			{"app/v?/Order.php", "app/v10/Order.php", false},
			{"app/*.php", "app/Kernel.php", true},
			{"app/*.php", "app/Services/Kernel.php", false},

			// Redundant interior slashes and backslashes (Bug Fix B2)
			{"app//Services/*.php", "app/Services/PricingEngine.php", true},
			{"///app///Services//*.php", "app/Services/PricingEngine.php", true},
			{`app\\Services\\*.php`, "app/Services/PricingEngine.php", true},
			{"./app//Services//Pricing?.php", "app/Services/Pricing1.php", true},

			// Trailing slash normalization (Bug Fix B2)
			{"routes/", "routes", true},
			{"routes/", "routes/web.php", false},
			{"routes/**/", "routes/web.php", true},
			{"routes/**/", "routes/api/v1.php", true},
			{"app/Services/", "app/Services", true},
			{"app/Services/", "app/Services/A.php", false},

			// Basename-only and empty / slash-only fail-closed patterns
			{"*.blade.php", "resources/views/welcome.blade.php", true},
			{"*.map", "public/build/app.js.map", true},
			{"artisan", "artisan", true},
			{"", "app/Kernel.php", false},
			{"///", "app/Kernel.php", false},
			{"./", "app/Kernel.php", false},
			{"app/*.php", "", false},
		}
		for _, tc := range cases {
			if got := MatchPattern(tc.pattern, tc.relPath); got != tc.want {
				t.Errorf("MatchPattern(%q, %q) = %v, want %v", tc.pattern, tc.relPath, got, tc.want)
			}
		}

		// Verify ProtectionPolicy integrates normalized patterns cleanly.
		pol := ProtectionPolicy{
			Name:            "normalized-test",
			ExcludePatterns: []string{"vendor///**/", "legacy//old.php"},
			ProtectPatterns: []string{"app//Services/*.php"},
		}
		if disp, _, err := pol.Classify("app/Services/Pricing.php"); err != nil || disp != DispositionProtected {
			t.Fatalf("Classify(app/Services/Pricing.php) = (%q, %v), want %q", disp, err, DispositionProtected)
		}
		if disp, _, err := pol.Classify("vendor/pkg/Lib.php"); err != nil || disp != DispositionExcluded {
			t.Fatalf("Classify(vendor/pkg/Lib.php) = (%q, %v), want %q", disp, err, DispositionExcluded)
		}
		if disp, _, err := pol.Classify("legacy/old.php"); err != nil || disp != DispositionExcluded {
			t.Fatalf("Classify(legacy/old.php) = (%q, %v), want %q", disp, err, DispositionExcluded)
		}
	})

	t.Run("pathological_120_segment_redos_polynomial_bound", func(t *testing.T) {
		// Build a 120-segment path with repeating a/b/c/d/e tokens ending in .../e/<file>
		// to maximize backtracking ambiguity, plus a 120-segment pattern full of `**`.
		tokens := []string{"a", "b", "c", "d", "e"}
		pathSegs := make([]string, 0, 119)
		for i := 0; i < 119; i++ {
			pathSegs = append(pathSegs, tokens[(i+1)%len(tokens)])
		}
		// (118 + 1) % 5 == 4 => pathSegs[118] == "e", giving exact 120-segment paths ending in /e/<file>.
		nonMatchPath := strings.Join(append(append([]string(nil), pathSegs...), "terminal.txt"), "/")
		matchPath := strings.Join(append(append([]string(nil), pathSegs...), "terminal.php"), "/")

		patShort := "**/a/**/b/**/c/**/d/**/e/*.php"

		// Construct an explicit 120-segment pattern: **/a/**/b/**/c/**/d/**/e/.../*.php
		pat120Segs := make([]string, 0, 120)
		for len(pat120Segs) < 118 {
			tok := tokens[(len(pat120Segs)/2)%len(tokens)]
			pat120Segs = append(pat120Segs, "**", tok)
		}
		pat120Segs = append(pat120Segs, "**", "*.php")
		if len(pat120Segs) != 120 {
			t.Fatalf("expected 120 pattern segments, got %d", len(pat120Segs))
		}
		pat120 := strings.Join(pat120Segs, "/")

		start := time.Now()
		if MatchPattern(patShort, nonMatchPath) {
			t.Fatal("expected patShort not to match .txt terminal path")
		}
		if !MatchPattern(patShort, matchPath) {
			t.Fatal("expected patShort to match .php terminal path")
		}
		if MatchPattern(pat120, nonMatchPath) {
			t.Fatal("expected 120-segment pattern not to match .txt terminal path")
		}
		if !MatchPattern(pat120, matchPath) {
			t.Fatal("expected 120-segment pattern to match .php terminal path")
		}
		elapsed := time.Since(start)

		if elapsed >= 50*time.Millisecond {
			t.Fatalf("MatchPattern ReDoS bound exceeded: 4x 120-segment evaluations took %v (limit 50ms)", elapsed)
		}
	})
}
