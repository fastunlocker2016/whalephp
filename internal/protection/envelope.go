package protection

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/fastunlocker2016/whalephp/internal/scanner"
)

const (
	// EnvelopeFormatName identifies the WALLPHP standard-crypto sealed PHP envelope format.
	EnvelopeFormatName = "WALLPHP-ENV-V1"
	// EnvelopeMagic is the 5-byte binary prefix of every WALLPHP-ENV-V1 envelope.
	EnvelopeMagic = "WPHP\x01"
	// EnvelopeVersion is the binary wire format version byte.
	EnvelopeVersion byte = 1
	// EnvelopeDomainPrefix provides strict domain separation for Ed25519 envelope signatures.
	EnvelopeDomainPrefix = "wallphp.envelope.sig.v1\n"
	// EnvelopeAADPrefix binds ciphertext to its canonical relative path and product ID.
	EnvelopeAADPrefix = "wallphp.envelope.v1"

	// EnvelopeKeySize is the required AES-256 key length in bytes.
	EnvelopeKeySize = 32
	// EnvelopeNonceSize is the standard 96-bit AES-GCM nonce length in bytes.
	EnvelopeNonceSize = 12
	// EnvelopeTagSize is the standard 128-bit AES-GCM authentication tag length in bytes.
	EnvelopeTagSize = 16

	// RuntimeBootstrapFilename is the single runtime verifier/loader written at output root.
	RuntimeBootstrapFilename = "wallphp_runtime_bootstrap.php"
	// EnvEnvelopeKey is the environment variable supplying the 32-byte AES-256 runtime key.
	EnvEnvelopeKey = "WALLPHP_ENVELOPE_KEY"
	// EnvStrictRuntime enables runtime anti-introspection module rejection when set to "1".
	EnvStrictRuntime = "WALLPHP_STRICT_RUNTIME"

	// SealedEnvelopeHonestyNotice states WALLPHP's mandatory security and runtime boundaries.
	SealedEnvelopeHonestyNotice = "WALLPHP-ENV-V1 uses NIST AES-256-GCM authenticated encryption (confidentiality at rest) and RFC 8032 Ed25519 signatures with canonical path/product AAD binding (anti-tamper and anti-nulling verification), enabling zero-extension shared-host PHP 8.1-8.5 deployment. It does NOT provide native in-RAM Zend bytecode compilation bypassing PHP userland hooks; native in-RAM WPHP03/WPHPBC03 binary bytecode compilation uses the first-party WhalePHP Zend loader extension (whalephp.so / php_whalephp.dll) matched to the exact PHP ABI. Technical protection raises attack cost and detects tampering, but cannot stop a privileged host administrator controlling the OS, PHP runtime, or memory from inspecting execution. WhalePHP never promises 100% security or 100% compatibility."

	maxEnvelopeKeyIDLen  = 128
	maxEnvelopeAADLen    = 2048
	envelopeFixedHdrSize = 14 // 5 magic + 1 version + 2 keyIDLen + 2 aadLen + 4 cipherLen
)

var (
	// ErrInvalidEnvelopeKey indicates a missing or non-32-byte AES-256 envelope key.
	ErrInvalidEnvelopeKey = errors.New("protection: invalid AES-256 envelope key")
	// ErrInvalidSigningKey indicates a missing or invalid Ed25519 key.
	ErrInvalidSigningKey = errors.New("protection: invalid Ed25519 signing key")
	// ErrInvalidEnvelopeInput indicates unsafe path, product ID, key ID, or oversized payload.
	ErrInvalidEnvelopeInput = errors.New("protection: invalid envelope input")
	// ErrEnvelopeIntegrity indicates signature, AAD, framing, or AES-GCM authentication failure.
	ErrEnvelopeIntegrity = errors.New("protection: envelope integrity verification failed")

	reStubInvocation = regexp.MustCompile(`EnvelopeLoader::load\(\s*__FILE__\s*,\s*'([A-Za-z0-9+/=]+)'\s*\)`)
)

// SealedEnvelope holds a sealed binary WALLPHP-ENV-V1 envelope and metadata (never plaintext or keys).
type SealedEnvelope struct {
	Format        string `json:"format"`
	RelPath       string `json:"rel_path"`
	ProductID     string `json:"product_id"`
	KeyID         string `json:"key_id"`
	AAD           string `json:"aad"`
	RawBytes      []byte `json:"-"`
	PayloadBase64 string `json:"payload_base64"`
}

// GenerateEnvelopeKey generates a fresh 32-byte CSPRNG AES-256 runtime key.
func GenerateEnvelopeKey() ([]byte, error) {
	key := make([]byte, EnvelopeKeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generate AES-256 envelope key: %w", err)
	}
	return key, nil
}

// EncodeEnvelopeKeyHex encodes a 32-byte AES-256 key as 64 lowercase hex characters.
func EncodeEnvelopeKeyHex(key []byte) (string, error) {
	if len(key) != EnvelopeKeySize {
		return "", fmt.Errorf("%w: expected %d bytes, got %d", ErrInvalidEnvelopeKey, EnvelopeKeySize, len(key))
	}
	return hex.EncodeToString(key), nil
}

// EncodeEnvelopeKeyBase64 encodes a 32-byte AES-256 key as standard base64.
func EncodeEnvelopeKeyBase64(key []byte) (string, error) {
	if len(key) != EnvelopeKeySize {
		return "", fmt.Errorf("%w: expected %d bytes, got %d", ErrInvalidEnvelopeKey, EnvelopeKeySize, len(key))
	}
	return base64.StdEncoding.EncodeToString(key), nil
}

// DecodeEnvelopeKey decodes a 64-character hex string or standard base64 string into an exact 32-byte key.
func DecodeEnvelopeKey(raw string) ([]byte, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: key is empty", ErrInvalidEnvelopeKey)
	}
	if len(trimmed) == 64 {
		if decoded, err := hex.DecodeString(trimmed); err == nil && len(decoded) == EnvelopeKeySize {
			return decoded, nil
		}
	}
	decoded, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil || len(decoded) != EnvelopeKeySize {
		return nil, fmt.Errorf("%w: key must be 64 hex chars or base64 encoding of 32 bytes", ErrInvalidEnvelopeKey)
	}
	return decoded, nil
}

// GenerateSigningKeyPair creates a fresh RFC 8032 Ed25519 key pair.
// Production signing private keys must remain server-side or offline per AGENTS.md.
func GenerateSigningKeyPair() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate Ed25519 key pair: %w", err)
	}
	return pub, priv, nil
}

// BuildEnvelopeAAD constructs the canonical AAD binding ciphertext to exact relative path and product ID.
func BuildEnvelopeAAD(relPath, productID string) (string, error) {
	validRel, err := validateEnvelopeRelPath(relPath)
	if err != nil {
		return "", err
	}
	cleanProduct, err := validateEnvelopeIdentifier("product_id", productID, 128)
	if err != nil {
		return "", err
	}
	aad := EnvelopeAADPrefix + "|" + validRel + "|" + cleanProduct
	if len(aad) > maxEnvelopeAADLen {
		return "", fmt.Errorf("%w: AAD length %d exceeds maximum %d", ErrInvalidEnvelopeInput, len(aad), maxEnvelopeAADLen)
	}
	return aad, nil
}

func validateEnvelopeRelPath(relPath string) (string, error) {
	validRel, err := scanner.ValidateRelativePath(relPath, 512)
	if err != nil {
		return "", fmt.Errorf("%w: unsafe rel_path %q: %v", ErrInvalidEnvelopeInput, relPath, err)
	}
	if strings.ContainsAny(validRel, "|'\"\\") {
		return "", fmt.Errorf("%w: rel_path %q contains disallowed envelope delimiter characters", ErrInvalidEnvelopeInput, validRel)
	}
	return validRel, nil
}

func validateEnvelopeIdentifier(field, val string, maxLen int) (string, error) {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return "", fmt.Errorf("%w: %s is required", ErrInvalidEnvelopeInput, field)
	}
	if len(trimmed) > maxLen {
		return "", fmt.Errorf("%w: %s exceeds maximum length %d", ErrInvalidEnvelopeInput, field, maxLen)
	}
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if c < 0x21 || c > 0x7e || c == '|' || c == '\'' || c == '"' || c == '\\' {
			return "", fmt.Errorf("%w: %s contains invalid character", ErrInvalidEnvelopeInput, field)
		}
	}
	return trimmed, nil
}

// PreparePHPPlaintext strips an optional UTF-8 BOM, an optional leading POSIX shebang line
// (`#!...\n` or `#!...\r\n`), a single leading `<?php` open tag, and an optional single
// trailing `?>` close tag so PHP 8.3 evaluates `declare(strict_types=1);`, `namespace ...;`,
// `use ...;`, classes, functions, and `return ...;` cleanly.
func PreparePHPPlaintext(source []byte) []byte {
	buf := make([]byte, len(source))
	copy(buf, source)
	defer clear(buf)

	// Strip UTF-8 BOM if present.
	src := bytes.TrimPrefix(buf, []byte{0xEF, 0xBB, 0xBF})

	// Strip an optional leading POSIX shebang line (`#!` up to and including `\n` / `\r\n`)
	// before checking for `<?php` so CLI scripts execute without leaking shebang bytes or
	// breaking `declare(strict_types=1);`.
	if bytes.HasPrefix(src, []byte("#!")) {
		if nlIdx := bytes.IndexByte(src, '\n'); nlIdx >= 0 {
			src = src[nlIdx+1:]
		} else {
			src = nil
		}
	}

	// Inspect leading whitespace followed by `<?php`.
	trimmedLeft := bytes.TrimLeft(src, " \t\r\n")
	if len(trimmedLeft) >= 5 && strings.EqualFold(string(trimmedLeft[:5]), "<?php") {
		if len(trimmedLeft) == 5 || isPHPWhitespace(trimmedLeft[5]) {
			body := trimmedLeft[5:]
			// Strip one immediate newline/space right after `<?php`.
			if bytes.HasPrefix(body, []byte("\r\n")) {
				body = body[2:]
			} else if len(body) > 0 && (body[0] == '\n' || body[0] == '\r' || body[0] == ' ' || body[0] == '\t') {
				body = body[1:]
			}
			body = stripSingleTrailingPHPCloseTag(body)
			out := make([]byte, len(body))
			copy(out, body)
			return out
		}
	}

	// Non-<?php-leading files (e.g., mixed HTML + PHP) start in HTML mode via `?>`.
	out := make([]byte, 0, len(src)+2)
	out = append(out, '?', '>')
	out = append(out, src...)
	return out
}

func isPHPWhitespace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n'
}

func stripSingleTrailingPHPCloseTag(body []byte) []byte {
	trimmedRight := bytes.TrimRight(body, " \t\r\n")
	if bytes.HasSuffix(trimmedRight, []byte("?>")) {
		return trimmedRight[:len(trimmedRight)-2]
	}
	return body
}

// SealEnvelope encrypts phpSource using NIST AES-256-GCM with a fresh 12-byte CSPRNG nonce
// and path/product-bound AAD, then signs header + aad + nonce + tag + ciphertext with RFC 8032 Ed25519.
func SealEnvelope(relPath, productID, keyID string, phpSource []byte, aesKey []byte, signPriv ed25519.PrivateKey) (SealedEnvelope, error) {
	if len(aesKey) != EnvelopeKeySize {
		return SealedEnvelope{}, fmt.Errorf("%w: expected %d-byte AES-256 key, got %d", ErrInvalidEnvelopeKey, EnvelopeKeySize, len(aesKey))
	}
	if len(signPriv) != ed25519.PrivateKeySize {
		return SealedEnvelope{}, fmt.Errorf("%w: expected %d-byte Ed25519 private key", ErrInvalidSigningKey, ed25519.PrivateKeySize)
	}
	validRel, err := validateEnvelopeRelPath(relPath)
	if err != nil {
		return SealedEnvelope{}, err
	}
	cleanProduct, err := validateEnvelopeIdentifier("product_id", productID, 128)
	if err != nil {
		return SealedEnvelope{}, err
	}
	cleanKeyID, err := validateEnvelopeIdentifier("key_id", keyID, maxEnvelopeKeyIDLen)
	if err != nil {
		return SealedEnvelope{}, err
	}
	aad, err := BuildEnvelopeAAD(validRel, cleanProduct)
	if err != nil {
		return SealedEnvelope{}, err
	}

	plaintext := PreparePHPPlaintext(phpSource)
	defer clear(plaintext)

	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return SealedEnvelope{}, fmt.Errorf("init AES-256 cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return SealedEnvelope{}, fmt.Errorf("init AES-256-GCM: %w", err)
	}
	if gcm.NonceSize() != EnvelopeNonceSize || gcm.Overhead() != EnvelopeTagSize {
		return SealedEnvelope{}, fmt.Errorf("%w: unexpected GCM parameters", ErrEnvelopeIntegrity)
	}

	nonce := make([]byte, EnvelopeNonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return SealedEnvelope{}, fmt.Errorf("generate GCM nonce: %w", err)
	}

	sealed := gcm.Seal(nil, nonce, plaintext, []byte(aad))
	tagOffset := len(sealed) - EnvelopeTagSize
	ciphertext := sealed[:tagOffset]
	tag := sealed[tagOffset:]

	if len(ciphertext) > 0x7fffffff {
		return SealedEnvelope{}, fmt.Errorf("%w: ciphertext exceeds maximum envelope size", ErrInvalidEnvelopeInput)
	}

	header := make([]byte, envelopeFixedHdrSize+len(cleanKeyID))
	copy(header[0:5], EnvelopeMagic)
	header[5] = EnvelopeVersion
	binary.BigEndian.PutUint16(header[6:8], uint16(len(cleanKeyID)))
	binary.BigEndian.PutUint16(header[8:10], uint16(len(aad)))
	binary.BigEndian.PutUint32(header[10:14], uint32(len(ciphertext)))
	copy(header[14:], cleanKeyID)

	signedBytes := buildEnvelopeSignedBytes(header, []byte(aad), nonce, tag, ciphertext)
	sig := ed25519.Sign(signPriv, signedBytes)

	totalLen := len(header) + len(aad) + EnvelopeNonceSize + EnvelopeTagSize + ed25519.SignatureSize + len(ciphertext)
	raw := make([]byte, 0, totalLen)
	raw = append(raw, header...)
	raw = append(raw, aad...)
	raw = append(raw, nonce...)
	raw = append(raw, tag...)
	raw = append(raw, sig...)
	raw = append(raw, ciphertext...)

	return SealedEnvelope{
		Format:        EnvelopeFormatName,
		RelPath:       validRel,
		ProductID:     cleanProduct,
		KeyID:         cleanKeyID,
		AAD:           aad,
		RawBytes:      raw,
		PayloadBase64: base64.StdEncoding.EncodeToString(raw),
	}, nil
}

func buildEnvelopeSignedBytes(header, aad, nonce, tag, ciphertext []byte) []byte {
	out := make([]byte, 0, len(EnvelopeDomainPrefix)+len(header)+len(aad)+len(nonce)+len(tag)+len(ciphertext))
	out = append(out, EnvelopeDomainPrefix...)
	out = append(out, header...)
	out = append(out, aad...)
	out = append(out, nonce...)
	out = append(out, tag...)
	out = append(out, ciphertext...)
	return out
}

// RenderProtectedPHPStub emits a zero-plaintext PHP artifact that resolves
// wallphp_runtime_bootstrap.php relative to __DIR__ and delegates verification/execution.
func RenderProtectedPHPStub(relPath, payloadBase64 string) ([]byte, error) {
	validRel, err := validateEnvelopeRelPath(relPath)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(payloadBase64) == "" {
		return nil, fmt.Errorf("%w: empty envelope payload", ErrInvalidEnvelopeInput)
	}
	if _, err := base64.StdEncoding.DecodeString(payloadBase64); err != nil {
		return nil, fmt.Errorf("%w: invalid base64 payload: %v", ErrInvalidEnvelopeInput, err)
	}

	depth := strings.Count(validRel, "/")
	requireExpr := "__DIR__ . '/" + RuntimeBootstrapFilename + "'"
	if depth > 0 {
		requireExpr = fmt.Sprintf("dirname(__DIR__, %d) . '/%s'", depth, RuntimeBootstrapFilename)
	}

	var b strings.Builder
	b.WriteString("<?php\n")
	b.WriteString("declare(strict_types=1);\n\n")
	b.WriteString("// WALLPHP-ENV-V1 Protected Artifact — Authenticated with Ed25519 + AES-256-GCM.\n")
	b.WriteString("// Do not modify; any modification invalidates cryptographic verification.\n")
	b.WriteString("require_once " + requireExpr + ";\n\n")
	b.WriteString("return \\WallPHP\\Runtime\\EnvelopeLoader::load(\n")
	b.WriteString("    __FILE__,\n")
	b.WriteString("    '" + payloadBase64 + "'\n")
	b.WriteString(");\n")
	return []byte(b.String()), nil
}

// SealPHPFile seals phpSource into a complete zero-plaintext WALLPHP-ENV-V1 PHP stub file.
func SealPHPFile(relPath, productID, keyID string, phpSource []byte, aesKey []byte, signPriv ed25519.PrivateKey) ([]byte, error) {
	env, err := SealEnvelope(relPath, productID, keyID, phpSource, aesKey, signPriv)
	if err != nil {
		return nil, err
	}
	return RenderProtectedPHPStub(env.RelPath, env.PayloadBase64)
}

// ParseProtectedPHPStub extracts the base64 envelope payload from a WALLPHP-ENV-V1 stub file.
func ParseProtectedPHPStub(stub []byte) (payloadBase64 string, err error) {
	m := reStubInvocation.FindSubmatch(stub)
	if len(m) != 2 {
		return "", fmt.Errorf("%w: file is not a valid WALLPHP-ENV-V1 protected stub", ErrEnvelopeIntegrity)
	}
	return string(m[1]), nil
}

// VerifyAndDecryptEnvelope verifies Ed25519 authenticity FIRST, validates AAD path/product binding,
// and decrypts the AES-256-GCM ciphertext. Fails closed on any mismatch.
func VerifyAndDecryptEnvelope(payloadBase64, expectedRelPath, expectedProductID, expectedKeyID string, aesKey []byte, pubKey ed25519.PublicKey) ([]byte, error) {
	if len(pubKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: invalid Ed25519 public key length", ErrInvalidSigningKey)
	}
	if len(aesKey) != EnvelopeKeySize {
		return nil, fmt.Errorf("%w: invalid AES-256 key length", ErrInvalidEnvelopeKey)
	}
	expectedAAD, err := BuildEnvelopeAAD(expectedRelPath, expectedProductID)
	if err != nil {
		return nil, err
	}

	raw, err := base64.StdEncoding.DecodeString(payloadBase64)
	if err != nil {
		return nil, fmt.Errorf("%w: base64 decode failed", ErrEnvelopeIntegrity)
	}
	minLen := envelopeFixedHdrSize + EnvelopeNonceSize + EnvelopeTagSize + ed25519.SignatureSize
	if len(raw) < minLen {
		return nil, fmt.Errorf("%w: truncated envelope", ErrEnvelopeIntegrity)
	}
	if string(raw[0:5]) != EnvelopeMagic || raw[5] != EnvelopeVersion {
		return nil, fmt.Errorf("%w: invalid envelope magic or version", ErrEnvelopeIntegrity)
	}

	keyIDLen := int(binary.BigEndian.Uint16(raw[6:8]))
	aadLen := int(binary.BigEndian.Uint16(raw[8:10]))
	cipherLen := int(binary.BigEndian.Uint32(raw[10:14]))
	if keyIDLen < 1 || keyIDLen > maxEnvelopeKeyIDLen || aadLen < 1 || aadLen > maxEnvelopeAADLen {
		return nil, fmt.Errorf("%w: invalid header field lengths", ErrEnvelopeIntegrity)
	}

	headerLen := envelopeFixedHdrSize + keyIDLen
	expectedTotal := headerLen + aadLen + EnvelopeNonceSize + EnvelopeTagSize + ed25519.SignatureSize + cipherLen
	if len(raw) != expectedTotal {
		return nil, fmt.Errorf("%w: envelope byte length mismatch", ErrEnvelopeIntegrity)
	}

	header := raw[0:headerLen]
	keyID := string(raw[envelopeFixedHdrSize:headerLen])
	aad := raw[headerLen : headerLen+aadLen]
	nonceOff := headerLen + aadLen
	nonce := raw[nonceOff : nonceOff+EnvelopeNonceSize]
	tagOff := nonceOff + EnvelopeNonceSize
	tag := raw[tagOff : tagOff+EnvelopeTagSize]
	sigOff := tagOff + EnvelopeTagSize
	sig := raw[sigOff : sigOff+ed25519.SignatureSize]
	cipherOff := sigOff + ed25519.SignatureSize
	ciphertext := raw[cipherOff : cipherOff+cipherLen]

	if expectedKeyID != "" && subtle.ConstantTimeCompare([]byte(keyID), []byte(expectedKeyID)) != 1 {
		return nil, fmt.Errorf("%w: envelope key_id mismatch", ErrEnvelopeIntegrity)
	}

	// Verify RFC 8032 Ed25519 signature BEFORE decrypting.
	signedBytes := buildEnvelopeSignedBytes(header, aad, nonce, tag, ciphertext)
	if !ed25519.Verify(pubKey, signedBytes, sig) {
		return nil, fmt.Errorf("%w: Ed25519 signature verification failed", ErrEnvelopeIntegrity)
	}

	// Verify AAD binds envelope strictly to expected canonical path and product.
	if subtle.ConstantTimeCompare(aad, []byte(expectedAAD)) != 1 {
		return nil, fmt.Errorf("%w: envelope AAD path/product mismatch", ErrEnvelopeIntegrity)
	}

	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, fmt.Errorf("init AES-256 cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("init AES-256-GCM: %w", err)
	}

	sealed := make([]byte, 0, len(ciphertext)+len(tag))
	sealed = append(sealed, ciphertext...)
	sealed = append(sealed, tag...)
	plaintext, err := gcm.Open(nil, nonce, sealed, aad)
	if err != nil {
		return nil, fmt.Errorf("%w: AES-256-GCM authentication failed", ErrEnvelopeIntegrity)
	}
	return plaintext, nil
}

// GenerateRuntimeBootstrap emits `wallphp_runtime_bootstrap.php`, embedding ONLY the Ed25519
// public verification key (NEVER the signing private key and NEVER the AES-256 decryption key).
func GenerateRuntimeBootstrap(productID, keyID string, pubKey ed25519.PublicKey) ([]byte, error) {
	if len(pubKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: expected %d-byte Ed25519 public key", ErrInvalidSigningKey, ed25519.PublicKeySize)
	}
	cleanProduct, err := validateEnvelopeIdentifier("product_id", productID, 128)
	if err != nil {
		return nil, err
	}
	cleanKeyID, err := validateEnvelopeIdentifier("key_id", keyID, maxEnvelopeKeyIDLen)
	if err != nil {
		return nil, err
	}
	pubB64 := base64.StdEncoding.EncodeToString(pubKey)

	tpl := `<?php
declare(strict_types=1);

namespace WallPHP\Runtime;

if (!class_exists(EnvelopeLoader::class, false)) {
    /**
     * WALLPHP-ENV-V1 Standard-Crypto Runtime Bootstrap.
     *
     * Security properties:
     *  - Embeds ONLY the Ed25519 public verification key (never private signing keys or AES keys).
     *  - Reads the 32-byte AES-256 runtime key from getenv('WALLPHP_ENVELOPE_KEY').
     *  - Verifies RFC 8032 Ed25519 authenticity and path/product AAD BEFORE AES-256-GCM decryption.
     *  - Scrubs key and plaintext buffers via sodium_memzero() in finally.
     *
     * Honest boundary:
     *  - Provides confidentiality at rest and anti-tamper verification; native in-RAM Zend bytecode
     *    compilation uses the first-party WhalePHP Zend loader extension (whalephp.so / php_whalephp.dll).
     */
    final class EnvelopeLoader
    {
        private const FORMAT_MAGIC = "WPHP\x01";
        private const FORMAT_VERSION = 1;
        private const SIG_DOMAIN = "wallphp.envelope.sig.v1\n";
        private const AAD_PREFIX = 'wallphp.envelope.v1';
        private const PRODUCT_ID = '__PRODUCT_ID__';
        private const KEY_ID = '__KEY_ID__';
        private const PUBLIC_KEY_B64 = '__PUBLIC_KEY_B64__';
        private const FIXED_HEADER_LEN = 14;
        private const NONCE_LEN = 12;
        private const TAG_LEN = 16;
        private const SIG_LEN = 64;
        private const AES_KEY_LEN = 32;

        /**
         * Verifies, decrypts, and executes a sealed WALLPHP-ENV-V1 artifact.
         */
        public static function load(string $callerFile, string $payloadB64): mixed
        {
            $aesKey = null;
            $plaintext = null;
            try {
                self::assertRuntimeEnvironment();
                $verifiedRelPath = self::resolveCallerRelPath($callerFile);
                $envelope = self::parseEnvelope($payloadB64);
                self::verifyAuthenticity($envelope, $verifiedRelPath);
                $aesKey = self::readRuntimeKey();
                $plaintext = self::decryptCiphertext($envelope, $aesKey);
                return self::executeDecrypted($plaintext);
            } finally {
                if (is_string($aesKey) && $aesKey !== '') {
                    sodium_memzero($aesKey);
                }
                if (is_string($plaintext) && $plaintext !== '') {
                    sodium_memzero($plaintext);
                }
            }
        }

        private static function assertRuntimeEnvironment(): void
        {
            if (!extension_loaded('sodium')) {
                self::failClosed('Required PHP extension "sodium" is not loaded');
            }
            if (!extension_loaded('openssl')) {
                self::failClosed('Required PHP extension "openssl" is not loaded');
            }
            if (getenv('WALLPHP_STRICT_RUNTIME') === '1') {
                $blocked = ['xdebug', 'vld', 'uopz', 'runkit', 'runkit7'];
                foreach ($blocked as $ext) {
                    if (extension_loaded($ext)) {
                        self::failClosed('Strict runtime mode rejected introspection extension: ' . $ext);
                    }
                }
            }
        }

        private static function resolveCallerRelPath(string $callerFile): string
        {
            $rootRaw = realpath(__DIR__);
            $callerRaw = realpath($callerFile);
            if ($rootRaw === false || $callerRaw === false) {
                self::failClosed('Unable to resolve canonical path for protected artifact');
            }

            $root = rtrim(str_replace('\\', '/', $rootRaw), '/');
            $caller = str_replace('\\', '/', $callerRaw);
            $prefix = $root . '/';
            if (!str_starts_with($caller, $prefix)) {
                self::failClosed('Protected artifact path escaped bootstrap root');
            }

            $actualRel = substr($caller, strlen($prefix));
            if ($actualRel === '') {
                self::failClosed('Empty protected artifact relative path rejected');
            }
            return $actualRel;
        }

        /**
         * @return array{header:string,key_id:string,aad:string,nonce:string,tag:string,sig:string,ciphertext:string}
         */
        private static function parseEnvelope(string $payloadB64): array
        {
            $raw = base64_decode($payloadB64, true);
            if (!is_string($raw)) {
                self::failClosed('Envelope payload is not valid base64');
            }

            $minLen = self::FIXED_HEADER_LEN + self::NONCE_LEN + self::TAG_LEN + self::SIG_LEN;
            $rawLen = strlen($raw);
            if ($rawLen < $minLen) {
                self::failClosed('Envelope payload is truncated');
            }

            if (substr($raw, 0, 5) !== self::FORMAT_MAGIC || ord($raw[5]) !== self::FORMAT_VERSION) {
                self::failClosed('Envelope magic or version is unsupported');
            }

            $meta = unpack('nkeyLen/naadLen/NcipherLen', substr($raw, 6, 8));
            if (!is_array($meta)) {
                self::failClosed('Envelope header unpack failed');
            }

            $keyLen = (int) $meta['keyLen'];
            $aadLen = (int) $meta['aadLen'];
            $cipherLen = (int) $meta['cipherLen'];
            if ($keyLen < 1 || $keyLen > 128 || $aadLen < 1 || $aadLen > 2048 || $cipherLen < 0) {
                self::failClosed('Envelope header lengths out of range');
            }

            $headerLen = self::FIXED_HEADER_LEN + $keyLen;
            $expectedTotal = $headerLen + $aadLen + self::NONCE_LEN + self::TAG_LEN + self::SIG_LEN + $cipherLen;
            if ($rawLen !== $expectedTotal) {
                self::failClosed('Envelope frame length mismatch');
            }

            $header = substr($raw, 0, $headerLen);
            $keyID = substr($raw, self::FIXED_HEADER_LEN, $keyLen);
            $aad = substr($raw, $headerLen, $aadLen);
            $nonceOff = $headerLen + $aadLen;
            $nonce = substr($raw, $nonceOff, self::NONCE_LEN);
            $tag = substr($raw, $nonceOff + self::NONCE_LEN, self::TAG_LEN);
            $sig = substr($raw, $nonceOff + self::NONCE_LEN + self::TAG_LEN, self::SIG_LEN);
            $ciphertext = substr($raw, $nonceOff + self::NONCE_LEN + self::TAG_LEN + self::SIG_LEN, $cipherLen);

            return [
                'header' => $header,
                'key_id' => $keyID,
                'aad' => $aad,
                'nonce' => $nonce,
                'tag' => $tag,
                'sig' => $sig,
                'ciphertext' => $ciphertext,
            ];
        }

        /**
         * @param array{header:string,key_id:string,aad:string,nonce:string,tag:string,sig:string,ciphertext:string} $envelope
         */
        private static function verifyAuthenticity(array $envelope, string $expectedRelPath): void
        {
            if (!hash_equals(self::KEY_ID, $envelope['key_id'])) {
                self::failClosed('Envelope signing key identifier mismatch');
            }

            $pubKey = base64_decode(self::PUBLIC_KEY_B64, true);
            if (!is_string($pubKey) || strlen($pubKey) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
                self::failClosed('Embedded Ed25519 public key is invalid');
            }

            $signedBytes = self::SIG_DOMAIN
                . $envelope['header']
                . $envelope['aad']
                . $envelope['nonce']
                . $envelope['tag']
                . $envelope['ciphertext'];

            if (!sodium_crypto_sign_verify_detached($envelope['sig'], $signedBytes, $pubKey)) {
                self::failClosed('Ed25519 envelope signature verification failed');
            }

            $expectedAAD = self::AAD_PREFIX . '|' . $expectedRelPath . '|' . self::PRODUCT_ID;
            if (!hash_equals($expectedAAD, $envelope['aad'])) {
                self::failClosed('Envelope AAD path/product binding verification failed');
            }
        }

        private static function readRuntimeKey(): string
        {
            $rawEnv = getenv('WALLPHP_ENVELOPE_KEY');
            if (!is_string($rawEnv) || trim($rawEnv) === '') {
                self::failClosed('WALLPHP_ENVELOPE_KEY environment variable is missing');
            }

            $trimmed = trim($rawEnv);
            $decoded = false;
            try {
                if (strlen($trimmed) === 64 && ctype_xdigit($trimmed)) {
                    $decoded = hex2bin($trimmed);
                } else {
                    $decoded = base64_decode($trimmed, true);
                }
            } finally {
                if ($rawEnv !== '') {
                    sodium_memzero($rawEnv);
                }
                if ($trimmed !== '') {
                    sodium_memzero($trimmed);
                }
            }

            if (!is_string($decoded) || strlen($decoded) !== self::AES_KEY_LEN) {
                self::failClosed('WALLPHP_ENVELOPE_KEY must decode to exactly 32 bytes (AES-256)');
            }
            return $decoded;
        }

        /**
         * @param array{header:string,key_id:string,aad:string,nonce:string,tag:string,sig:string,ciphertext:string} $envelope
         */
        private static function decryptCiphertext(array $envelope, string $aesKey): string
        {
            $plaintext = openssl_decrypt(
                $envelope['ciphertext'],
                'aes-256-gcm',
                $aesKey,
                OPENSSL_RAW_DATA,
                $envelope['nonce'],
                $envelope['tag'],
                $envelope['aad']
            );
            if (!is_string($plaintext)) {
                self::failClosed('AES-256-GCM decryption failed (wrong key or tampered artifact)');
            }
            return $plaintext;
        }

        private static function executeDecrypted(string &$sourceCode): mixed
        {
            return eval($sourceCode);
        }

        private static function failClosed(string $reason): never
        {
            $msg = 'WALLPHP-ENV-V1 fail-closed: ' . $reason;
            if (PHP_SAPI === 'cli' && defined('STDERR')) {
                fwrite(STDERR, $msg . "\n");
            } elseif (!headers_sent()) {
                http_response_code(500);
            }
            throw new \RuntimeException($msg);
        }
    }
}
`

	rendered := strings.ReplaceAll(tpl, "__PRODUCT_ID__", escapePHPSingleQuoted(cleanProduct))
	rendered = strings.ReplaceAll(rendered, "__KEY_ID__", escapePHPSingleQuoted(cleanKeyID))
	rendered = strings.ReplaceAll(rendered, "__PUBLIC_KEY_B64__", pubB64)
	return []byte(rendered), nil
}

func escapePHPSingleQuoted(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `'`, `\'`)
	return s
}
