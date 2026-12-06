# WhalePHP `v1.0.0` Encryption Engine — Live Before & After Transformation Demo (`WPHP03` / `WPHPBC03`)

**Purpose:** Concrete, byte-accurate engineering demonstration of how a proprietary PHP file transforms from **clean PHP source** -> **anti-AI semantic-stripped binary `WPHPBC03` Zend AST-bytecode** -> **7-bit ASCII-armored `WPHP03` production file** -> **live Zend execution + fail-closed revocation & attack proof**.

> **Reproducibility Note:** Every byte length, SHA-256 digest, ASCII-armored payload, JSON execution result, and fail-closed error below was captured live on Ubuntu 24.04 (`PHP 8.3.6 NTS`, `ZEND_MODULE_API_NO = 20230831`) using WhalePHP `v1.0.0`'s compiled `bin/native/whalephp_php8.3.so` and `bin/native/wallphp-encoder`.

---

## End-to-End `WPHP03` Pipeline Sequence

```mermaid
sequenceDiagram
  autonumber
  participant Dev as Developer Workstation / CI
  participant ExtBuild as whalephp.so (Compile Phase)
  participant Rust as Rust wallphp-encoder (OpenSSL 3)
  participant Disk as Customer Server Disk (7-Bit ASCII)
  participant ExtRun as whalephp.so (Runtime PHP-FPM/CLI)
  participant Zend as PHP Zend Engine + OPcache

  Dev->>ExtBuild: 1. Clean PHP source (SecretLicenseEngine.php · 1,854 B)
  ExtBuild->>ExtBuild: Parse into CG(ast), drop ALL comments & docblocks, alpha-rename locals ($unitPriceCents -> $_w0)
  ExtBuild-->>Rust: 2. Binary WPHPBC03 stream (3,539 B · 0 source, 0 docblocks, 0 local names)
  Rust->>Rust: Hash rel_path -> sha256:<hex>, derive per-file DEK via HKDF-SHA256
  Rust->>Rust: Encrypt via AES-256-GCM (96-bit CSPRNG nonce) + Sign via Ed25519 + Wrap ASCII Armor
  Rust-->>Disk: 3. Protected PHP file (6,211 B · 100% 7-bit ASCII · 0 filename leaks)

  Zend->>ExtRun: 4. require_once 'SecretLicenseEngine.php'
  ExtRun->>ExtRun: Fast-peek /* WHALEPHP:B64: -> Peek key_id -> Check whalephp.revoked_keys (CKL)
  ExtRun->>ExtRun: Constant-time JOSE/Claims match + Ed25519 verify BEFORE decrypt
  ExtRun->>ExtRun: Enforce PHP bounds, domain lock, expiry, opaque sha256(rel_path) -> AES-256-GCM decrypt
  ExtRun->>Zend: 5. Deserialize WPHPBC03 -> inject AST via zend_ast_process -> compile opcodes
  ExtRun->>ExtRun: OPENSSL_cleanse() zeroes bytecode & derived keys in RAM
  Zend-->>Zend: 6. Execute native zend_op_array* (OPcache cached · 0 userland eval())
```

---

## Stage 1 — Demo Source Code (Before Encryption)

`SecretLicenseEngine.php` (**1,854 bytes**, SHA-256 `d05d551bbd28f3f738950f93b5d981dbdcdb3f28d4cfeb4397278ba2b87b3cea`):

```php
<?php
declare(strict_types=1);

namespace Acme\Billing;

/**
 * CONFIDENTIAL PROPRIETARY PRICING ALGORITHM
 * Trade secret margin coefficients - must never leak in plain source or docblocks.
 */
enum LicenseTier: string {
    case Starter = 'starter';
    case Pro = 'pro';
    case Enterprise = 'enterprise';
}

#[\Attribute(\Attribute::TARGET_CLASS)]
final class ProprietaryModule {
    public function __construct(public readonly string $moduleId) {}
}

#[ProprietaryModule('acme.pricing.v1')]
final class SecretLicenseEngine {
    private const MARGIN_BASIS_POINTS = 1500;

    public static function quote(LicenseTier $tier, int $seats, string $tenantId): array {
        if ($seats < 1 || $seats > 10000) {
            throw new \InvalidArgumentException('Seat count out of allowed range.');
        }
        $unitPriceCents = match ($tier) {
            LicenseTier::Starter => 1900,
            LicenseTier::Pro => 4900,
            LicenseTier::Enterprise => 9900,
        };
        $subtotal = $unitPriceCents * $seats;
        $discountBps = $seats >= 10 ? self::MARGIN_BASIS_POINTS : ($seats >= 5 ? 750 : 0);
        $discount = intdiv($subtotal * $discountBps, 10000);
        $netTotal = $subtotal - $discount;

        return [
            'engine' => 'Acme\Billing\SecretLicenseEngine',
            'tier' => $tier->value,
            'seats' => $seats,
            'subtotal_cents' => $subtotal,
            'discount_cents' => $discount,
            'total_cents' => $netTotal,
            'signature_hint' => substr(hash('sha256', $tenantId . '|' . $tier->value . '|' . $netTotal), 0, 16),
            'docblock_stripped' => (new \ReflectionClass(self::class))->getDocComment() === false,
            'attribute_intact' => count((new \ReflectionClass(self::class))->getAttributes(ProprietaryModule::class)) === 1,
        ];
    }
}
```

---

## Stage 2 — Intermediate Binary `WPHPBC03` Semantic-Stripped Bytecode (Never Written to Customer Disk)

WhalePHP compiles the file with `whalephp_compile_bytecode('SecretLicenseEngine.php', true)`, producing a **3,539-byte** `WPHPBC03` stream (SHA-256 `205b0b3f1a40f8cb22eeb2d931d494979f23e6ca8061b9f0449787447cd1e488`, magic `"WPHPBC03"`, `ZEND_MODULE_API_NO = 20230831`, `bc_flags = 1`):

| Leakage Check on `WPHPBC03` Binary Stream | Captured Result |
|---|---|
| `CONFIDENTIAL` / docblock comments | **0 matches (`false`)** |
| Local variable `$unitPriceCents` | **0 matches (`false`)** — renamed to `$_w0` |
| Local variable `$discountBps` | **0 matches (`false`)** — renamed to `$_w2` |
| Local variable `$netTotal` | **0 matches (`false`)** — renamed to `$_w4` |
| Synthetic alpha-renamed locals `_w0`, `_w1`, `_w2`, `_w3` | **Present (`true`)** |
| PHP 8 `#[ProprietaryModule]` & method parameter names (`$tier`, `$seats`, `$tenantId`) | **Preserved (`true`)** — PHP 8 named arguments & DI intact |

---

## Stage 3 — Final On-Disk Protected File (`WPHP03` ASCII-Armored — What Ships to Production)

Rust `wallphp-encoder encrypt --bytecode --armored --opaque-path-hash --semantic-stripped` seals the `WPHPBC03` stream into `SecretLicenseEngine.php` (**6,211 bytes**, SHA-256 `be71622d9e80dac8cdc14de3c7201a42400d4636c08e5e101ad84ad76e14e100`, **100% 7-bit printable ASCII**, **0 occurrences of `SecretLicenseEngine.php` on disk**):

```php
<?php
// WhalePHP Protected File - WPHP03 Native Binary Bytecode
// Requires the WhalePHP Zend Engine Loader Extension (whalephp)
if (!extension_loaded('whalephp')) {
    if (PHP_SAPI === 'cli') {
        fwrite(STDERR, "This application requires the WhalePHP loader extension.\n");
    } else {
        http_response_code(500);
        echo "This application requires the WhalePHP loader extension.\n";
    }
    exit(1);
}
/* WHALEPHP:B64:eyJhbGciOiJFZDI1NTE5IiwiZW5jIjoiQTI1NkdDTSIsImtkZiI6IkhLREYtU0hBMjU2IiwiZm10IjoiV1BIUDAzIiwiYmMiOiJXUEhQQkMwMyJ9
   eyJraWQiOiJ0ZW5hbnQtYWNtZS12MSIsInByb2QiOiJhY21lLWJpbGxpbmciLCJwYXRoIjoic2hhMjU2OjkzMWUwMDJiOWQwMWRjY2Q2N2E1N2E0NjdlYjY1YzU3NDM3MDI5ZWFmODc3MjZkYThhMzU5YTE5YWVhNjliZGUiLCJkb21haW4iOiJsb2NhbGhvc3QsMTI3LjAuMC4xLGJpbGxpbmcuYWNtZS5leGFtcGxlIiwiZXhwIjoxODkzNDU2MDAwLCJmbGFncyI6MjQ3fQ
   V1BIUDAxAQD3AAAA5DgBAI9fAQA9KxVrAAAAAIDY23AAAAAADgB0ZW5hbnQtYWNtZS12MQwAYWNt
   ZS1iaWxsaW5nRwBzaGEyNTY6OTMxZTAwMmI5ZDAxZGNjZDY3YTU3YTQ2N2ViNjVjNTc0MzcwMjll
   YWY4NzcyNmRhOGEzNTlhMTlhZWE2OWJkZSgAbG9jYWxob3N0LDEyNy4wLjAuMSxiaWxsaW5nLmFj
   bWUuZXhhbXBsZQmHBDxHoKIx9onFp4ojxfaWveuyGEue8l12Ia/TDQAArWsa3rTDZZC25KVXJOXG
   ... (62 more wrapped 76-char Base64 lines) ...
   zdHxDEidOHpSFi7zGk4APbOtda24WFLy2w8Ia37YR+8Jl69XFAhpi/VZxPVRvXc41ATMVjXfqu8m
   2xdYEyFs4DhC2LTup29t0cbjzqrT7IChlmiUtWdciT64QJl3/WwV2c1GDwNHIRqCoXP4gf4P
   WHALEPHP:END */
```

### Decoded Authenticated Armor Metadata

- **JOSE Header (verified via `CRYPTO_memcmp`):**
  `{"alg":"Ed25519","enc":"A256GCM","kdf":"HKDF-SHA256","fmt":"WPHP03","bc":"WPHPBC03"}`
- **Claims Summary (verified via `CRYPTO_memcmp`):**
  `{"kid":"tenant-acme-v1","prod":"acme-billing","path":"sha256:931e002b9d01dccd67a57a467eb65c57437029eaf87726da8a359a19aea69bde","domain":"localhost,127.0.0.1,billing.acme.example","exp":1893456000,"flags":247}`
- **Flags (`247 = 0xF7`):** `STRICT_RUNTIME (1) | DOMAIN_BOUND (2) | TIME_LIMITED (4) | BYTECODE_PAYLOAD (16) | OPAQUE_PATH_HASH (32) | SEMANTIC_STRIPPED (64) | ARMORED_B64 (128)`

---

## Stage 4 — Live Execution Parity & Fail-Closed Attack Proof (Real Captured Output)

1. **Authorized Execution (`whalephp.key_file`, `whalephp.allowed_host=billing.acme.example`, `whalephp.strict_runtime=1`, `whalephp.hide_error_paths=1`):**
   ```json
   {
       "status": "ok",
       "quote": {
           "engine": "Acme\\Billing\\SecretLicenseEngine",
           "tier": "enterprise",
           "seats": 12,
           "subtotal_cents": 118800,
           "discount_cents": 17820,
           "total_cents": 100980,
           "signature_hint": "eeac2626ab0536b2",
           "docblock_stripped": true,
           "attribute_intact": true
       },
       "loader": {
           "module": "whalephp",
           "version": "1.0.0",
           "format": "WPHP03",
           "bytecode_files_loaded": 1,
           "uses_userland_eval": false
       }
   }
   ```
   *(Exact numeric & logical parity with plaintext execution, `docblock_stripped: true`, `attribute_intact: true`, `format: "WPHP03"`, `uses_userland_eval: false`.)*

2. **Instant CKL Revocation (`-dwhalephp.revoked_keys=tenant-acme-v1`, Exit `255` — Blocked BEFORE Decryption):**
   ```text
   Fatal error: WhalePHP Loader rejected protected file '[protected-script]': key_id 'tenant-acme-v1' has been revoked in .../index.php on line 3
   ```

3. **Execution Without `whalephp` Extension (`php -n SecretLicenseEngine.php`, Exit `1`):**
   ```text
   This application requires the WhalePHP loader extension.
   ```

4. **All 7 Automated Live Fail-Closed Vectors (`wallphp-cli demo-live-native`):**
   - `1-bit tamper` -> rejected by Ed25519 / constant-time JOSE-Claims check before decryption
   - `wrong decryption key` -> rejected by AES-256-GCM authentication tag
   - `expired license` -> rejected before decryption
   - `unauthorized HTTP_HOST domain` -> rejected before decryption
   - `relocated / swapped file path` -> rejected by opaque `sha256:<hex>` suffix verification
   - `missing whalephp extension` -> clean guard exit `1`
   - `revoked key_id (CKL)` -> rejected immediately via `whalephp.revoked_keys` / `revoked.<id>=1`

---

## Tier-0 Split Execution Note (`REG-04`)

For truly irreplaceable trade secrets (e.g., master risk-scoring or proprietary ML pricing formulas), follow [Anti-AI & Anti-RE Regulations (`REG-04`)](../03-security/ANTI-AI-AND-ANTI-RE-REGULATIONS.md) and keep the formula on an authenticated remote compute endpoint rather than shipping it to customer-controlled servers.
