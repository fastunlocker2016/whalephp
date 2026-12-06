# WALLPHP Encryption Engine — Live Before & After Code Transformation Demo

**Purpose:** Concrete, byte-accurate engineering demonstration of how a proprietary PHP application looks **before encryption**, as **intermediate binary `WPHPBC02` Zend AST-bytecode**, as the **final on-disk encrypted `WPHP02` artifact**, during **live runtime execution & fail-closed attack rejection**, and under the upcoming **Phase 10 (`WPHP03`) Anti-AI Semantic-Stripped + Tier-0 Split-Execution** design.

> **Reproducibility Note:** Every byte count, SHA-256 digest, hex dump, JSON execution result, and error message in Stages 1–3 below was captured live on Ubuntu 24.04 (`PHP 8.3.6 NTS`, `ZEND_MODULE_API_NO = 20230831`) using WALLPHP `v0.9.0`'s compiled `bin/native/wallphp_loader_php8.3.so` and `bin/native/wallphp-encoder`.

---

## End-to-End Pipeline Diagram

```mermaid
sequenceDiagram
  autonumber
  participant Dev as Developer Workstation / CI
  participant LoaderEnc as wallphp_loader.so (Compile Phase)
  participant Rust as Rust wallphp-encoder (OpenSSL 3)
  participant Disk as Customer Server Disk
  participant LoaderRun as wallphp_loader.so (Runtime PHP-FPM/CLI)
  participant Zend as PHP Zend Engine + OPcache

  Dev->>LoaderEnc: 1. Clean PHP source (SecretLicenseEngine.php · 1,994 B)
  LoaderEnc->>LoaderEnc: Parse into CG(ast), drop ALL comments & doc_comment=NULL
  LoaderEnc-->>Rust: 2. Binary WPHPBC02 stream (3,627 B · 0 PHP source bytes)
  Rust->>Rust: Derive per-file DEK via HKDF-SHA256(tenant_master, product|rel_path|domain|expiry)
  Rust->>Rust: Encrypt via AES-256-GCM (fresh 96-bit CSPRNG nonce) + Sign via Ed25519
  Rust-->>Disk: 3. Protected PHP file (4,181 B: guard stub + __halt_compiler() + WPHP02)
  Note over Disk: On disk: 0 source, 0 comments, 0 docblocks, high-entropy ciphertext

  Zend->>LoaderRun: 4. require_once 'src/SecretLicenseEngine.php'
  LoaderRun->>LoaderRun: Enforce strict_runtime (10 debugger blocks + phpdbg + TracerPid)
  LoaderRun->>LoaderRun: Peek key_id -> load 0600 wallphp.key_file -> Verify Ed25519 BEFORE decrypt
  LoaderRun->>LoaderRun: Enforce domain lock, expiry, rel_path binding -> AES-256-GCM decrypt in RAM
  LoaderRun->>Zend: 5. Deserialize WPHPBC02 -> inject AST via zend_ast_process -> compile opcodes
  LoaderRun->>LoaderRun: OPENSSL_cleanse() zeroes bytecode & derived keys in RAM
  Zend-->>Zend: 6. Execute native zend_op_array* (OPcache compatible · 0 userland eval())
```

---

## Stage 1 — Demo Source Code (Before Encryption)

A realistic modern PHP 8.3–8.5 proprietary pricing engine (`src/SecretLicenseEngine.php`, **1,994 bytes**, SHA-256 `a194946191d265dfe9a6805fe8b4e486525046b5718baf01ad72fcec97c6cc17`) containing trade-secret docblocks, comments, backed enums, PHP 8 `#[Attribute]` metadata, and private pricing coefficients:

```php
<?php
declare(strict_types=1);

namespace Acme\Billing;

/**
 * CONFIDENTIAL PROPRIETARY PRICING ALGORITHM
 * Trade secret margin coefficients - must never leak in plain source or docblocks.
 * @internal SecretMultiplier = 0.85 enterprise discount curve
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
    // Internal wholesale floor margin (never expose comments in production)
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

**Entrypoint (`index.php`):**

```php
<?php
declare(strict_types=1);

require_once __DIR__ . '/src/SecretLicenseEngine.php';

use Acme\Billing\LicenseTier;
use Acme\Billing\SecretLicenseEngine;

$quote = SecretLicenseEngine::quote(LicenseTier::Enterprise, 12, 'tenant_acme_01');
$loaderInfo = function_exists('wallphp_loader_info') ? wallphp_loader_info() : ['loaded' => false];

echo json_encode([
    'status' => 'ok',
    'quote' => $quote,
    'loader' => [
        'version' => $loaderInfo['version'] ?? null,
        'format' => $loaderInfo['format'] ?? null,
        'bytecode_supported' => $loaderInfo['bytecode_supported'] ?? false,
        'bytecode_files_loaded' => $loaderInfo['bytecode_files_loaded'] ?? 0,
        'uses_userland_eval' => $loaderInfo['uses_userland_eval'] ?? null,
    ],
], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . PHP_EOL;
```

---

## Stage 2 — Intermediate Binary `WPHPBC02` Zend AST-Bytecode (Never Written to Customer Disk)

WALLPHP invokes `wallphp_loader_compile_bytecode('src/SecretLicenseEngine.php', true)` inside an isolated build workspace. The PHP source is parsed by Zend's native lexer/parser, **all comments and docblocks are permanently dropped (`doc_comment = NULL`)**, and the AST tree is serialized into a strict little-endian binary stream (**3,627 bytes**, SHA-256 `0aa14fe68442edebedf228646ec7336d2e77c2e5db2aca006c304098c0a71751`):

```text
First 64 bytes of WPHPBC02 (real capture):
0000: 57 50 48 50 42 43 30 32  af b2 34 01 b2 39 01 00  | WPHPBC02..4..9.. |
0010: 00 00 00 00 03 84 00 00  00 01 00 00 00 05 00 00  | ................ |
0020: 00 05 1a 02 00 00 02 00  00 00 02 03 8b 00 00 00  | ................ |
0030: 02 00 00 00 01 00 00 00  05 08 03 00 00 02 00 00  | ................ |
```

| Byte Offset | Raw Hex (Little-Endian) | Decoded Field | Security Purpose |
|---|---|---|---|
| `0x00..0x07` | `57 50 48 50 42 43 30 32` | `"WPHPBC02"` | Strict binary bytecode magic validated by Rust encoder & C loader |
| `0x08..0x0B` | `af b2 34 01` | `20230831` (`ZEND_MODULE_API_NO`) | Fail-closed PHP ABI pinning (rejects cross-ABI bytecode corruption) |
| `0x0C..0x0F` | `b2 39 01 00` | `80306` (`PHP_VERSION_ID` 8.3.6) | Exact build PHP version metadata |
| `0x10..0x13` | `00 00 00 00` | `flags = 0` | Reserved (`bit 0` reserved for `WPHPBC03` alpha-renamed AST in Phase 10) |
| `0x14..end` | `03 84 00 ...` | Tagged Zend AST binary stream | Bounds-checked (`max_depth=512`, `max_nodes=200000`, `max_string=8MiB`) |

**Verified Leakage Audit on `WPHPBC02`:**
- Contains `<?php`: **NO (0 matches)**
- Contains `CONFIDENTIAL` / `SecretMultiplier` / `wholesale` / `/**`: **NO (0 matches)**

---

## Stage 3 — Final On-Disk Protected File (`WPHP02` — What Ships to Production)

Rust `wallphp-encoder encrypt --bytecode` derives a per-file 256-bit AES-256-GCM key via HKDF-SHA256 bound to `(product_id, key_id, rel_path, allowed_domain, expires_at)`, encrypts the `WPHPBC02` binary stream with a fresh 96-bit OS CSPRNG nonce, signs the entire header + ciphertext + GCM tag with RFC 8032 Ed25519, and emits `demo_protected/src/SecretLicenseEngine.php` (**4,181 bytes**, SHA-256 `a376002851b5e66d11fb2c08e3183bf1cf5887ef1101cb4efd1c33d0fd708dfe`):

### What the Encrypted `.php` File Looks Like on Disk

```php
<?php if(!extension_loaded('wallphp_loader')){if(PHP_SAPI==='cli'){fwrite(STDERR,"WALLPHP Native Loader (wallphp_loader) is required to run this protected file.\n");}else{http_response_code(500);echo "WALLPHP Native Loader (wallphp_loader) is required to run this protected file.\n";}exit(1);}__halt_compiler();
[3,869 bytes of authenticated WPHP02 binary frame — header + 96-bit nonce + 3,627-byte AES-256-GCM ciphertext + 16-byte GCM tag + 64-byte Ed25519 signature]
```

### Exact Binary Frame Hex Dissection (Real Capture)

```text
Header + Metadata + Nonce + Start of Ciphertext (first 112 bytes of frame):
0000: 57 50 48 50 30 31 01 00  17 00 00 00 00 13 01 00  | WPHP01.......... |
0010: 8f 5f 01 00 00 05 15 6b  00 00 00 00 80 d8 db 70  | ._.....k.......p |
0020: 00 00 00 00 12 00 74 65  6e 61 6e 74 2d 61 63 6d  | ......tenant-acm |
0030: 65 2d 32 30 32 36 71 34  11 00 61 63 6d 65 2d 62  | e-2026q4..acme-b |
0040: 69 6c 6c 69 6e 67 2d 64  65 6d 6f 1b 00 73 72 63  | illing-demo..src |
0050: 2f 53 65 63 72 65 74 4c  69 63 65 6e 73 65 45 6e  | /SecretLicenseEn |
0060: 67 69 6e 65 2e 70 68 70  28 00 6c 6f 63 61 6c 68  | gine.php(.localh |
...   [AES-256-GCM encrypted WPHPBC02 payload: 3,627 bytes of high-entropy ciphertext]
Tail  (last 32 bytes of 64-byte Ed25519 signature):
0ef0: 06 1b 1b 0a 2c 91 75 a4  8c 56 81 02 ef ae 80 55  | ....,.u..V.....U |
0f00: fc 7b 57 09 5e 23 e8 c2  9b d7 5e f9 4c 2a 37 04  | .{W.^#....^.L*7. |
```

| Field | Real Captured Value | Meaning |
|---|---|---|
| `magic` | `WPHP01` (`57 50 48 50 30 31`) | Container framing magic |
| `version` | `1` (`01 00`) | Container wire version |
| `flags` | `0x00000017` (`23`) | `STRICT_RUNTIME (1)` \| `GUARD_STUB (2)` \| `DOMAIN_LOCK (4)` \| **`BYTECODE_PAYLOAD (16)`** |
| `key_id` | `"tenant-acme-2026q4"` | Per-tenant key identifier peeked before lookup in `0600` keyring |
| `product_id` | `"acme-billing-demo"` | Bound into HKDF salt + GCM AAD + Ed25519 signature |
| `allowed_domain` | `"localhost,127.0.0.1,billing.acme.example"` | Host header lock enforced fail-closed in C loader |
| `expires_at_unix` | `1893456000` (`2030-01-01T00:00:00Z`) | Signed expiration enforced before decryption |
| `ciphertext_len` | `3,627` bytes | Encrypted `WPHPBC02` binary AST (**0 pricing numbers, 0 comments, 0 PHP syntax on disk**) |
| `signatureVerified` | `true` | Verified by `wallphp-encoder inspect` via public Ed25519 key |

### Separate `0600` Runtime Keyring (Stored Strictly Outside Webroot, Never in Git)

```ini
# /etc/wallphp/wallphp.keyring (chmod 0600, owned by www-data / php-fpm)
key.tenant-acme-2026q4.master=<64-hex-char per-tenant 256-bit AES master KDK>
key.tenant-acme-2026q4.public=fe7e78cd6d15ad5f977da505ec4e42425a1d33f78e91ac9286d3920d7a1b1a18
```

### Live Execution Parity & Fail-Closed Attack Proof (Real Captured Output)

1. **Authorized Execution (`HTTP_HOST=billing.acme.example`, `wallphp.strict_runtime=1`, `wallphp.disable_core_dumps=1`, `wallphp.hide_error_paths=1`):**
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
       "version": "0.9.0",
       "format": "WPHP02",
       "bytecode_supported": true,
       "bytecode_files_loaded": 2,
       "uses_userland_eval": false
     }
   }
   ```
   *(100% numeric & logical parity with plaintext execution, with `docblock_stripped: true`, `attribute_intact: true`, `bytecode_files_loaded: 2`, and `uses_userland_eval: false`.)*

2. **1-Bit Ciphertext Tamper Attack (Exit `255`, Verified Before Decryption):**
   ```text
   Fatal error: WALLPHP Native Loader rejected protected file '[protected-script]': Ed25519 signature verification failed in Unknown on line 0
   ```

3. **Unauthorized Domain Clone Attack (`HTTP_HOST=pirate-clone.invalid`, Exit `255`):**
   ```text
   Fatal error: WALLPHP Native Loader rejected protected file '[protected-script]': domain lock mismatch: host "pirate-clone.invalid" is not permitted by policy "localhost,127.0.0.1,billing.acme.example" in Unknown on line 0
   ```

4. **Execution Without `wallphp_loader.so` (Exit `1`):**
   ```text
   WALLPHP Native Loader (wallphp_loader) is required to run this protected file.
   ```

---

## Stage 4 — Phase 10 (`WPHP03` / `WPHPBC03`) Anti-AI Hardening & Tier-0 Split-Execution Design

Running the live audit above exposed **two subtle metadata surfaces** that an advanced AI decompiler could exploit — and Phase 10 (`ADR-0005`) eliminates both cleanly:

1. **Disk Header Filename Leakage Eliminated (`REG-03`):**
   - In `WPHP02` above, `rel_path` (`"src/SecretLicenseEngine.php"`) appeared in the cleartext AAD header (`0x4B..0x65`).
   - In **`WPHP03`**, the cleartext `rel_path` field is replaced by a **32-byte `SHA-256(normalized_rel_path)` digest** (`FLAG_OPAQUE_PATH_HASH = 1 << 5`). Disk inspection reveals **zero** class or file names while still rejecting file swapping and relocation fail-closed!
2. **In-RAM AST Local & Private-Symbol Semantic Stripping (`WPHPBC03`, `REG-03`):**
   - In `WPHPBC02` above, local variable names (`$unitPriceCents`, `$discountBps`, `$subtotal`, `$netTotal`) and private constants (`MARGIN_BASIS_POINTS`) survived inside the AST so a rooted attacker dumping opcodes could feed those descriptive names to an LLM.
   - In **`WPHPBC03`**, the compiler runs a deterministic, scope-safe AST alpha-renaming pass *before* encryption (preserving public signatures, Laravel DI constructor parameter names, named arguments, and `#[Attribute]` metadata). Even if a `root` attacker dumps opcodes from live memory, an AI sees zero domain semantics:
     ```php
     // Conceptual view of what opcode-level RAM inspection sees after WPHPBC03 AST stripping
     // (zero comments, zero docblocks, zero local/private semantic names):
     final class SecretLicenseEngine {
         private const _C0 = 1500;
         public static function quote(LicenseTier $tier, int $seats, string $tenantId): array {
             if ($seats < 1 || $seats > 10000) { throw new \InvalidArgumentException('E_RANGE'); }
             $_w0 = match ($tier) { LicenseTier::Starter => 1900, LicenseTier::Pro => 4900, LicenseTier::Enterprise => 9900 };
             $_w1 = $_w0 * $seats;
             $_w2 = $seats >= 10 ? self::_C0 : ($seats >= 5 ? 750 : 0);
             $_w3 = intdiv($_w1 * $_w2, 10000);
             $_w4 = $_w1 - $_w3;
             ...
         }
     }
     ```
3. **Tier-0 Crown-Jewel Split Execution (`REG-04`):**
   - For truly irreplaceable formulas (e.g., proprietary risk scoring or master pricing models), **do not ship the calculation to the customer server at all**: replace `quote()` with a signed HTTPS/mTLS call to your own Owner/Cloud Compute endpoint. Even a `root` attacker with full RAM access on the customer server recovers **zero** bytes of the Tier-0 algorithm.
