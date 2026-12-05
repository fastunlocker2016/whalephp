# WALLPHP Deployment Profiles & Production Hardening (`v0.8.0`)

## 1. Source Confidentiality & Repository Separation (Mandatory for Production)

Before deploying commercial software built or protected with WALLPHP:

1. **Keep proprietary source repositories `Private` on GitHub** with branch protection on `main`, required reviews (`CODEOWNERS`), signed tags, and `.githooks/pre-commit` (`make install-hooks`).
2. **Never deploy `.git/`, `.env` secrets, Ed25519 private signing seeds, plaintext PHP source, or `.map` source maps** to production web servers.
3. **Separate build vs. runtime keys:** The build workstation/CI holds the Ed25519 private signing seed (`WALLPHP_ENCODER_SIGNING_SEED`). Production PHP servers receive **only** the Ed25519 public key and AES-256 decryption master key inside a `0600`/`0640` keyring outside the webroot.

---

## 2. Ubuntu / Debian Linux Production Server (PHP-FPM & Nginx/Apache) — `Verified` (PHP 8.1–8.5)

1. Confirm exact PHP minor version, `ZEND_MODULE_API_NO`, architecture (`x86_64`), and SAPI (`php -v` and `php-fpm8.x -i | grep "PHP API"`). Never assume CLI matches FPM.
2. Install the exact ABI-matched `wallphp_loader_php8.x.so` into PHP's `extension_dir` (verify its SHA-256 against `SHA256SUMS.txt`).
3. Create an owner-restricted multi-key keyring outside the document root:
   ```bash
   sudo install -d -m 0750 -o root -g www-data /etc/wallphp
   sudo touch /etc/wallphp/production.keyring
   sudo chown root:www-data /etc/wallphp/production.keyring
   sudo chmod 0640 /etc/wallphp/production.keyring
   ```
   Populate `/etc/wallphp/production.keyring` (supports zero-downtime key rotation across releases):
   ```ini
   key.prod-2027-q1.master=<64-hex-master-key>
   key.prod-2027-q1.public=<64-hex-ed25519-public-key>
   # Retain previous key during rolling deployment window:
   key.prod-2026-q4.master=<64-hex-previous-master-key>
   key.prod-2026-q4.public=<64-hex-previous-public-key>
   ```
4. Configure `/etc/php/8.3/fpm/conf.d/99-wallphp.ini` (and CLI INI if running Artisan/queues):
   ```ini
   extension=wallphp_loader_php8.3.so
   wallphp.key_file=/etc/wallphp/production.keyring
   wallphp.strict_runtime=1
   wallphp.disable_core_dumps=1
   wallphp.hide_error_paths=1
   ```
5. Disable `xdebug`, `pcov`, `vld`, `uopz`, `runkit7`, and `display_errors=Off` in production PHP-FPM, then reload PHP-FPM cleanly.
6. Verify deployment health: confirm `wallphp_loader_info()` reports `disable_core_dumps: true`, `key_rotation_supported: true`, `uses_userland_eval: false`, and `strict_runtime: true`.

---

## 3. Windows Workstations & Windows Servers

- **Desktop Authoring (`Verified` in Windows CI):** Install via `WALLPHP-Setup-Windows-amd64.exe` (bundles `wallphp.exe`, `wallphp-cli.exe`, `wallphp-api.exe`, `native\wallphp-encoder.exe`, and `libcrypto-3-x64.dll` cleanly into `%LOCALAPPDATA%\WALLPHP` without admin rights).
- **Windows PHP Runtime:** Never load a Linux `.so` into Windows PHP. Use `WALLPHP Portable Envelope` (`WALLPHP-ENV-V1`) on Windows PHP today; native VC16/VC17 `php_wallphp.dll` builds are tracked in Phase 9.

---

## 4. cPanel / WHM & Hostinger Shared Hosting

- Inspect per-domain MultiPHP version, SAPI, and whether custom Zend extensions are permitted.
- If the host prohibits loading custom `wallphp_loader.so`, deploy either:
  - A VPS/cloud Linux host where you control `php.ini` (**recommended** for native `WPHP01` maximum protection), OR
  - `WALLPHP Portable Envelope` (`WALLPHP-ENV-V1`) fallback when custom extensions are blocked by shared hosting.
- Never alter production `php.ini` or restart web servers without explicit operator approval.

---

## 5. Package Contents & Rollback Checklist

- **Include:** Protected PHP files (`WPHP01`), Ed25519 `manifest.sig`, static AI opt-out pack (`robots.txt`, `/.well-known/{ai.txt,ai.json,tdmrep.json}`, `.aiignore`), Composer metadata, public assets (zero `.map` files), migrations, and `SHA256SUMS.txt`.
- **Exclude (Hard Block):** Private signing seeds, `.env`, `*.keyring`, `.git/`, debug logs, and unverified binaries.
- **Zero-Downtime Key Rotation & Rollback:** Keep both `N-1` and `N` keys in `/etc/wallphp/production.keyring` during deployment so instant symlink rollback works without decryption errors; remove `N-1` only after all workers serve release `N`.