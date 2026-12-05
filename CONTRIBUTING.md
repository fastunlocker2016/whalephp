# Contributing & Version Control Guide

This document defines WALLPHP's version control workflow, commit hygiene, SemVer release procedure, and mandatory engineering quality gates.

---

## 1. One-Time Developer Setup (Mandatory)

Activate the repository's local anti-leak git hooks immediately after cloning:

```bash
make install-hooks
```

This configures `git config core.hooksPath .githooks` so `.githooks/pre-commit` automatically blocks `.env` files, private keys, `*.keyring`, compiled binaries (`.so`/`.dll`/`.exe`/`.a`/`.lib`), SQLite files, and hardcoded secrets before they can enter git history.

---

## 2. Branching & Pull Request Policy

- `main` is the stable release branch — never push unreviewed changes or release binaries directly to `main`.
- Use descriptive short-lived topic branches:
  - `feat/<scope>-<short-description>`
  - `fix/<scope>-<short-description>`
  - `security/<short-description>`
  - `docs/<short-description>`
- Every pull request must:
  1. Complete `.github/PULL_REQUEST_TEMPLATE.md` truthfully.
  2. Pass all checks in **WALLPHP CI** (`go-ubuntu`, `go-windows`, `frontend`, `desktop-ubuntu`, `desktop-windows`, `native-php-loader-matrix` PHP 8.1–8.5, `rust-native-windows`, `hygiene-security`) and **WALLPHP Security & Leak Prevention** (`security-scan.yml`).
  3. Include unit tests and negative tests for every new behavior or security boundary.
  4. Never modify existing unrelated documentation or claim unrun tests passed.

---

## 3. Commit Conventions

Use clear Conventional Commits style:

- `feat(native): add multi-key keyring rotation to wallphp_loader`
- `fix(archive): reject duplicate case-folded ZIP entry paths`
- `security(aipolicy): add AN-007 leaked credential detector`
- `docs(security): update threat model and deployment hardening guide`
- `chore(release): prepare v0.8.0 release`

---

## 4. Semantic Versioning & Release Tagging

WALLPHP uses a single authoritative `VERSION` file at the repository root synchronized across Go (`internal/version`), Rust (`native/wallphp-crypto-rs/Cargo.toml`), C Zend loader (`native/wallphp-zend-ext/php_wallphp_loader.h`), Svelte UI, and Windows NSIS installer.

To cut a production release `vX.Y.Z`:

1. Update `VERSION`, `internal/version/version.go`, `native/wallphp-crypto-rs/Cargo.toml`, `native/wallphp-crypto-rs/src/{ffi.rs,bin/wallphp_encoder.rs}`, `native/wallphp-zend-ext/php_wallphp_loader.h`, `packaging/windows/wallphp-installer.nsi`, and `CHANGELOG.md`.
2. Run the complete local verification gate:
   ```bash
   make check-all
   ```
   (`TestVersionMatchesRootVERSIONFile` fails automatically if Go code and `VERSION` ever drift.)
3. Merge the release PR to `main` after all CI and security checks pass.
4. Create an annotated (or GPG/SSH-signed) SemVer tag matching `VERSION`:
   ```bash
   git tag -a v0.8.0 -m "WALLPHP v0.8.0"
   git push origin v0.8.0
   ```
5. Pushing `v*.*.*` triggers `.github/workflows/release.yml`, which builds, verifies, checksums (`SHA256SUMS.txt`), records `build-provenance.json`, and publishes the GitHub Release automatically.

---

## 5. Architecture & Security Rules

Before making architectural changes, read [`AGENTS.md`](AGENTS.md), [`docs/README.md`](docs/README.md), and [`.agents/rules/`](.agents/rules/):

- Separate code generation, PHP protection, runtime loading, packaging, and licensing.
- Any new language, database, runtime, or service boundary requires an ADR under `docs/11-decisions/`.
- Never commit compiled binaries, private signing keys, customer source, or third-party vendor loaders.
- Never claim "100% security" or "100% compatibility" without exact reproducible test evidence.
