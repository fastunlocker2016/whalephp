# 00 — WALLPHP Project Overview (`v0.8.0`)

## Product

**WALLPHP** is a 100% first-party, cross-platform (Windows & Ubuntu Linux) desktop application, headless CLI, native PHP encryption engine, and Go Owner API platform for protecting proprietary PHP/Laravel source code, generating hardened Laravel 13 projects, validating target PHP runtimes, enforcing AI opt-out and anti-nulling integrity (`AN-001`–`AN-007`), and administering customer licenses.

> **Architecture Decision ([ADR-0003](../11-decisions/ADR-0003-first-party-native-php-engine-and-rust-core.md)):** WALLPHP ships its own first-party Rust cryptographic core (`wallphp-crypto-rs`, `WPHP01`) and narrow C PHP Zend loader (`wallphp_loader.so` / `config.w32`) with zero third-party PHPcube or ionCube license requirements, plus a portable zero-extension fallback (`WALLPHP-ENV-V1`) for restricted shared hosts.

## Goals

- Deliver end-to-end proprietary PHP encryption and runtime loading owned 100% by WALLPHP — from developer workstation to production server.
- Provide fully automated multi-file/folder/ZIP import and 1-click encryption into isolated workspaces while keeping original source strictly read-only.
- Prevent source-code and key leaks across git (`.githooks/pre-commit`), CI (`security-scan.yml`), build outputs (`--strip-comments`, `AN-007`), and production PHP servers (`wallphp.disable_core_dumps=1`, multi-key `wallphp.key_file` rotation, anti-debugger/introspection guards).
- Validate protected outputs live on exact target PHP ABIs (verified in CI on Linux PHP 8.1, 8.2, 8.3, 8.4, and 8.5).
- Keep WALLPHP Owner API licensing and Merchant-of-Record billing cleanly separated from local desktop workflows (local-first, zero-AI-egress by default).

## Non-Goals

- Circumventing, decoding, or bypassing third-party commercial encoders or licenses.
- Promising "100% unbreakable security" against a privileged `root` host administrator inspecting CPU execution.
- Claiming support for untested PHP ABIs, operating systems, or SAPIs without reproducible evidence.
- Automatically uploading customer PHP source to cloud services or external AI providers.

## Technology Baseline

| Area | Technology |
|---|---|
| Primary application core & Owner API | Go 1.26+ (modular monolith, authoritative `VERSION` `-ldflags`) |
| Native PHP cryptographic core (`ADR-0003`) | Rust (`native/wallphp-crypto-rs`, zero external crates, OpenSSL 3 `libcrypto`) |
| Native PHP Zend loader (`ADR-0003`) | Narrow C Zend extension (`native/wallphp-zend-ext` → `wallphp_loader.so`) |
| Desktop shell | Wails v2 (Windows WebView2 + NSIS Auto-Installer; Ubuntu WebKit2GTK 4.1) |
| Desktop UI | Svelte 5 + TypeScript + Vite 8 (presentational only; WCAG 2.1 AA) |
| Local database | Pure-Go SQLite (`modernc.org/sqlite`, zero CGO) |
| Owner API database | MySQL 8.x |

## Core User Journey

1. Drag and drop one or multiple `.php` files, a folder, or a `.zip` archive into **Protection Studio (`Alt+5`)** (or run `wallphp-cli auto-encrypt`).
2. WALLPHP copies immutable inputs into `~/.wallphp/imports/<batch-id>/`, selects the optimal first-party engine (`WALLPHP Native WPHP01` or `WALLPHP Portable Envelope`), strips developer comments/docblocks, encrypts into `~/.wallphp/encrypted/<batch-id>/`, stores runtime keys in `0600` `~/.wallphp/vault/<batch-id>.env` outside webroot, and generates a SHA-256 verified ZIP in `~/.wallphp/exports/`.
3. Review live PHP execution proof, Ed25519 `manifest.sig` + `AN-001`–`AN-007` verification, and exact PHP ABI compatibility before deploying to production.

## Definition of Done

A feature is complete only when implementation, unit/negative/fuzz tests, live runtime verification, security & anti-leak review, documentation updates, and green cross-platform CI evidence are all present.