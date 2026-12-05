# Vendor and Market Research

**Research date:** 2026-12-05. Public vendor statements below are not independently verified by WALLPHP.

## PHPcube
Sources: https://phpcube.dev/installation ; https://phpcube.dev/php-encoder ; https://phpcube.dev/encode ; https://phpcube.dev/security ; https://phpcube.dev/download

Published capabilities: local CLI/PHP extension workflows; single file, file-list, directory and Composer automation; native phpcube.so loader; PHP 8.3/8.4/8.5 Linux x86_64 runtime claims; signed licensing; AES-256-CBC/HMAC-SHA256 and Ed25519 claims; in-memory execution claims.

Questions: confirm encoder host OS separately from loader runtime OS; Windows runtime loader availability; exact PHP API/SAPI matrix; ZIP and non-PHP behavior; redistribution rights; release notes and security disclosure process.

## ionCube
Sources: https://www.ioncube.com/php_encoder.php?page=features ; https://www.ioncube.com/loaders.php ; https://css.ioncube.com/sa/USER-GUIDE.pdf

Published capabilities: compiled bytecode, dynamic keys, obfuscation, edition-dependent licensing/expiry/domain restrictions, signatures/tamper protection, non-PHP file encryption, CLI/GUI automation, bundling and platform-specific loaders.

Encoder 15 docs describe PHP syntax through 8.4 and runtime compatibility through PHP 8.5 under stated loader rules. Loader packages vary by platform and Windows compiler toolset; Linux glibc and musl differ.

Questions: exact edition features, CLI licensing, loader redistribution, FPM/Apache/CLI setup and update policy.

## SourceGuardian
Source: https://www.sourceguardian.com/protect-php-features.html

Published features include bytecode encryption, license restrictions, project locking, non-PHP template protection, GUI/CLI and cross-platform encoder/loader claims. Consider an adapter only after evaluation, CLI tests and legal review.

## Laravel
Sources: https://laravel.com/docs ; https://laravel.com/php/docs/installation

Use official Laravel installer/Composer scaffolding and starter kits. WALLPHP adds requirement planning, architecture profiles, generated modules/tests, security checks and deployment packaging. Do not reimplement Laravel.

## Differentiation
One workflow for generation/analysis/protection/validation/package; local-first source handling; exact ABI detection; reproducible Ubuntu/Windows/hosting evidence; safe ZIP processing; Laravel-aware exclusions; owner licensing dashboard; modern accessible UX.

Vendor claims are Vendor-stated. WALLPHP claims require repeatable tests and retained evidence.