# WALLPHP Platform Compatibility Policy

## No universal compatibility promise
Declare compatibility only for exact combinations tested with reproducible evidence. Separate build host, runtime target, owner API host and hosting provider.

## Initial target matrix
| Role | OS | Architecture | Status |
|---|---|---|---|
| Desktop | Windows 10/11 | x64 | Planned |
| Desktop | Ubuntu LTS | x64 | Planned |
| Owner API | Ubuntu LTS | x64 | Planned |
| PHP runtime | Ubuntu/glibc | x86_64 | Vendor-specific |
| PHP runtime | Windows | x64 | Vendor-specific |
| PHP runtime | Alpine/musl | x86_64 | Separate evidence |
| PHP runtime | Linux ARM64 | aarch64 | Vendor-specific |
| Hosting | cPanel/WHM | Provider-specific | Preflight only |
| Hosting | Hostinger | Plan-specific | Preflight only |

## PHPcube vendor-stated scope
Public product/download documentation identifies native phpcube.so loader for Linux x86_64 and PHP 8.3, 8.4 and 8.5. Encoding workflows include single files, file lists, directories and Composer automation. Do not claim a Windows runtime loader or ARM64 support without written vendor confirmation and approved binaries.
Sources: https://phpcube.dev/installation ; https://phpcube.dev/php-encoder ; https://phpcube.dev/download ; https://phpcube.dev/security

## ionCube vendor-stated scope
ionCube publishes platform-specific loaders for Linux, Linux musl, ARM variants, Windows builds differentiated by Visual C++ toolset and other platforms. Encoder 15 documents PHP syntax through 8.4 and runtime compatibility through PHP 8.5 under stated loader rules.
Sources: https://www.ioncube.com/php_encoder.php?page=features ; https://www.ioncube.com/loaders.php ; https://css.ioncube.com/sa/USER-GUIDE.pdf

## PHP ABI axes
Record exact PHP minor and ZEND_MODULE_API_NO, architecture, NTS/ZTS, debug/release, Windows compiler/runtime, Linux glibc/musl, SAPI, extension type/load order and vendor loader release. CLI and FPM/web may use different PHP installs and ini files.

## Hosting preflight
For cPanel/Hostinger, confirm PHP version per domain, SAPI, architecture, loader availability, permission to configure Zend extensions, shared-hosting/root restrictions, SSH/Composer, required extensions, document root, writable storage, cron and queue workers.

Shared hosting may prohibit custom native extensions. If required loader is absent and user cannot install it, mark deployment Blocked. Never bundle a mismatched DLL/SO.

## Status vocabulary
Planned = not tested. Vendor-stated = vendor documentation claim. Verified = WALLPHP automated test passed on exact environment. Blocked = missing loader, ABI mismatch or provider restriction. Unsupported = vendor excludes target. Unknown = insufficient evidence.

Only Verified means WALLPHP-tested support.