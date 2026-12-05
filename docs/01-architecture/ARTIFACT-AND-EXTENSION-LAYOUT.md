# WALLPHP Artifact, DLL and PHP Extension Layout

## Application binaries are not PHP extensions
WALLPHP desktop/API are Go applications: Windows .exe and Linux ELF executable. A PHP Zend extension is a separate native module: Windows .dll, Linux .so. It must match the PHP/Zend ABI.

## Source tree
~~~text
wallphp/
├── AGENTS.md
├── .agents/rules/{architecture,security,testing}.md
├── cmd/{wallphp-desktop,wallphp-api,wallphp-worker}/
├── frontend/src/{app,components,features,routes,stores,styles}/
├── internal/
│   ├── app/
│   ├── project/
│   ├── codegen/{templates/php/laravel,templates/go/service,templates/rust/service,validators}/
│   ├── scanner/
│   ├── archive/
│   ├── protection/{pipeline,adapters/phpcube,adapters/ioncube}/
│   ├── runtime/
│   ├── extensions/
│   ├── packaging/
│   ├── validation/
│   ├── licensing/
│   ├── reports/
│   └── storage/{sqlite,mysql}/
├── native/php-extension/wallphp_guard/{include,src,tests}/
├── build/php-matrix/
├── deploy/{ubuntu,windows,docker,cpanel,hostinger}/
├── migrations/{sqlite,mysql}/
├── tests/{integration,e2e,fixtures,compatibility,security}/
├── docs/
└── .github/workflows/
~~~

The native extension directory is reserved for a future approved project; not MVP. Prefer official vendor loaders.

## Release layout
~~~text
dist/
├── desktop/{windows-amd64/wallphp.exe,linux-amd64/wallphp}
├── api/{linux-amd64/wallphp-api,windows-amd64/wallphp-api.exe}
├── php-runtime/{ubuntu/php-8.x,windows/php-8.x}
├── packages/
├── manifests/
└── reports/
~~~

Only populate runtime directories with files legally permitted for redistribution. This is a packaging convention, not proof that every vendor provides every binary.

## PHP extension ABI dimensions
PHP minor and exact ZEND_MODULE_API_NO; architecture; NTS/ZTS; debug/release; OS ABI; glibc/musl and minimum baseline; Windows compiler/runtime; dependent libraries; extension vs Zend extension type/load order; vendor loader release and license.

Example naming pattern:
`wallphp_guard-<version>-php<minor>-api<api>-<os>-<arch>-<nts|zts>-<debug|release>.<dll|so>`

Illustrative only; derive API number from exact PHP build.

## Configuration examples
Linux: `zend_extension=/absolute/path/to/approved_extension.so`  
Windows: `zend_extension="C:/path/to/approved_extension.dll"`

Use vendor-documented directive and load order. Check CLI and web/FPM configuration separately. Restart services only with operator approval.

## Manifest
Record artifact/version, SHA-256, signature, source commit, build workflow, PHP/API, OS, architecture, libc/compiler, NTS/ZTS, dependencies, vendor redistribution status and test evidence.

## Distribution
Never commit proprietary vendor DLL/SO. Never package loaders until redistribution rights are verified. Never download arbitrary binaries from mirrors. Verify origin, signature/hash and release notes. Prefer host-provided loader. Keep WALLPHP desktop binary and target PHP extension separate.

## PHP upstream references

The ABI and loading rules above follow the PHP project's own documentation:
- Windows extension installation and DLL build matching: https://www.php.net/manual/en/install.pecl.windows.php
- Shared extension build process using phpize: https://www.php.net/manual/en/install.pecl.phpize.php
- Extension loading directives and ini behavior: https://www.php.net/manual/en/ini.core.php
- Zend module API, debug and thread-safety build identifiers: https://wiki.php.net/internals/extensions
- PHP thread-safety build configuration: https://www.php.net/manual/en/configure.about.php

These references explain why a DLL/SO cannot be treated as a universal binary. WALLPHP must inspect the exact PHP build before recommending an extension.
