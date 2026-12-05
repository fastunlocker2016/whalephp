# WALLPHP Deployment Profiles

## Ubuntu
Detect distribution/release, architecture, kernel, libc, PHP CLI and FPM separately, PHP version/API, extension directory and ini scan path. Verify vendor loader in web SAPI, Composer requirements, Laravel storage/cache permissions and document root. Run health and protected-path smoke tests.

## Windows
Detect PHP binary/version/API, architecture, NTS/ZTS, debug mode, compiler toolset and runtime dependencies. Confirm DLL path, php.ini and load order. Test CLI and web SAPI independently. Never use Linux SO in Windows PHP.

## cPanel / WHM
Check MultiPHP version and per-domain INI, loader availability, permission to enable Zend extensions, shared-hosting/root restrictions, SSH/Composer, cron, queues, document root and writable storage. If host blocks custom extensions, mark deployment Blocked. Do not alter production config or restart services without approval.

## Hostinger
Plans differ. Confirm plan/environment, PHP version per domain, available extensions/loader, ability to configure Zend extensions, SSH/Composer, cron, document root and storage permissions. Do not assume all plans allow custom native extensions; provider docs and actual account are authoritative.

## Package contents
Application files, Composer metadata/lockfile, public assets, environment example with placeholders, migrations, runtime compatibility manifest, official loader instructions, hashes/signature metadata, deployment and rollback instructions. Never include private keys, real secrets, debug logs or unauthorized vendor binaries.

## Post-deployment
Confirm web PHP SAPI and loaded extensions; verify PHP/ABI matches manifest; run health endpoint; verify DB/migrations; check storage; run protected code/license check; review warnings; record environment fingerprint.