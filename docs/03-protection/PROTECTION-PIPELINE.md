# WALLPHP Protection Pipeline

## Input modes
One PHP file; multiple selected files; text manifest; entire project folder; ZIP archive; Composer/CI invocation. Show included/excluded counts and dry-run plan.

## Pipeline
~~~mermaid
flowchart TD
  SOURCE["Files / Folder / ZIP"] --> INGEST["Safe ingest and archive validation"]
  INGEST --> SCAN["Inventory, classify and hash"]
  SCAN --> POLICY["Protection policy and exclusions"]
  POLICY --> PREFLIGHT["Vendor/runtime/license preflight"]
  PREFLIGHT --> WORKSPACE["Fresh isolated workspace"]
  WORKSPACE --> ADAPTER["PHPcube or ionCube adapter"]
  ADAPTER --> VERIFY["Output integrity checks"]
  VERIFY --> RUNTIME["Exact target runtime tests"]
  RUNTIME --> PACKAGE["Manifest and deployment package"]
  PACKAGE --> REPORT["Build report and audit record"]
~~~

## Filesystem/archive safety
Source read-only; never execute during scan. Reject traversal, absolute/drive/UNC paths, symlink escapes, duplicate normalized paths and unsupported special files. Enforce file count, total/per-file size, nesting, path length and compression-ratio limits. Reject encrypted ZIPs unless an approved password flow exists. Never extract over an existing project. Show exclusions.

## Laravel policy
Do not encode every Laravel file blindly. Framework boot depends on autoloading, reflection, configuration, package discovery, migrations and caching.

Evaluate proprietary business logic in selected services/domain logic/controllers/modules. Keep public entrypoints, Composer metadata, required config, migrations, assets, vendor dependencies and deployment files readable unless vendor/framework guidance confirms otherwise. Do not encode vendor/ by default. Test framework boot, Composer autoload, route/config cache, migrations, jobs and feature tests against protected output.

## Vendor process controls
Detect executable/version; check vendor license and target support. Build args as array; no shell interpolation. Use explicit working directory, clean environment, bounded output, timeout, cancellation and concurrency limits. Redact credentials. Verify expected output and hashes.

## Output
Fresh output directory; preserve relative paths; never overwrite source. Emit source/output manifests, engine report, compatibility report and deployment instructions. Mark each file protected, intentionally readable, excluded, generated or runtime dependency. Validate ZIP output by reopening and checking paths/hashes.

## License separation
Vendor licenses authorize PHPcube/ionCube. WALLPHP license authorizes WALLPHP. Customer application licenses are optional owner-issued entitlements. A WALLPHP key cannot replace vendor license or runtime loader.