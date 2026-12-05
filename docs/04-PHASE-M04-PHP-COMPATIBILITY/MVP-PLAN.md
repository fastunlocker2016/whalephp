# WHALE PHP PROTECT — PHP 8.x to 8.6+ MVP Plan

**Document status:** MVP specification  
**Product:** WHALE PHP PROTECT  
**Repository:** https://github.com/fastunlocker2016/whalephp  
**Target runtime:** Linux x86_64  
**Desktop platform:** Windows x64  
**Architecture:** Go + Wails desktop, Svelte/TypeScript UI, Go owner API  
**Protection engines:** Official PHPcube and ionCube integrations  
**Compatibility goal:** PHP 8.0 through 8.6, with a forward-compatible path for PHP 8.7+

> Compatibility is a tested product capability, not a marketing promise. WHALE must never label a PHP version as supported until the selected encoder, matching runtime loader, and protected test application pass on that exact target.

## 1. MVP objective

Deliver a Windows desktop application that can inspect a PHP project, select a PHP runtime target from 8.0 onward, check each official encoder's capabilities, build an engine-specific protected package, and validate that package in an isolated Linux runtime.

The MVP must:

- Detect PHP project requirements and the PHP versions selected by the user.
- Support separate PHPcube and ionCube build profiles.
- Distinguish source-language syntax support from encoded-file runtime compatibility.
- Detect unavailable or unverified encoder/loader combinations.
- Support PHP 8.0, 8.1, 8.2, 8.3, 8.4, 8.5 and 8.6 as compatibility test targets.
- Provide a future-version discovery path for PHP 8.7 and later.
- Produce a clear compatibility report with evidence and test results.
- Never bypass vendor licensing, proprietary loaders, or encoder restrictions.

## 2. What “PHP 8.x to 8.6+ support” means

WHALE uses three separate compatibility dimensions:

1. **Project/source compatibility:** Does the original project parse and run on the selected PHP version?
2. **Encoder compatibility:** Can the selected licensed encoder process the project's syntax and generate output for the chosen target?
3. **Runtime compatibility:** Can the vendor's matching loader execute that output on the exact target PHP build and Linux environment?

A successful source lint is not proof that an encoder supports that version. An encoder accepting a target setting is not proof that the loader can execute the output. All three dimensions must be recorded independently.

### PHP version policy

- PHP 8.0 and 8.1 are legacy test targets. They are end-of-life and must be clearly marked as unsupported by upstream PHP security maintenance.
- PHP 8.2 is a legacy/transition target; its upstream security-support window ends on 31 December 2026.
- PHP 8.3, 8.4, 8.5 and 8.6 are explicit compatibility targets, subject to each vendor's encoder and loader availability.
- PHP 8.7+ is a forward-compatibility target. WHALE detects the installed version and reports it as unverified until a compatible vendor engine/loader and passing test evidence are available.

WHALE should recommend a currently security-supported PHP release for production deployments. Legacy targets are provided for controlled compatibility testing, not as a recommendation to deploy end-of-life PHP.

## 3. Initial PHP target matrix

The following is the MVP test matrix, not a claim that both vendors currently support every cell.

| PHP target | Source inspection / lint | PHPcube encoder + loader | ionCube encoder + loader | WHALE status |
|---|---|---|---|---|
| 8.0 | Test | Vendor verification required | Vendor verification required | Planned legacy test |
| 8.1 | Test | Vendor verification required | Vendor verification required | Planned legacy test |
| 8.2 | Test | Vendor verification required | Vendor verification required | Planned compatibility test |
| 8.3 | Test | Verify exact vendor release | Verify exact vendor release | Planned compatibility test |
| 8.4 | Test | Verify exact vendor release | Verify exact vendor release | Planned compatibility test |
| 8.5 | Test | Verify exact vendor release | Verify exact vendor release | Planned compatibility test |
| 8.6 | Test | Verify exact vendor release | Verify exact vendor release | Planned; vendor support must be confirmed |
| 8.7+ | Detect and test when available | Future vendor support required | Future vendor support required | Experimental / unverified |

### Initial vendor evidence to encode into the capability registry

- PHPcube's published installation/encoding documentation must be checked for its current supported PHP versions, loader builds, operating systems and architecture. Do not infer PHP 8.6 support from a generic “PHP 8.x” statement.
- The ionCube Encoder 15 public product information and guide currently describe encoding syntax through PHP 8.4. ionCube documents runtime compatibility through PHP 8.5 for specified encoded files/loaders. PHP 8.6 support must remain unverified until ionCube publishes support and WHALE passes the corresponding tests.
- Vendor compatibility can change independently of WHALE releases. Capability records must therefore include the date checked, encoder version, loader version, source URL and test evidence.

Official references:
- PHP supported versions: https://www.php.net/supported-versions.php
- PHP release archive: https://www.php.net/archive/2026.php
- PHPcube installation: https://phpcube.dev/installation
- PHPcube documentation: https://phpcube.dev/
- ionCube Encoder: https://www.ioncube.com/encoder.php
- ionCube Loader downloads: https://www.ioncube.com/loaders.php
- ionCube compatibility guidance: https://blog.ioncube.com/2026/06/08/ioncube-loader-running-existing-encoded-files-on-future-php-versions/

## 4. Architecture

### Windows desktop

- Go application core hosted by Wails.
- Svelte + TypeScript frontend for a polished, modern desktop UI.
- SQLite for projects, preferences, build profiles, and build history.
- Keep business rules and application state in Go; the frontend is a presentation layer.

### Go application core

- Safe project scanning and path validation.
- PHP version discovery and Composer requirement inspection.
- Engine capability checks and build orchestration.
- SHA-256 manifests for source and output artifacts.
- Bounded process output, cancellation, timeouts, and structured errors.
- Small, cohesive packages with no unnecessary service layers.

### Optional native interoperability

Use Rust only when a measured low-level, performance, or memory-safety requirement justifies it. Use C or C# only for a specific vendor or operating-system interoperability requirement. Keep any such component behind a narrow, tested interface.

### Owner licensing API

- Go HTTP service with versioned HTTPS/JSON endpoints.
- MySQL for customer, product, license, activation, and audit records.
- Keep the MVP as one deployable API service.
- Keep private signing keys outside the desktop app and database.

### Engine adapters

Each engine adapter exposes a common WHALE interface:

- Detect installation and version.
- Validate vendor license/prerequisites without exposing secrets.
- Report supported source syntax and target PHP versions based on vendor documentation.
- Construct documented CLI arguments safely.
- Run the encoder as a child process without shell-string interpolation.
- Capture bounded logs, exit code, and duration.
- Validate output and produce an engine-specific report.

PHPcube and ionCube always build from the original project in separate workspaces. Do not chain one vendor's encoded output into the other vendor's encoder unless both vendors explicitly document and support that workflow.

### Linux runtime validation

Use isolated Linux x86_64 test environments for each target combination. Record:

- Distribution and version.
- Architecture and libc family (glibc or musl).
- PHP full version and build identifier.
- CLI and, where relevant, PHP-FPM SAPI.
- Thread-safety/build configuration when relevant.
- Required vendor loader version and its installation result.
- Extensions and application dependencies.
- Test result and captured diagnostic summary.

The first MVP can use WSL2 Ubuntu for local development, but final compatibility evidence must be generated from clean, reproducible Linux test images. Do not assume a WSL2 result proves compatibility on every Linux distribution.

## 5. PHP project inspection

For each selected project, WHALE should:

1. Validate the selected root directory and reject path traversal.
2. Read composer.json when present.
3. Extract PHP version constraints and required extensions.
4. Detect composer.lock and record dependency metadata without changing the project.
5. Scan PHP files using bounded, safe file handling.
6. Run the target PHP binary's syntax check in an isolated environment.
7. Record unsupported syntax, missing extensions and dependency conflicts.
8. Allow explicit include/exclude rules for generated files, caches, tests and vendor directories.
9. Preserve the original project; all build work happens in a separate output directory.

Do not assume composer.json alone fully describes runtime compatibility. The project must also be tested on the selected PHP runtime.

## 6. Build profiles and output

Each build profile contains:

- Project ID and source manifest hash.
- Selected engine and detected encoder version.
- Requested minimum source PHP version.
- Requested target runtime PHP version or version range.
- Vendor loader requirement.
- Vendor license/prerequisite status (status only; never store vendor secrets in reports).
- Include/exclude rules.
- Build ID and UTC timestamp.
- Output manifest hash.
- Runtime test result.

Build profiles:

- **PHPcube profile:** original source → official PHPcube encoder → PHPcube-specific output and loader instructions.
- **ionCube profile:** original source → official ionCube encoder → ionCube-specific output and loader instructions.

The output package must include a generated README/runtime-instructions file and a machine-readable build report. WHALE must not copy vendor loaders into customer packages unless the vendor's redistribution terms explicitly allow it.

## 7. Compatibility state model

Every engine/target combination must have one of these states:

- **Supported:** Vendor support is documented and the exact build passed WHALE runtime tests.
- **Vendor-supported, not WHALE-tested:** Vendor documentation lists it, but WHALE has not completed its own test.
- **Experimental:** Test-only configuration; not approved for production.
- **Unsupported:** Vendor documentation or a reproducible test shows it cannot work.
- **Unknown:** Evidence is missing or ambiguous.

The UI must show the engine, encoder version, loader version, PHP version, Linux target and evidence timestamp beside the state. Unknown must never be displayed as Supported.

## 8. Automated test strategy

### Test layers

1. **Unit tests:** version parsing, Composer constraint parsing, path validation, manifest generation and capability-state transitions.
2. **Adapter contract tests:** fake encoder executables verify argument construction, timeout handling, cancellation and output parsing without invoking proprietary encoders.
3. **Vendor integration tests:** run only when the official encoder is installed and licensed.
4. **Runtime tests:** deploy each protected sample into a clean Linux image with the matching PHP runtime and official loader.
5. **Regression tests:** rerun the supported matrix after WHALE, PHP, encoder, loader or base-image updates.
6. **Security tests:** fuzz parsers, test malformed project metadata, path traversal, oversized files, symlinks, interrupted builds and secret redaction.

### Required sample applications

Maintain small synthetic PHP fixtures that cover:

- Basic functions, classes, interfaces, traits and namespaces.
- Typed properties, enums, attributes, named arguments and other version-specific syntax.
- Composer autoloading.
- Exceptions and error handling.
- Common framework-style directory layouts.
- CLI execution and HTTP/FPM execution where applicable.

Fixtures must be synthetic and contain no customer source code or secrets.

## 9. MVP scope

### Included in MVP

- Windows x64 Wails desktop shell.
- Go application core and Wails bridge.
- PHP project import and safe scan.
- PHP 8.0–8.6 target selector and future-version detection.
- Composer PHP constraint inspection.
- Per-version syntax/lint checks in isolated environments.
- PHPcube and ionCube adapter interfaces.
- Vendor installation/version/prerequisite detection.
- Independent engine build profiles.
- SHA-256 source/output manifests.
- Dry-run build report.
- SQLite project and build history.
- Linux runtime test harness for verified combinations.
- Compatibility matrix export (Markdown and JSON).

### Not included in MVP

- A custom replacement for PHPcube or ionCube.
- A custom PHP virtual machine, Zend Engine fork or custom runtime loader.
- Bypassing vendor licenses or loader checks.
- Claiming support for PHP 8.6 or future releases before vendor and runtime validation.
- Automatic modification of customer PHP source to force compatibility.
- Bundling or redistributing vendor encoders/loaders without permission.
- Guaranteeing that runtime behavior cannot be inspected by a privileged server administrator.

## 10. MVP milestones and acceptance criteria

### M01 — PHP compatibility foundation

Deliverables:
- Wails shell with PHP target selector (8.0 through 8.6, plus detected future versions).
- Go project scanner and safe path handling.
- Composer constraint parser.
- PHP binary discovery and version reporting.
- SHA-256 source manifest.
- SQLite project/build metadata.
- JSON and Markdown compatibility report.
- Dry-run only; no encoding required.

Acceptance criteria:
- Every target from PHP 8.0 through 8.6 can be represented as a test target.
- Unknown future versions are detected and marked unverified.
- EOL versions display a clear warning.
- PHP syntax tests run only against the selected PHP binary/container.
- Source files remain unchanged.
- Tests cover malformed Composer metadata, symlinks, traversal attempts, unreadable files and large inputs.

### M02 — Engine capability registry and adapters

- PHPcube and ionCube adapters implement the same interface.
- Detect vendor installation, version and prerequisites.
- Import vendor-supported PHP syntax/runtime capabilities with source and checked date.
- Report unsupported or unknown targets accurately.
- Use mock executables in CI; real encoder tests require valid vendor installations/licenses.

### M03 — First verified protected builds

- Select one engine and target combination at a time.
- Encode a synthetic sample with the official vendor encoder.
- Run the result with the matching official Linux loader.
- Capture PHP version, loader version and Linux environment.
- Mark only passing combinations Supported.

### M04 — Full PHP 8.x matrix and future-version workflow

- Add remaining vendor-supported PHP 8.0–8.6 combinations.
- Add clean Linux test images and regression jobs.
- Add a workflow to discover PHP 8.7+ releases and mark them Unknown until verified.
- Re-run tests when vendor encoders/loaders or PHP releases change.

### M05 — Owner licensing and release readiness

- WHALE owner API and customer license administration.
- Ed25519-signed WHALE licenses; private signing keys remain server-side/offline.
- Audit logging and revocation/expiry policy.
- Installer, signed release process and user documentation.

## 11. Definition of Done for PHP 8.6

WHALE may display **PHP 8.6 Supported** for an engine only when all of the following are true:

- The vendor explicitly supports the required encoding syntax/target.
- A compatible official Linux loader is available for the target PHP 8.6 build.
- The selected encoder and loader licenses are valid.
- A synthetic PHP fixture is successfully encoded.
- The protected fixture executes successfully on a clean Linux x86_64 PHP 8.6 environment.
- Required CLI and applicable FPM tests pass.
- No source files were unexpectedly modified.
- The test report records exact PHP, encoder, loader, OS and architecture versions.
- The compatibility result is reproducible in CI or a documented controlled test environment.

If any condition is missing, the UI must show Vendor-supported, Experimental or Unknown as appropriate—not Supported.

## 12. Release and maintenance policy

- Re-check PHP's official supported-version schedule at every release.
- Treat each PHP minor release as a new compatibility target until tested.
- Track vendor encoder and loader releases independently.
- Keep a versioned compatibility registry with source URLs and evidence dates.
- Run regression tests before changing a combination from Supported to a new encoder/loader release.
- Publish a release note when compatibility is added, changed or withdrawn.
- Do not silently upgrade encoder or loader dependencies in reproducible builds.

## 13. First implementation task list

1. Add PhpVersion model supporting 8.0–8.6 and future semantic versions.
2. Add PhpCompatibilityState enum and evidence metadata.
3. Add Composer PHP constraint reader.
4. Add PHP binary/container discovery abstraction.
5. Add isolated syntax-check runner with timeout and bounded output.
6. Add Go safe project scanner and SHA-256 manifest.
7. Add Go application-service and adapter integration tests.
8. Add SQLite schema for projects, targets, builds and compatibility evidence.
9. Add PHPcube and ionCube adapter contracts plus mock implementations.
10. Add dry-run report generation and unit/integration tests.

## 14. MVP success criteria

The MVP is successful when a user can select a PHP project, choose PHP 8.0–8.6 or a detected future target, see project and engine prerequisites, understand which combinations are verified versus unknown, run a dry-run or a verified vendor build, and receive a reproducible Linux runtime compatibility report.

**Product promise:** WHALE provides honest, evidence-based PHP compatibility management across PHP 8.x and future releases. It does not claim that every encoder supports every PHP version.
