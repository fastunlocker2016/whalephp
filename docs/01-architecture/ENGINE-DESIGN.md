# WALLPHP Engine Design

## Engine taxonomy

| Engine | Input | Output | Responsibility |
|---|---|---|---|
| Project Analysis | Source tree/manifests | Project model | Framework, PHP constraints, dependencies |
| Code Generation | Requirements/templates | Editable source project | Laravel, Go and Rust scaffolding |
| Protection Orchestrator | Project/policy/vendor | Build job | Plan licensed encoding |
| Vendor Adapter | Validated files/options | Protected files | Invoke official encoder |
| Runtime Inspector | PHP installation | Runtime fingerprint | ABI, modules, loader, SAPI |
| Package Engine | Output/runtime profile | Deployment package | Files, manifest and instructions |
| Validation Engine | Package/target matrix | Test evidence | Application and loader checks |
| License Engine | Request/signed response | Entitlement | Owner-issued license and activation |

## Project Analysis
Bounded scan and Composer metadata parsing; never execute project code. Detect framework markers, PHP constraints and required extensions. Suggest protected files but require review. Hash source inventory and separate first-party from third-party files.

## Code Generation
Use official framework scaffolding and package managers. Generate source, migrations, tests, CI, deployment examples and docs. Generated code is not proven correct until gates pass.

## Protection Orchestrator
Build plan from project manifest. Separate proprietary business logic from bootstrap, public entrypoints, config, migrations, vendor dependencies and required readable files. Show dry-run. Select only an adapter whose documented capabilities match the target. Use isolated workspace; never modify source. Record engine version, PHP target, loader requirement, hashes and diagnostics.

## Vendor adapter contract
Logical methods: DetectInstallation, GetVersion, GetCapabilities, CheckLicense, Preflight, BuildArguments, Run, CollectDiagnostics, ValidateOutput, GetRuntimeRequirements. Capabilities carry evidence and status: Confirmed, Unsupported, Unknown, Vendor-stated. Never emulate vendor CLI, patch loaders or bypass activation.

## Runtime Inspector
Record OS/release/kernel, architecture, libc, PHP version/build, module API, SAPI, NTS/ZTS, debug flag, compiler/runtime, loaded modules/Zend extensions, ini paths and loader version. CLI and FPM/web must be checked independently.

## Layered application profile
Support 10–20 logical layers only when complexity justifies them. Default Laravel-oriented profile has 14:
1. Presentation/UI
2. Routing/API
3. Middleware
4. Validation/DTO
5. Application use cases
6. Domain entities/value objects
7. Domain services/policies
8. Repository interfaces
9. Persistence/ORM adapters
10. External integrations
11. Events/listeners
12. Jobs/queues/scheduling
13. Cache/search/file storage
14. Cross-cutting security/configuration/observability/tests

These are logical responsibilities, not mandatory folders. Never create empty abstractions.

## Failure model
Typed failures: invalid input, unsupported capability, missing prerequisite, vendor failure, timeout, cancelled, resource limit, compatibility failure, integrity failure, license failure and internal error. Explain the failed stage without exposing secrets.