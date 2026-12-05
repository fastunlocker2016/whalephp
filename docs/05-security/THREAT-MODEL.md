# WALLPHP Security Threat Model

## Assets
Customer source/generated files; vendor encoder and license credentials; WALLPHP signing keys; customer deployment licenses; workspaces, archives and artifacts; owner API credentials and audit records; update packages.

## Trust boundaries
Wails UI to Go core; Go to filesystem/archive; Go to vendor encoder; build host to PHP runtime; desktop to owner API; API to MySQL/signing keys; generated app to hosting provider; templates/dependencies to generated source.

## Threats and controls
| Threat | Controls |
|---|---|
| ZIP traversal | Canonical paths and root confinement |
| ZIP bomb | Entry/size/ratio/depth/CPU/time limits |
| Malicious PHP | Never execute during scan; isolated tests |
| Vendor process compromise | Least privilege, clean env, bounded output |
| Source overwritten | Read-only input and separate output |
| Loader mismatch | Exact ABI fingerprint and preflight |
| License forgery | Signed entitlement/public-key verification |
| Key theft | Private keys server-side/offline |
| Update tampering | Signed metadata and hash verification |
| Secret leakage | Redaction and secret scanning |
| Dependency compromise | Lockfiles, SBOM, vulnerability/license scan |
| Privileged runtime inspection | Honest limits and reduced plaintext exposure |

## Reverse-engineering reality
Protected programs must execute. A root/admin user may inspect process behavior or memory, modify runtime components, or exploit loader defects. No encoder guarantees secrecy against all privileged runtime analysis. Prioritize mature vendor engines, patched loaders/PHP, authenticated integrity, signed licenses, minimal plaintext lifetime, secure build workers, limited license scope and incident response.

WALLPHP must not implement decoding or bypass of third-party products. Never claim impossible to decode, 100% unbreakable, or no administrator can inspect execution.

## Cryptographic policy
Use reviewed standard libraries and documented formats. Use authenticated encryption and signatures. Use secure random generation. Define key IDs, rotation, revocation and recovery. Never invent ciphers or ship signing private keys in desktop clients.

## Privacy
Local-first by default. Require consent before sending source/prompts/artifacts to AI or hosted services. Collect minimal telemetry; never log source contents, keys or secrets.

## Release blockers
Unresolved critical/high vulnerabilities; private-key exposure; archive traversal/resource exhaustion; unauthorized command execution; WALLPHP license bypass; unsigned artifacts; unverified extension ABI packaging; unexpected source modification.