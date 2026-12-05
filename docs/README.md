# WALLPHP Documentation

This is the canonical product, architecture, security, implementation and release specification.

## Design and implementation

- [Product charter](00-product/PRODUCT-CHARTER.md)
- [System architecture](01-architecture/SYSTEM-ARCHITECTURE.md)
- [Engine design](01-architecture/ENGINE-DESIGN.md)
- [Artifact and extension layout](01-architecture/ARTIFACT-AND-EXTENSION-LAYOUT.md)
- [Code generation](02-code-generation/CODE-GENERATION.md)
- [Protection pipeline](03-protection/PROTECTION-PIPELINE.md)
- [Platform compatibility](04-platforms/COMPATIBILITY-MATRIX.md)
- [Threat model](05-security/THREAT-MODEL.md)
- [Testing strategy](06-testing/TEST-STRATEGY.md)
- [Phase 1 implementation blueprint](07-implementation/PHASE-1-IMPLEMENTATION-BLUEPRINT.md)
- [Roadmap](08-roadmap/ROADMAP.md)

## Research and operations

- [Vendor research](09-research/VENDOR-AND-MARKET-RESEARCH.md)
- [Reverse-engineering threat analysis](09-research/REVERSE-ENGINEERING-THREATS.md)
- [Deployment profiles](10-operations/DEPLOYMENT-PROFILES.md)
- [Architecture decision](11-decisions/ADR-0001-platform-boundaries.md)

## Antigravity

Read the repository-root AGENTS.md and the rules in .agents/rules/. They define architecture invariants, safe tool use and verification requirements.

Older documents under docs/00-PROJECT-OVERVIEW through docs/07-REFERENCES are retained as historical planning records. This WALLPHP blueprint supersedes conflicting architecture statements.

Compatibility rows remain Planned, Unknown or Vendor-stated until exact-environment tests produce reproducible evidence. A green Ubuntu test does not imply Windows support.
