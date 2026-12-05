# AI Policy Hardening Declarative Skill Pack (`pack.ai-policy-hardening`)

## Overview
Supplies WALLPHP Desktop with declarative policy profiles for multi-standard static AI opt-out directives and static anti-nulling integrity checklists.

## Standards Covered
- `robots.txt` with the Oct 30, 2026 unified IETF AIPREF signal (`User-agent: __usage_ai-training`, `draft-kelley-aipref-training-preference-signal`) plus 15 named AI crawlers.
- `/.well-known/ai.txt` and `/.well-known/ai.json` (`draft-car-ai-txt-wellknown-00`).
- `/.well-known/tdmrep.json` (W3C TDM Reservation Protocol, EU Directive 2019/790 Art. 4(3)).
- HTTP headers: `Content-Usage: train-ai=n, ai-use=n`, `X-Robots-Tag: noai, noimageai, noindex`, `tdm-reservation: 1`.
- IDE ignore files: `.aiignore`, `.cursorignore`, `.claudeignore`, `.copilotignore`, `.geminiignore`, `.codeiumignore`.
- Static anti-nulling rules (`AN-001`..`AN-005`) and fail-closed Ed25519 manifest integrity verification.

## Honest Threat-Boundary Notice
Static AI directives are compliance signals obeyed by compliant crawlers, AI systems, and IDEs — not physical barriers against non-compliant actors or a privileged host administrator with local runtime control.
