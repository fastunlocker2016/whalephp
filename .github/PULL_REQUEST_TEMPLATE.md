## Summary
- What changed and why?
- Related issue / ADR / milestone:

## Security & Anti-Leak Checklist (Mandatory)
- [ ] Zero private keys, `.env` files, `WALLPHP_NATIVE_KEY`/`WALLPHP_ENVELOPE_KEY` hex values, API tokens, or customer PHP source committed.
- [ ] Zero compiled binaries (`.so`, `.dll`, `.exe`, `.a`, `.lib`, `.sqlite`) or third-party vendor loaders committed.
- [ ] All archive/filesystem paths validate containment and reject traversal/symlinks.
- [ ] All subprocess invocations use explicit argument arrays (zero shell interpolation) with timeouts and bounded output.
- [ ] Local `.githooks/pre-commit` installed (`make install-hooks`).
- [ ] Documentation & roadmap updated if architecture, CLI, or engine contracts changed.
- [ ] No overclaims ("100% secure", "impossible to reverse engineer", or unverified PHP ABI compatibility).

## Verification Evidence (Exact Commands Run)
- Go (`gofmt`, `go vet`, `go test -race -count=1 ./...`):
- Rust (`cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`):
- Native PHP Zend Loader (`make build-native`, PHP version & Zend API):
- Frontend (`npm --prefix frontend run check && npm --prefix frontend test && npm --prefix frontend run build`):
- UI / Accessibility (Dark Neutral + Crisp Daylight, keyboard navigation, console errors):
