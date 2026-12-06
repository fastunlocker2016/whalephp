#!/usr/bin/env bash
set -euo pipefail

repo_root="$(git rev-parse --show-toplevel)"
chmod +x "$repo_root/.githooks/pre-commit"
git -C "$repo_root" config core.hooksPath .githooks

echo "WALLPHP git hooks installed: core.hooksPath=$(git -C "$repo_root" config core.hooksPath)"
echo "Active pre-commit guard: .githooks/pre-commit (blocks .env, private keys, WALLPHP hex keys, API tokens, and binaries)"
