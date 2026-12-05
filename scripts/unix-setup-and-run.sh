#!/usr/bin/env bash
# WALLPHP Ubuntu/Linux/macOS Setup, Test, Build & Launch Script.
# Builds hardened binaries into ./bin/ (gitignored per AGENTS.md) with SHA-256 checksums.
set -euo pipefail

SKIP_TESTS=0
CLEAN_NPM=0
RUN_CLI_DEMO=0
LAUNCH_GUI=0
SERVE_PREVIEW=0
PREVIEW_ADDR="127.0.0.1:4173"

for arg in "$@"; do
  case "$arg" in
    --skip-tests)    SKIP_TESTS=1 ;;
    --clean-npm)     CLEAN_NPM=1 ;;
    --run-cli-demo)  RUN_CLI_DEMO=1 ;;
    --launch-gui)    LAUNCH_GUI=1 ;;
    --serve-preview) SERVE_PREVIEW=1 ;;
    -h|--help)
      cat <<'EOF'
Usage: ./scripts/unix-setup-and-run.sh [OPTIONS]

Options:
  --skip-tests     Skip Vitest and Go test suites (build only)
  --clean-npm      Remove frontend/node_modules before running npm ci
  --run-cli-demo   Run ./bin/wallphp-cli demo-live-php after build (requires PHP 8.3+)
  --launch-gui     Launch ./bin/wallphp Desktop GUI after build
  --serve-preview  Start loopback browser preview server (127.0.0.1:4173) after build
EOF
      exit 0
      ;;
    *)
      echo "Unknown option: $arg (use --help)" >&2
      exit 1
      ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "$REPO_ROOT"

echo "=== WALLPHP Unix Setup, Test & Build Runner ==="
echo "Repository: $REPO_ROOT"

command -v node >/dev/null 2>&1 || { echo "ERROR: Node.js 22 LTS (>=22.22.2) is required." >&2; exit 1; }
command -v npm  >/dev/null 2>&1 || { echo "ERROR: npm is required." >&2; exit 1; }
command -v go   >/dev/null 2>&1 || { echo "ERROR: Go 1.24+ is required." >&2; exit 1; }

echo "  Node.js : $(node -v)"
echo "  npm     : v$(npm -v)"
echo "  Go      : $(go version)"
if command -v php >/dev/null 2>&1; then
  echo "  PHP CLI : $(php -v | head -n 1)"
else
  echo "  PHP CLI : not installed (GUI still builds; install php8.3+ for live PHP/Laravel tests)"
fi

if [ "$CLEAN_NPM" -eq 1 ] && [ -d frontend/node_modules ]; then
  echo "==> Cleaning frontend/node_modules..."
  rm -rf frontend/node_modules
fi

echo "==> 1/5 Installing frontend dependencies (npm --prefix frontend ci)"
npm --prefix frontend ci --no-audit --no-fund

echo "==> 2/5 Running frontend check, tests & production build"
npm --prefix frontend run check
if [ "$SKIP_TESTS" -eq 0 ]; then
  npm --prefix frontend test
fi
npm --prefix frontend run build
test -f frontend/dist/index.html || { echo "ERROR: frontend/dist/index.html missing after build" >&2; exit 1; }

echo "==> 3/5 Running go vet & compiling hardened binaries into ./bin/"
mkdir -p bin
go vet ./...

DESKTOP_BUILD_TAGS=(-tags desktop,production)
if [ "$(uname -s)" = "Linux" ]; then
  if pkg-config --exists webkit2gtk-4.1 2>/dev/null; then
    DESKTOP_BUILD_TAGS=(-tags desktop,production,webkit2_41)
  else
    echo "WARN: libwebkit2gtk-4.1-dev not detected via pkg-config."
    echo "      On Ubuntu 24.04 install: sudo apt-get install -y libgtk-3-dev libwebkit2gtk-4.1-dev pkg-config"
    DESKTOP_BUILD_TAGS=(-tags desktop,production,webkit2_41)
  fi
fi

go vet "${DESKTOP_BUILD_TAGS[@]}" ./cmd/wallphp
go build -trimpath -buildvcs=false -ldflags="-s -w" "${DESKTOP_BUILD_TAGS[@]}" -o bin/wallphp ./cmd/wallphp
if grep -aFq "Wails applications will not build without the correct build tags" bin/wallphp; then
  echo "ERROR: bin/wallphp compiled with Wails stub instead of desktop,production runtime!" >&2
  exit 1
fi
go build -trimpath -buildvcs=false -ldflags="-s -w" -o bin/wallphp-cli ./cmd/wallphp-cli
go build -trimpath -buildvcs=false -ldflags="-s -w" -o bin/wallphp-api ./cmd/wallphp-api

if [ "$SKIP_TESTS" -eq 0 ]; then
  echo "==> 4/5 Running Go unit/integration tests with -race"
  go test -race -count=1 ./...
else
  echo "==> 4/5 Skipping Go tests (--skip-tests)"
fi

echo "==> 5/5 Writing bin/SHA256SUMS.txt"
(
  cd bin
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum wallphp wallphp-cli wallphp-api > SHA256SUMS.txt
  else
    shasum -a 256 wallphp wallphp-cli wallphp-api > SHA256SUMS.txt
  fi
)

ls -lh bin/wallphp bin/wallphp-cli bin/wallphp-api bin/SHA256SUMS.txt

if [ "$RUN_CLI_DEMO" -eq 1 ]; then
  echo "==> Running live terminal PHP encryption demo (./bin/wallphp-cli demo-live-php)"
  ./bin/wallphp-cli demo-live-php
fi

if [ "$LAUNCH_GUI" -eq 1 ]; then
  echo "==> Launching WALLPHP Desktop GUI (./bin/wallphp)"
  exec ./bin/wallphp
fi

if [ "$SERVE_PREVIEW" -eq 1 ]; then
  echo "==> Starting loopback GUI preview server on http://${PREVIEW_ADDR}"
  exec ./bin/wallphp-cli serve-preview --addr "$PREVIEW_ADDR" --dist frontend/dist
fi
