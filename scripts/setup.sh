#!/usr/bin/env bash
# setup.sh — Install prerequisites for the repo-security-review skill
# Run once before first use

echo "=== Security Review Skill — Prerequisite Setup ==="

FAILED=()

# Run an install function; record the tool name if it fails
try_install() {
  local cmd=$1
  local fn=$2
  if "$fn"; then
    return 0
  else
    FAILED+=("$cmd")
    echo "⚠️  $cmd install failed — install manually (see links below)"
    return 1
  fi
}

# ── Pinned versions ──────────────────────────────────────────────────────────
# Everything this script installs ITSELF (go install, pip, release downloads) is
# pinned to a reviewed version, and release downloads are verified against the
# SHA-256 values embedded below — nothing trusts a checksum fetched at run time.
# Package managers (brew/apt/yum) install their own latest version and verify
# their own packages. To bump a tool: change its version AND its hashes together.
GITLEAKS_VERSION="8.30.1"
OSV_SCANNER_VERSION="2.7.1"
GRYPE_VERSION="0.122.1"
JQ_VERSION="1.8.2"
SEMGREP_VERSION="1.188.0"
PIP_AUDIT_VERSION="2.10.1"
POETRY_VERSION="2.5.3"

# Where release-binary downloads are installed (no sudo needed).
INSTALL_DIR="${INSTALL_DIR:-$HOME/.local/bin}"

detect_platform() {
  case "$(uname -s)" in
    Darwin) PLAT_OS="darwin" ;;
    Linux)  PLAT_OS="linux" ;;
    *) echo "  ⚠️  Unsupported OS for release downloads: $(uname -s)"; return 1 ;;
  esac
  case "$(uname -m)" in
    x86_64|amd64)  PLAT_ARCH="amd64" ;;
    arm64|aarch64) PLAT_ARCH="arm64" ;;
    *) echo "  ⚠️  Unsupported CPU for release downloads: $(uname -m)"; return 1 ;;
  esac
}

sha256_of() {
  if command -v shasum &>/dev/null; then shasum -a 256 "$1" | cut -d' ' -f1
  else sha256sum "$1" | cut -d' ' -f1; fi
}

# Remove a mktemp -d directory we created (never anything else).
cleanup_tmp() {
  if [ -n "$1" ] && [ -d "$1" ]; then
    rm -r -- "$1"
  fi
  return 0
}

# Expected SHA-256 of each pinned release artifact, keyed "<tool>-<os>-<arch>".
expected_sha256() {
  case "$1" in
    gitleaks-darwin-amd64)    echo "dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709" ;;
    gitleaks-darwin-arm64)    echo "b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5" ;;
    gitleaks-linux-amd64)     echo "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb" ;;
    gitleaks-linux-arm64)     echo "e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080" ;;
    osv-scanner-darwin-amd64) echo "b8420d5485ba792626315f1bf9a5a2046e971d38eea75bf9090c38852dbc3b1b" ;;
    osv-scanner-darwin-arm64) echo "b22c02877a811c8f78956e8643efa554932b7378f590d13f8e97d4e9448a29f3" ;;
    osv-scanner-linux-amd64)  echo "fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8" ;;
    osv-scanner-linux-arm64)  echo "983d22fbad9724514e3fcc6acc83b5fa64c5ffa6b0d9f510028f22c1b223ff81" ;;
    grype-darwin-amd64)       echo "8063aef11b52e6da342068aa6980e92f40b28849eff990c8375a0a8e6b6dfbc5" ;;
    grype-darwin-arm64)       echo "8bbb3c01695d1e954875cf9f7403c5d3cdb652caf763867955fad520e3cd6c00" ;;
    grype-linux-amd64)        echo "f1ba7e2917ee1395618de20a98da0aa7c0fb1788927797651047c50502a37538" ;;
    grype-linux-arm64)        echo "819e5be3d9516432fedb7b6b56df7306c3a16607606dfc05826eefbb00e471da" ;;
    jq-darwin-amd64)          echo "e94b266e3c26690550006abe63152b782280f4e14374accdf04cbde844f00bc0" ;;
    jq-darwin-arm64)          echo "2d75340ba57a4b4b4c8708a21c2dc8e958a48aaa8bba13b27f77f6e4c0eca07e" ;;
    jq-linux-amd64)           echo "b1c22172dd303f3be49e935aa56aa48a8b7a46e0bc838b4997d3bb451495870f" ;;
    jq-linux-arm64)           echo "8b85c817833814ddca00a144c33705546355afccf0cf39b188f3cdb48b852309" ;;
    *) return 1 ;;
  esac
}

# download_verified <url> <tool> <dest-file>: fetch, then refuse to proceed unless
# the SHA-256 matches the pinned value for this platform.
download_verified() {
  local url=$1 tool=$2 dest=$3 want got
  want=$(expected_sha256 "${tool}-${PLAT_OS}-${PLAT_ARCH}") || {
    echo "  ⚠️  No pinned checksum for ${tool} on ${PLAT_OS}/${PLAT_ARCH}"; return 1; }
  curl -sSfL --max-time 300 "$url" -o "$dest" || { echo "  ⚠️  Download failed: $url"; return 1; }
  got=$(sha256_of "$dest")
  if [ "$got" != "$want" ]; then
    echo "  ❌ Checksum mismatch for ${tool} — refusing to install (expected $want, got $got)"
    rm -f "$dest"
    return 1
  fi
}

# Install an already-verified binary into $INSTALL_DIR.
place_binary() {
  mkdir -p "$INSTALL_DIR" && install -m 0755 "$1" "$INSTALL_DIR/$2" || return 1
  case ":$PATH:" in *":$INSTALL_DIR:"*) ;; *)
    echo "  ℹ️  $2 installed to $INSTALL_DIR — add it to your PATH" ;; esac
}

# release_install <tool> <url> <archive|binary> <binary-name>
release_install() {
  local tool=$1 url=$2 kind=$3 inner=$4 tmp rc=0
  detect_platform || return 1
  tmp=$(mktemp -d) || return 1
  if [ "$kind" = "archive" ]; then
    download_verified "$url" "$tool" "$tmp/pkg.tar.gz" \
      && tar -xzf "$tmp/pkg.tar.gz" -C "$tmp" "$inner" \
      && place_binary "$tmp/$inner" "$inner" || rc=1
  else
    download_verified "$url" "$tool" "$tmp/$inner" \
      && place_binary "$tmp/$inner" "$inner" || rc=1
  fi
  cleanup_tmp "$tmp"
  return $rc
}

install_gitleaks() {
  echo "Installing gitleaks..."
  if command -v brew &>/dev/null; then
    brew install gitleaks
  elif command -v go &>/dev/null; then
    # go.mod at this tag still declares the old module path, so `go install` needs it
    go install "github.com/zricethezav/gitleaks/v8@v${GITLEAKS_VERSION}"
  else
    detect_platform || return 1
    local arch=$PLAT_ARCH; [ "$arch" = "amd64" ] && arch="x64"
    release_install gitleaks \
      "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_${PLAT_OS}_${arch}.tar.gz" \
      archive gitleaks
  fi
}

install_osv_scanner() {
  echo "Installing osv-scanner..."
  if command -v brew &>/dev/null; then
    brew install osv-scanner
  elif command -v go &>/dev/null; then
    go install "github.com/google/osv-scanner/v2/cmd/osv-scanner@v${OSV_SCANNER_VERSION}"
  else
    detect_platform || return 1
    release_install osv-scanner \
      "https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/osv-scanner_${PLAT_OS}_${PLAT_ARCH}" \
      binary osv-scanner
  fi
}

install_semgrep() {
  echo "Installing semgrep..."
  if command -v pip3 &>/dev/null; then
    pip3 install "semgrep==${SEMGREP_VERSION}" --break-system-packages 2>/dev/null || pip3 install "semgrep==${SEMGREP_VERSION}"
  elif command -v brew &>/dev/null; then
    brew install semgrep
  else
    echo "Please install semgrep manually: https://semgrep.dev/docs/getting-started/"
    return 1
  fi
}

install_pip_audit() {
  echo "Installing pip-audit (Python CVE scanning)..."
  if command -v pip3 &>/dev/null; then
    pip3 install "pip-audit==${PIP_AUDIT_VERSION}" --break-system-packages 2>/dev/null || pip3 install "pip-audit==${PIP_AUDIT_VERSION}"
  else
    echo "Please install pip-audit manually: pip3 install pip-audit"
    return 1
  fi
}

install_jq() {
  echo "Installing jq..."
  if command -v brew &>/dev/null; then
    brew install jq
  elif command -v apt-get &>/dev/null; then
    sudo apt-get install -y jq
  elif command -v yum &>/dev/null; then
    sudo yum install -y jq
  else
    detect_platform || return 1
    local os=$PLAT_OS; [ "$os" = "darwin" ] && os="macos"
    release_install jq \
      "https://github.com/jqlang/jq/releases/download/jq-${JQ_VERSION}/jq-${os}-${PLAT_ARCH}" \
      binary jq
  fi
}

install_grype() {
  echo "Installing grype (Java/Maven CVE scanning)..."
  if command -v brew &>/dev/null; then
    brew install grype
  elif command -v go &>/dev/null; then
    go install "github.com/anchore/grype/cmd/grype@v${GRYPE_VERSION}"
  else
    detect_platform || return 1
    release_install grype \
      "https://github.com/anchore/grype/releases/download/v${GRYPE_VERSION}/grype_${GRYPE_VERSION}_${PLAT_OS}_${PLAT_ARCH}.tar.gz" \
      archive grype
  fi
}

install_poetry() {
  echo "Installing poetry (Python poetry.lock support)..."
  if command -v brew &>/dev/null; then
    brew install poetry
  elif command -v pip3 &>/dev/null; then
    pip3 install "poetry==${POETRY_VERSION}" --break-system-packages 2>/dev/null || pip3 install "poetry==${POETRY_VERSION}"
  else
    echo "Please install poetry manually: https://python-poetry.org/docs/#installation"
    return 1
  fi
}

# Core tools — failures are recorded but do not abort the script
if command -v gitleaks &>/dev/null; then
  echo "✅ gitleaks: $(gitleaks version)"
else
  try_install gitleaks install_gitleaks
fi

if command -v osv-scanner &>/dev/null; then
  echo "✅ osv-scanner installed"
else
  try_install osv-scanner install_osv_scanner
fi

if command -v semgrep &>/dev/null; then
  echo "✅ semgrep: $(semgrep --version)"
else
  try_install semgrep install_semgrep
fi

if command -v pip-audit &>/dev/null; then
  echo "✅ pip-audit installed"
else
  try_install pip-audit install_pip_audit
fi

if command -v jq &>/dev/null; then
  echo "✅ jq: $(jq --version)"
else
  try_install jq install_jq
fi

echo ""
echo "=== Optional: Language-specific tools ==="

# grype — Java/Maven CVE scanning (Phase 3); only needed for Java repos
if command -v grype &>/dev/null; then
  echo "✅ grype: $(grype version 2>/dev/null | head -1)"
else
  echo "ℹ️  grype not found — Java/Maven CVE scanning (Phase 3) will be skipped for Java repos"
  try_install grype install_grype
fi

# poetry — Python poetry.lock export (Phase 3); only needed for repos using poetry
if command -v poetry &>/dev/null; then
  echo "✅ poetry: $(poetry --version)"
else
  echo "ℹ️  poetry not found — poetry.lock CVE scanning will be skipped (requirements.txt still works)"
  try_install poetry install_poetry
fi

# Semgrep rule cache — download registry packs so scans don't depend on registry availability
# NOTE: rule packs are fetched live from the Semgrep registry and are NOT pinned or
# checksum-verified (the registry serves them dynamically).
# Packs are stored at $HOME/.config/repo-security-review/semgrep/<name>.yaml
# Phase 4 prefers these local files; falls back to the registry if a file is absent.
echo ""
echo "=== Semgrep rule cache ==="
SEMGREP_RULES_DIR="$HOME/.config/repo-security-review/semgrep"
mkdir -p "$SEMGREP_RULES_DIR"
echo "Cache directory: $SEMGREP_RULES_DIR"

download_semgrep_pack() {
  local pack=$1          # e.g. p/owasp-top-ten
  local name="${pack#p/}" # e.g. owasp-top-ten
  local dest="$SEMGREP_RULES_DIR/${name}.yaml"
  printf "  %-30s" "$pack"
  if curl -sSf "https://semgrep.dev/c/${pack}" -o "${dest}.tmp" 2>/dev/null \
     && mv "${dest}.tmp" "$dest"; then
    local count
    # Registry sometimes serves a pack as minified single-line JSON instead of
    # multi-line YAML (e.g. p/owasp-top-ten) — grep -c counts matching LINES, so
    # it undercounts (or misreports) when a whole pack is one line. grep -o emits
    # one output line per match regardless of source line count, so piping to
    # wc -l gives the correct occurrence count for both formats.
    count=$(grep -oE '"id"[[:space:]]*:|^[[:space:]]*-?[[:space:]]*id:' "$dest" 2>/dev/null | wc -l | tr -d ' ')
    [ -z "$count" ] && count="?"
    echo "✅  cached (${count} rules)"
  else
    rm -f "${dest}.tmp"
    echo "⚠️  unavailable in registry — Phase 4 will probe at scan time"
  fi
}

echo "Core packs (always needed):"
for pack in p/owasp-top-ten p/security-audit; do
  download_semgrep_pack "$pack"
done

echo "Language packs:"
for pack in p/python p/golang p/javascript p/typescript p/java p/ruby; do
  download_semgrep_pack "$pack"
done

echo "Security / framework packs:"
# p/express is 404; its rules mostly overlap with p/javascript, so omitted.
# p/ruby-security is 404 with no exact rename; p/brakeman (live) is the community
#   equivalent and adds real coverage beyond p/ruby for Rails projects.
# p/nodejs-scan (404) was renamed to p/nodejsscan (no hyphen) — live, and has
#   zero rule overlap with p/javascript, so it's cached here, not omitted.
# No pack exists for gin/echo/fiber (Go frameworks) — p/gitlab-gosec is 404 with
#   no replacement; this is a known Semgrep coverage gap, not an omission here.
for pack in p/gosec p/django p/flask p/react p/nodejsscan p/brakeman; do
  download_semgrep_pack "$pack"
done

# Optional: Docker (for runtime validation)
echo ""
echo "=== Optional: Docker (for --runtime mode) ==="
if command -v docker &>/dev/null; then
  echo "✅ docker: $(docker --version)"
  if docker compose version &>/dev/null 2>&1; then
    echo "✅ docker compose: $(docker compose version)"
  else
    echo "⚠️  docker compose not found — runtime validation may be limited"
  fi
else
  echo "⚠️  Docker not installed — runtime PoC validation (--runtime flag) will be unavailable"
  echo "   Install from: https://docs.docker.com/get-docker/"
fi

# Optional: Playwright + Chromium (used automatically by the deployment check
# and --runtime when a check needs a browser — no separate flag)
# Check-only — never auto-installed. The Chromium binary download is large
# enough that it should be an explicit, visible step the user takes.
echo ""
echo "=== Optional: Playwright + Chromium (auto-used by the deployment check / --runtime) ==="
if python3 -c "import playwright" &>/dev/null; then
  echo "✅ playwright (Python package) installed"
  if python3 -c "
from playwright.sync_api import sync_playwright
with sync_playwright() as p:
    b = p.chromium.launch(headless=True)
    b.close()
" &>/dev/null; then
    echo "✅ Chromium browser binary installed"
  else
    echo "⚠️  Chromium browser binary not found — run: playwright install chromium"
  fi
else
  echo "ℹ️  playwright not installed — browser-based verification/PoC steps will fall back to curl-only"
  echo "   Install with: pip3 install playwright --break-system-packages && playwright install chromium"
fi

echo ""
echo "=== Setup complete ==="

if [ ${#FAILED[@]} -gt 0 ]; then
  echo ""
  echo "⚠️  The following tools could not be installed automatically:"
  for tool in "${FAILED[@]}"; do
    case "$tool" in
      gitleaks)    echo "   • gitleaks:    https://github.com/gitleaks/gitleaks#install" ;;
      osv-scanner) echo "   • osv-scanner: https://google.github.io/osv-scanner/installation/" ;;
      semgrep)     echo "   • semgrep:     https://semgrep.dev/docs/getting-started/" ;;
      pip-audit)   echo "   • pip-audit:   pip3 install pip-audit" ;;
      jq)          echo "   • jq:          https://jqlang.github.io/jq/download/ or: apt install jq" ;;
      grype)       echo "   • grype:       https://github.com/anchore/grype#installation" ;;
      poetry)      echo "   • poetry:      https://python-poetry.org/docs/#installation" ;;
    esac
  done
  echo "   Phases that depend on missing tools will run in degraded mode."
fi

echo ""
echo "Usage examples:"
echo "  /repo-security-review /path/to/repo"
echo "  /repo-security-review /path/to/repo --skip secrets,validation"
echo "  /repo-security-review /path/to/repo --output ~/reports/myapp"
echo "  /repo-security-review /path/to/repo --runtime --output ~/reports/myapp"
echo "  /repo-security-review --repos /path/svc1,/path/svc2,/path/svc3 --output ~/reports/my-system"
