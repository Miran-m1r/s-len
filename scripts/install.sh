#!/usr/bin/env sh
# S-len one-line installer for macOS and Linux.
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/Miran-m1r/s-len/main/scripts/install.sh | sh
#   Pass --pypi once s-len is published on PyPI.
set -eu

SOURCE="git+https://github.com/Miran-m1r/s-len.git"
for arg in "$@"; do
  case "$arg" in
    --pypi) SOURCE="slen-mcp" ;;
    --help|-h)
      echo "Usage: install.sh [--pypi]"
      exit 0
      ;;
  esac
done

echo "==> Installing S-len (source: $SOURCE)"

if ! command -v uv >/dev/null 2>&1; then
  echo "==> Installing uv (manages Python 3.12+ automatically, no sudo required)..."
  curl -LsSf https://astral.sh/uv/install.sh | sh
  export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
fi

uv tool install --force --python ">=3.12" "$SOURCE"

echo ""
echo "S-len installed! Next steps:"
echo "  1. cd /path/to/your-project && s-len setup"
echo "  2. s-len doctor"
echo "  3. s-len ui   # optional local savings dashboard"
