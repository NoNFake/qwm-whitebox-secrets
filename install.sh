#!/usr/bin/env bash
# Install qwm-whitebox-secrets for opencode and/or fuckcode.
# Local:  ./install.sh
# Remote: curl -fsSL https://raw.githubusercontent.com/NoNFake/qwm-whitebox-secrets/main/install.sh | bash
set -euo pipefail

files=(package.json src/index.ts src/scan.ts src/evidence.ts)
raw="${QWM_WHITEBOX_SECRETS_RAW:-https://raw.githubusercontent.com/NoNFake/qwm-whitebox-secrets/main}"
raw="${raw%/}"

self="${BASH_SOURCE[0]:-}"
work=""
if [ -n "$self" ] && [ -f "$self" ]; then
  work="$(cd "$(dirname "$self")" && pwd)"
else
  command -v curl >/dev/null 2>&1 || { echo "error: curl is required" >&2; exit 1; }
  work="$(mktemp -d)"
  trap 'rm -rf "$work"' EXIT
  for file in "${files[@]}"; do
    mkdir -p "$work/$(dirname "$file")"
    curl -fsSL "$raw/$file" -o "$work/$file" || { echo "error: failed to download $file" >&2; exit 1; }
  done
fi

config="${XDG_CONFIG_HOME:-$HOME/.config}"
found=0

for tool in opencode fuckcode; do
  command -v "$tool" >/dev/null 2>&1 || { echo "skip: $tool not in PATH"; continue; }
  found=1
  dest="$config/$tool/plugins/qwm-whitebox-secrets"

  if [ -e "$dest" ]; then
    backup="$dest.bak.$(date +%Y%m%d%H%M%S)"
    mv "$dest" "$backup"
    echo "backup: $backup"
  fi

  for file in "${files[@]}"; do
    [ -f "$work/$file" ] || { echo "error: missing $work/$file" >&2; exit 1; }
    mkdir -p "$dest/$(dirname "$file")"
    cp "$work/$file" "$dest/$file"
  done
  echo "installed: $dest"
done

[ "$found" -eq 1 ] || { echo "error: neither opencode nor fuckcode found in PATH" >&2; exit 1; }

command -v gitleaks >/dev/null 2>&1 || echo "note: gitleaks not in PATH (needed for mode=secrets/all)"
command -v semgrep >/dev/null 2>&1 || echo "note: semgrep not in PATH (needed for mode=sast/all)"
echo "done: restart opencode / fuckcode"
