#!/usr/bin/env bash
# Install the vendored CTF skills into ~/.agents/skills (override with $1).
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
dest="${1:-$HOME/.agents/skills}"

if [ ! -d "$here/skills" ]; then
  echo "skills/ not found next to this script" >&2
  exit 1
fi

mkdir -p "$dest"
for d in "$here"/skills/*/; do
  name="$(basename "$d")"
  rm -rf "$dest/$name"
  cp -R "$d" "$dest/$name"
  printf 'installed %-20s -> %s\n' "$name" "$dest/$name"
done

count=$(find "$here/skills" -mindepth 1 -maxdepth 1 -type d | wc -l)
echo
echo "$count skills installed into $dest"
echo "Agents will pick them up on their next run."
